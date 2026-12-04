using CryptoBase.Ciphers.Aead;
using CryptoBase.Ciphers.Blocks.Aes;
using CryptoBase.Hashes.Blake3;
using CryptoBase.Hashes.MD5;
using CryptoBase.Hashes.Sha1;
using CryptoBase.Kdf;
using System.Buffers;
using System.Buffers.Binary;
using System.Buffers.Text;
using System.Collections.Concurrent;
using System.Diagnostics.CodeAnalysis;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace Shadowsocks.Crypto;

/// <summary>
/// Holds the key of a method, and creates the ciphers of connections and UDP sessions from it. An instance is thread-safe.
/// </summary>
/// <remarks>Whoever creates a key disposes it, after everything that uses it.</remarks>
public sealed class ShadowsocksKey : IDisposable
{
	private const int BlockSize = 16;

	private readonly byte[] _key;

	// Null unless the method is an AES method of the 2022 edition.
	private readonly AesCipher? _block;

	// Null unless the method is 2022-blake3-chacha20-poly1305. A cipher keeps the nonce of its packet inside, so concurrent packets need one each.
	private readonly ConcurrentQueue<AeadCipher>? _packetCiphers;

	private bool _isDisposed;

	private ShadowsocksKey(ShadowsocksMethod method, byte[] key, IReadOnlyList<ShadowsocksKey> identityKeys)
	{
		Method = method;
		IdentityKeys = identityKeys;
		_key = key;

		if (method.IsAead2022)
		{
			Span<byte> hash = stackalloc byte[BlockSize];
			Blake3HashAlgorithm.HashData(key, hash);
			IdentityHash = BinaryPrimitives.ReadUInt128BigEndian(hash);

			if (method == ShadowsocksMethod.Aead2022ChaCha20Poly1305)
			{
				_packetCiphers = [];
			}
			else
			{
				_block = AesCipher.Create(key);
			}
		}
	}

	/// <summary>
	/// Gets the key of <see cref="ShadowsocksMethod.None" />, which neither encrypts nor authenticates. Disposing it has no effect.
	/// </summary>
	public static ShadowsocksKey None { get; } = new(ShadowsocksMethod.None, [], []);

	/// <summary>
	/// Gets the method.
	/// </summary>
	public ShadowsocksMethod Method { get; }

	/// <summary>
	/// Gets the identity keys that a client presents before this key (SIP023), outermost first; empty without any.
	/// </summary>
	public IReadOnlyList<ShadowsocksKey> IdentityKeys { get; }

	/// <summary>
	/// Gets the first 16 bytes of the BLAKE3 hash of a key of the 2022 edition, as a big-endian integer, by which an identity header names the key.
	/// </summary>
	public UInt128 IdentityHash { get; }

	/// <summary>
	/// Creates the key that a configuration or URI describes.
	/// </summary>
	/// <param name="method">The name of the method.</param>
	/// <param name="secret">The pre-shared key of <see cref="FromPsk" /> or the password of <see cref="FromPassword" />, whichever the method takes; ignored for none.</param>
	/// <returns>The key.</returns>
	/// <exception cref="ArgumentException"><paramref name="method" /> is not supported, or <paramref name="secret" /> is not what it takes.</exception>
	public static ShadowsocksKey Create(string method, ReadOnlySpan<char> secret)
	{
		ArgumentNullException.ThrowIfNull(method);

		if (!ShadowsocksMethod.TryParse(method, out ShadowsocksMethod? parsed))
		{
			throw new ArgumentException($"The method {method} is not supported.", nameof(method));
		}

		return parsed.Category switch
		{
			ShadowsocksMethodCategory.None => None,
			ShadowsocksMethodCategory.Aead2022 => FromPskCore(parsed, secret, nameof(secret)),
			_ => FromPasswordCore(parsed, secret, nameof(secret))
		};
	}

	/// <summary>
	/// Derives the key of an AEAD method before the 2022 edition from a password.
	/// </summary>
	/// <param name="method">The method.</param>
	/// <param name="password">The password, used as UTF-8.</param>
	/// <returns>The key.</returns>
	/// <exception cref="ArgumentException"><paramref name="method" /> takes no password, or <paramref name="password" /> is empty.</exception>
	public static ShadowsocksKey FromPassword(ShadowsocksMethod method, ReadOnlySpan<char> password)
	{
		ArgumentNullException.ThrowIfNull(method);

		if (method.Category is not ShadowsocksMethodCategory.Aead)
		{
			throw new ArgumentException($"The method {method} takes no password.", nameof(method));
		}

		return FromPasswordCore(method, password, nameof(password));
	}

	/// <summary>
	/// Decodes the pre-shared key of a method of the 2022 edition.
	/// </summary>
	/// <param name="method">The method.</param>
	/// <param name="psk">
	/// The Base64 of <see cref="ShadowsocksMethod.KeySize" /> random bytes, such as <c>openssl rand -base64 32</c> prints it; not a password.
	/// For the AES methods, identity keys can go before it: <c>iPSK:uPSK</c>.
	/// </param>
	/// <returns>The key, which owns its <see cref="IdentityKeys" />.</returns>
	/// <exception cref="ArgumentException"><paramref name="method" /> takes no pre-shared key, or <paramref name="psk" /> is not canonical Base64 of the length, or has identity keys for a method that has none.</exception>
	public static ShadowsocksKey FromPsk(ShadowsocksMethod method, ReadOnlySpan<char> psk)
	{
		ArgumentNullException.ThrowIfNull(method);

		if (!method.IsAead2022)
		{
			throw new ArgumentException($"The method {method} takes no pre-shared key.", nameof(method));
		}

		return FromPskCore(method, psk, nameof(psk));
	}

	/// <summary>
	/// Creates the cipher that encrypts one direction of a TCP connection, or one UDP packet of a method before the 2022 edition.
	/// </summary>
	/// <param name="salt">The salt: <see cref="ShadowsocksMethod.KeySize" /> random bytes that this key never had before.</param>
	/// <returns>The cipher.</returns>
	/// <exception cref="ArgumentOutOfRangeException"><paramref name="salt" /> has another length.</exception>
	/// <exception cref="InvalidOperationException">The method is none.</exception>
	public AeadEncryptor CreateEncryptor(ReadOnlySpan<byte> salt)
	{
		return new AeadEncryptor(CreateStreamCipher(salt));
	}

	/// <summary>
	/// Creates the cipher that decrypts what one of <see cref="CreateEncryptor" /> with the same salt encrypts.
	/// </summary>
	/// <param name="salt">The salt.</param>
	/// <returns>The cipher.</returns>
	/// <exception cref="ArgumentOutOfRangeException">The length of <paramref name="salt" /> is not <see cref="ShadowsocksMethod.KeySize" />.</exception>
	/// <exception cref="InvalidOperationException">The method is none.</exception>
	public AeadDecryptor CreateDecryptor(ReadOnlySpan<byte> salt)
	{
		return new AeadDecryptor(CreateStreamCipher(salt));
	}

	/// <summary>
	/// Creates the cipher of one direction of a UDP session, for an AES method of the 2022 edition.
	/// </summary>
	/// <param name="sessionId">The session ID, as a big-endian integer. One that encrypts is random.</param>
	/// <returns>The cipher.</returns>
	/// <exception cref="InvalidOperationException">The method is another one.</exception>
	public AeadSessionCipher CreateSessionCipher(ulong sessionId)
	{
		_ = GetBlockCipher();
		Span<byte> salt = stackalloc byte[sizeof(ulong)];
		BinaryPrimitives.WriteUInt64BigEndian(salt, sessionId);
		return new AeadSessionCipher(CreateCipher(salt), sessionId);
	}

	/// <summary>
	/// Encrypts a block with the key itself, for an AES method of the 2022 edition: the separate header or an identity header of a UDP packet.
	/// </summary>
	/// <param name="block">The block, as a big-endian integer.</param>
	/// <returns>The encrypted block.</returns>
	/// <exception cref="InvalidOperationException">The method is another one.</exception>
	public UInt128 EncryptBlock(UInt128 block)
	{
		return Encrypt(GetBlockCipher(), block);
	}

	/// <summary>
	/// Decrypts a block that <see cref="EncryptBlock" /> encrypted, and authenticates nothing.
	/// </summary>
	/// <param name="block">The encrypted block, as a big-endian integer.</param>
	/// <returns>The block.</returns>
	/// <exception cref="InvalidOperationException">The method is not an AES method of the 2022 edition.</exception>
	public UInt128 DecryptBlock(UInt128 block)
	{
		return Decrypt(GetBlockCipher(), block);
	}

	/// <summary>
	/// Encrypts an identity header of a TCP request, for an AES method of the 2022 edition.
	/// </summary>
	/// <param name="salt">The salt of the request.</param>
	/// <param name="identityHash">The <see cref="IdentityHash" /> of the next key.</param>
	/// <returns>The identity header, as a big-endian integer.</returns>
	/// <exception cref="ArgumentOutOfRangeException">The length of <paramref name="salt" /> is not <see cref="ShadowsocksMethod.KeySize" />.</exception>
	/// <exception cref="InvalidOperationException">The method is another one.</exception>
	public UInt128 EncryptIdentityHeader(ReadOnlySpan<byte> salt, UInt128 identityHash)
	{
		using AesCipher cipher = CreateIdentityCipher(salt);
		return Encrypt(cipher, identityHash);
	}

	/// <summary>
	/// Decrypts an identity header that <see cref="EncryptIdentityHeader" /> encrypted, and authenticates nothing.
	/// </summary>
	/// <param name="salt">The salt of the request.</param>
	/// <param name="identityHeader">The identity header, as a big-endian integer.</param>
	/// <returns>The <see cref="IdentityHash" /> of the next key.</returns>
	/// <exception cref="ArgumentOutOfRangeException">The length of <paramref name="salt" /> is not <see cref="ShadowsocksMethod.KeySize" />.</exception>
	/// <exception cref="InvalidOperationException">The method is not an AES method of the 2022 edition.</exception>
	public UInt128 DecryptIdentityHeader(ReadOnlySpan<byte> salt, UInt128 identityHeader)
	{
		using AesCipher cipher = CreateIdentityCipher(salt);
		return Decrypt(cipher, identityHeader);
	}

	/// <summary>
	/// Encrypts a UDP packet with the key itself and a random nonce, for 2022-blake3-chacha20-poly1305.
	/// </summary>
	/// <param name="plaintext">The packet, which starts 24 bytes after <paramref name="destination" /> or does not overlap it.</param>
	/// <param name="destination">The buffer that receives the nonce, which is 24 bytes long, the ciphertext and the tag.</param>
	/// <exception cref="ArgumentException"><paramref name="destination" /> is too short, or overlaps <paramref name="plaintext" /> otherwise.</exception>
	/// <exception cref="InvalidOperationException">The method is another one.</exception>
	public void EncryptPacket(ReadOnlySpan<byte> plaintext, Span<byte> destination)
	{
		AeadCipher cipher = RentPacketCipher();

		try
		{
			if (destination.Length < XChaCha20Poly1305Cipher.NonceSize + plaintext.Length + AeadCipher.TagSize)
			{
				throw new ArgumentException("The destination is too short.", nameof(destination));
			}

			CheckPacketOverlap(destination, plaintext, nameof(destination));
			Span<byte> nonce = destination.Slice(0, XChaCha20Poly1305Cipher.NonceSize);
			RandomNumberGenerator.Fill(nonce);
			cipher.Encrypt(nonce, plaintext, destination.Slice(XChaCha20Poly1305Cipher.NonceSize));
		}
		finally
		{
			_packetCiphers.Enqueue(cipher);
		}
	}

	/// <summary>
	/// Tries to decrypt a UDP packet that <see cref="EncryptPacket" /> encrypted.
	/// </summary>
	/// <param name="source">The nonce, the ciphertext and the tag.</param>
	/// <param name="destination">The buffer that receives the packet, or zeros on failure. It starts 24 bytes after <paramref name="source" /> or does not overlap it.</param>
	/// <returns><see langword="true" /> if <paramref name="source" /> is authentic; otherwise, <see langword="false" />.</returns>
	/// <exception cref="ArgumentException"><paramref name="source" /> is shorter than a nonce and a tag, or <paramref name="destination" /> is too short or overlaps it otherwise.</exception>
	/// <exception cref="InvalidOperationException">The method is not 2022-blake3-chacha20-poly1305.</exception>
	public bool TryDecryptPacket(ReadOnlySpan<byte> source, Span<byte> destination)
	{
		AeadCipher cipher = RentPacketCipher();

		try
		{
			CheckPacketOverlap(source, destination, nameof(destination));
			return cipher.TryDecrypt(source.Slice(0, XChaCha20Poly1305Cipher.NonceSize), source.Slice(XChaCha20Poly1305Cipher.NonceSize), destination);
		}
		finally
		{
			_packetCiphers.Enqueue(cipher);
		}
	}

	/// <summary>
	/// Decrypts the first 16 bytes of a UDP packet that <see cref="EncryptPacket" /> encrypted, and authenticates nothing, so that a receiver can find the session of the packet.
	/// </summary>
	/// <param name="source">The nonce and at least 16 bytes of ciphertext.</param>
	/// <returns>The bytes, as a big-endian integer.</returns>
	/// <exception cref="ArgumentException"><paramref name="source" /> is too short.</exception>
	/// <exception cref="InvalidOperationException">The method is not 2022-blake3-chacha20-poly1305.</exception>
	public UInt128 PeekPacket(ReadOnlySpan<byte> source)
	{
		Span<byte> start = stackalloc byte[BlockSize + AeadCipher.TagSize];
		AeadCipher cipher = RentPacketCipher();

		try
		{
			// The keystream that encrypts the plaintext also decrypts the ciphertext. The tag belongs to neither, and stays here.
			cipher.Encrypt(source.Slice(0, XChaCha20Poly1305Cipher.NonceSize), source.Slice(XChaCha20Poly1305Cipher.NonceSize, BlockSize), start);
		}
		finally
		{
			_packetCiphers.Enqueue(cipher);
		}

		return BinaryPrimitives.ReadUInt128BigEndian(start);
	}

	/// <summary>
	/// Erases the key and its <see cref="IdentityKeys" />.
	/// </summary>
	public void Dispose()
	{
		if (Method == ShadowsocksMethod.None)
		{
			return;
		}

		_isDisposed = true;
		CryptographicOperations.ZeroMemory(_key);
		_block?.Dispose();

		while (_packetCiphers?.TryDequeue(out AeadCipher cipher) is true)
		{
			cipher.Dispose();
		}

		foreach (ShadowsocksKey identityKey in IdentityKeys)
		{
			identityKey.Dispose();
		}
	}

	// paramName is the name of the secret in the public method that was called.
	private static ShadowsocksKey FromPasswordCore(ShadowsocksMethod method, ReadOnlySpan<char> password, string paramName)
	{
		if (password.IsEmpty)
		{
			throw new ArgumentException("The password is empty.", paramName);
		}

		byte[] utf8 = ArrayPool<byte>.Shared.Rent(Encoding.UTF8.GetMaxByteCount(password.Length));
		byte[] key = AllocateKey(method.KeySize);
		BytesToKey(utf8.AsSpan(0, Encoding.UTF8.GetBytes(password, utf8)), key);
		ArrayPool<byte>.Shared.Return(utf8, clearArray: true);
		return new ShadowsocksKey(method, key, []);
	}

	private static ShadowsocksKey FromPskCore(ShadowsocksMethod method, ReadOnlySpan<char> psk, string paramName)
	{
		if (method == ShadowsocksMethod.Aead2022ChaCha20Poly1305 && psk.Contains(':'))
		{
			throw new ArgumentException($"The method {method} has no identity keys.", paramName);
		}

		List<ShadowsocksKey> identityKeys = [];

		try
		{
			int separator;

			while ((separator = psk.IndexOf(':')) >= 0)
			{
				identityKeys.Add(new ShadowsocksKey(method, DecodePsk(method, psk.Slice(0, separator), paramName), []));
				psk = psk.Slice(separator + 1);
			}

			return new ShadowsocksKey(method, DecodePsk(method, psk, paramName), identityKeys);
		}
		catch
		{
			foreach (ShadowsocksKey identityKey in identityKeys)
			{
				identityKey.Dispose();
			}

			throw;
		}
	}

	// Pinned, so that the garbage collector leaves no copies behind.
	private static byte[] AllocateKey(int length)
	{
		return GC.AllocateUninitializedArray<byte>(length, pinned: true);
	}

	private static byte[] DecodePsk(ShadowsocksMethod method, ReadOnlySpan<char> psk, string paramName)
	{
		byte[] key = AllocateKey(method.KeySize);

		// Neither white space nor stray bits in the last character pass: one key has one spelling. A decoding that fails may have written to the key.
		if (psk.Length != Base64.GetMaxEncodedToUtf8Length(key.Length) || !Base64.IsValid(psk) || !Convert.TryFromBase64Chars(psk, key, out int length) || length != key.Length)
		{
			CryptographicOperations.ZeroMemory(key);
			throw new ArgumentException($"A pre-shared key of {method} is the Base64 of {method.KeySize} bytes.", paramName);
		}

		return key;
	}

	// EVP_BytesToKey of OpenSSL, with MD5, one iteration and no salt.
	private static void BytesToKey(ReadOnlySpan<byte> password, Span<byte> key)
	{
		Span<byte> block = stackalloc byte[MD5Core.HashLength];
		scoped ReadOnlySpan<byte> previous = [];
		MD5Core.Initialize(out MD5Core md5);

		while (!key.IsEmpty)
		{
			md5.Append(previous);
			md5.Append(password);
			md5.Finalize(block);
			MD5Core.Initialize(out md5);
			previous = block;

			int length = Math.Min(key.Length, block.Length);
			block.Slice(0, length).CopyTo(key);
			key = key.Slice(length);
		}

		CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(new Span<MD5Core>(ref md5)));
		CryptographicOperations.ZeroMemory(block);
	}

	private static UInt128 Encrypt(AesCipher cipher, UInt128 block)
	{
		Span<byte> bytes = stackalloc byte[BlockSize];
		BinaryPrimitives.WriteUInt128BigEndian(bytes, block);
		cipher.EncryptBlock(bytes, bytes);
		return BinaryPrimitives.ReadUInt128BigEndian(bytes);
	}

	private static UInt128 Decrypt(AesCipher cipher, UInt128 block)
	{
		Span<byte> bytes = stackalloc byte[BlockSize];
		BinaryPrimitives.WriteUInt128BigEndian(bytes, block);
		cipher.DecryptBlock(bytes, bytes);
		return BinaryPrimitives.ReadUInt128BigEndian(bytes);
	}

	private AesCipher GetBlockCipher()
	{
		if (_block is null)
		{
			throw new InvalidOperationException($"The method {Method} is not an AES method of the 2022 edition.");
		}

		ObjectDisposedException.ThrowIf(_isDisposed, this);
		return _block;
	}

	// The cipher checks only the part of a packet after its nonce, which is written or read before the cipher runs.
	private static void CheckPacketOverlap(ReadOnlySpan<byte> packet, ReadOnlySpan<byte> other, string paramName)
	{
		if (packet.Overlaps(other, out int offset) && offset != XChaCha20Poly1305Cipher.NonceSize)
		{
			throw new ArgumentException("The buffers overlap other than by the nonce.", paramName);
		}
	}

	[MemberNotNull(nameof(_packetCiphers))]
	private AeadCipher RentPacketCipher()
	{
		if (_packetCiphers is null)
		{
			throw new InvalidOperationException($"The method {Method} does not encrypt UDP packets with the key itself.");
		}

		ObjectDisposedException.ThrowIf(_isDisposed, this);
		return _packetCiphers.TryDequeue(out AeadCipher cipher) ? cipher : new XChaCha20Poly1305Cipher(_key);
	}

	private AeadCipher CreateStreamCipher(ReadOnlySpan<byte> salt)
	{
		ArgumentOutOfRangeException.ThrowIfNotEqual(salt.Length, Method.KeySize, nameof(salt));
		return CreateCipher(salt);
	}

	private AeadCipher CreateCipher(ReadOnlySpan<byte> salt)
	{
		ObjectDisposedException.ThrowIf(_isDisposed, this);
		Span<byte> subkey = stackalloc byte[_key.Length];

		if (Method.IsAead2022)
		{
			DeriveSubkey("shadowsocks 2022 session subkey"u8, salt, subkey);
		}
		else if (Method != ShadowsocksMethod.None)
		{
			Hkdf.DeriveKey<Sha1Core>(_key, subkey, salt, "ss-subkey"u8);
		}

		AeadCipher cipher = Method.CreateCipher(subkey);
		CryptographicOperations.ZeroMemory(subkey);
		return cipher;
	}

	private AesCipher CreateIdentityCipher(ReadOnlySpan<byte> salt)
	{
		_ = GetBlockCipher();
		ArgumentOutOfRangeException.ThrowIfNotEqual(salt.Length, Method.KeySize, nameof(salt));
		Span<byte> subkey = stackalloc byte[_key.Length];
		DeriveSubkey("shadowsocks 2022 identity subkey"u8, salt, subkey);
		AesCipher cipher = AesCipher.Create(subkey);
		CryptographicOperations.ZeroMemory(subkey);
		return cipher;
	}

	// The salt is at most as long as the key.
	private void DeriveSubkey(ReadOnlySpan<byte> context, ReadOnlySpan<byte> salt, Span<byte> subkey)
	{
		Span<byte> material = stackalloc byte[_key.Length + salt.Length];
		_key.CopyTo(material);
		salt.CopyTo(material.Slice(_key.Length));
		Blake3HashAlgorithm.DeriveKey(context, material, subkey);
		CryptographicOperations.ZeroMemory(material);
	}
}
