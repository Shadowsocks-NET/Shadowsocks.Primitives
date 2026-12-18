using CryptoBase.Ciphers.Blocks.Aes;
using CryptoBase.Ciphers.Modes;
using Shadowsocks.Crypto;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;

namespace Shadowsocks.Tests;

public sealed class AeadTests
{
	private const int TagSize = AeadEncryptor.TagSize;

	// One method for each cipher.
	public static IEnumerable<ShadowsocksMethod> Ciphers()
	{
		return [ShadowsocksMethod.Aes128Gcm, ShadowsocksMethod.ChaCha20Poly1305, ShadowsocksMethod.XChaCha20Poly1305];
	}

	// The messages of the vector are the bytes 0, 1, ... with lengths from 0 to 299, which takes the counter beyond one byte, and then 65535.
	[Test]
	[MethodDataSource(typeof(Vectors), nameof(Vectors.Tcp))]
	public async Task MessagesAreEncryptedInPlaceAndInOrder(TcpVector vector)
	{
		using ShadowsocksKey key = vector.CreateKey();
		ReadOnlySpan<byte> salt = TestHex.Parse(vector.Request).AsSpan(0, key.Method.KeySize);
		using AeadEncryptor encryptor = key.CreateEncryptor(salt);
		using AeadDecryptor decryptor = key.CreateDecryptor(salt);
		using IncrementalHash hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
		byte[] bytes = [.. Enumerable.Range(0, ushort.MaxValue).Select(i => (byte)i)];
		byte[] buffer = new byte[bytes.Length + TagSize];
		bool isDecrypted = true;

		foreach (int length in Enumerable.Range(0, 300).Append(bytes.Length))
		{
			Span<byte> message = buffer.AsSpan(0, length + TagSize);
			ReadOnlySpan<byte> plaintext = bytes.AsSpan(0, length);
			plaintext.CopyTo(message);
			encryptor.Encrypt(message.Slice(0, length), message);
			hash.AppendData(message);
			isDecrypted &= decryptor.TryDecrypt(message, message) && message.StartsWith(plaintext);
		}

		await Assert.That(Convert.ToHexStringLower(hash.GetHashAndReset())).IsEqualTo(vector.MessagesSha256);
		await Assert.That(isDecrypted).IsTrue();
	}

	[Test]
	[MethodDataSource(nameof(Ciphers))]
	public async Task AFailureClearsTheOutputAndUsesNoNonce(ShadowsocksMethod method)
	{
		using AeadEncryptor encryptor = new(method.CreateCipher(new byte[method.KeySize]));
		using AeadDecryptor decryptor = new(method.CreateCipher(new byte[method.KeySize]));
		byte[] first = new byte[2 + TagSize];
		byte[] second = new byte[2 + TagSize];
		encryptor.Encrypt([1, 2], first);
		encryptor.Encrypt([3, 4], second);

		await CheckDecryption(second, false, [0, 0, 0xFF]);
		await CheckDecryption(first, true, [1, 2, 0xFF]);
		await CheckDecryption(first, false, [0, 0, 0xFF]);
		await CheckDecryption(second, true, [3, 4, 0xFF]);

		async Task CheckDecryption(byte[] source, bool expectedSuccess, byte[] expected)
		{
			byte[] destination = [0xFF, 0xFF, 0xFF];
			await Assert.That(decryptor.TryDecrypt(source, destination)).IsEqualTo(expectedSuccess);
			await Assert.That(destination).IsSequenceEqualTo(expected);
		}
	}

	[Test]
	[MethodDataSource(nameof(Ciphers))]
	public async Task TheLastNonceIsNeverUsed(ShadowsocksMethod method)
	{
		AeadCipher cipher = method.CreateCipher(new byte[method.KeySize]);
		byte[] output = new byte[TagSize];
		ulong encrypted = ulong.MaxValue - 1;
		ulong decrypted = ulong.MaxValue - 1;

		cipher.Encrypt(ref encrypted, [], output);
		await Assert.That(cipher.TryDecrypt(ref decrypted, output, [])).IsTrue();

		await Assert.That(() => cipher.Encrypt(ref encrypted, [], output)).Throws<OverflowException>();
		await Assert.That(() => cipher.TryDecrypt(ref decrypted, output, [])).Throws<OverflowException>();
		await Assert.That((encrypted, decrypted)).IsEqualTo((ulong.MaxValue, ulong.MaxValue));
	}

	[Test]
	[MethodDataSource(nameof(Ciphers))]
	public async Task UnfitBuffersThrowAndUseNoNonce(ShadowsocksMethod method)
	{
		using AeadEncryptor encryptor = new(method.CreateCipher(new byte[method.KeySize]));
		using AeadDecryptor decryptor = new(method.CreateCipher(new byte[method.KeySize]));
		byte[] buffer = new byte[100];

		await Assert.That(() => encryptor.Encrypt(buffer.AsSpan(0, 50), buffer.AsSpan(1))).Throws<ArgumentException>();
		await Assert.That(() => encryptor.Encrypt(new byte[1], buffer.AsSpan(0, TagSize))).Throws<ArgumentException>();
		await Assert.That(() => decryptor.TryDecrypt(buffer.AsSpan(0, 50), buffer.AsSpan(1))).Throws<ArgumentException>();
		await Assert.That(() => decryptor.TryDecrypt(new byte[1 + TagSize], [])).Throws<ArgumentException>();
		await Assert.That(() => decryptor.TryDecrypt(new byte[TagSize - 1], buffer)).Throws<ArgumentException>();

		using AeadDecryptor fresh = new(method.CreateCipher(new byte[method.KeySize]));
		encryptor.Encrypt([], buffer);
		await Assert.That(fresh.TryDecrypt(buffer.AsSpan(0, TagSize), [])).IsTrue();
		await Assert.That(decryptor.TryDecrypt(buffer.AsSpan(0, TagSize), [])).IsTrue();
	}

	[Test]
	public async Task DisposalErasesTheSubkey()
	{
		using ShadowsocksKey key = ShadowsocksKey.FromPsk(ShadowsocksMethod.Aead2022Aes128Gcm, TestPeers.CreatePsk(ShadowsocksMethod.Aead2022Aes128Gcm));
		byte[] buffer = new byte[TagSize];
		AeadEncryptor encryptor = key.CreateEncryptor(buffer);
		AeadDecryptor decryptor = key.CreateDecryptor(buffer);
		AeadSessionCipher session = key.CreateSessionCipher(0);
		AeadCipher[] ciphers = [GetCipher(encryptor), GetCipher(decryptor), GetCipher(session)];
		encryptor.Dispose();
		decryptor.Dispose();
		session.Dispose();

		await Assert.That(() => encryptor.Encrypt([], buffer)).Throws<ObjectDisposedException>().WithMessageContaining(nameof(AeadEncryptor));
		await Assert.That(() => decryptor.TryDecrypt(buffer, [])).Throws<ObjectDisposedException>().WithMessageContaining(nameof(AeadDecryptor));
		await Assert.That(() => session.Encrypt(0, [], buffer)).Throws<ObjectDisposedException>().WithMessageContaining(nameof(AeadSessionCipher));
		await Assert.That(() => session.TryDecrypt(0, buffer, [])).Throws<ObjectDisposedException>().WithMessageContaining(nameof(AeadSessionCipher));

		foreach (AeadCipher cipher in ciphers)
		{
			await Assert.That(() => cipher.Encrypt(new byte[GcmMode<AesCipher>.NonceSize], [], buffer)).Throws<ObjectDisposedException>();
		}
	}

	[UnsafeAccessor(UnsafeAccessorKind.Field, Name = "_cipher")]
	private static extern ref AeadCipher GetCipher(AeadEncryptor encryptor);

	[UnsafeAccessor(UnsafeAccessorKind.Field, Name = "_cipher")]
	private static extern ref AeadCipher GetCipher(AeadDecryptor decryptor);

	[UnsafeAccessor(UnsafeAccessorKind.Field, Name = "_cipher")]
	private static extern ref AeadCipher GetCipher(AeadSessionCipher cipher);
}
