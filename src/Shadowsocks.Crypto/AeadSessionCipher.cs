using CryptoBase.Ciphers.Blocks.Aes;
using CryptoBase.Ciphers.Modes;
using System.Buffers.Binary;

namespace Shadowsocks.Crypto;

/// <summary>
/// Encrypts or decrypts the packets of one direction of a UDP session, for the AES methods of the 2022 edition. An instance is not thread-safe.
/// </summary>
/// <remarks>The session ID and the packet ID make the nonce, so a packet ID must never encrypt twice.</remarks>
public sealed class AeadSessionCipher : IDisposable
{
	private readonly AeadCipher _cipher;

	private readonly uint _noncePrefix;

	private bool _isDisposed;

	internal AeadSessionCipher(AeadCipher cipher, ulong sessionId)
	{
		_cipher = cipher;
		_noncePrefix = (uint)sessionId;
	}

	/// <summary>
	/// Encrypts the body of a packet.
	/// </summary>
	/// <param name="packetId">The packet ID, which no earlier call had.</param>
	/// <param name="plaintext">The body, which starts at the same byte as <paramref name="destination" /> or does not overlap it.</param>
	/// <param name="destination">The buffer that receives the ciphertext and the tag.</param>
	/// <exception cref="ArgumentException"><paramref name="destination" /> is too short, or overlaps <paramref name="plaintext" /> otherwise.</exception>
	public void Encrypt(ulong packetId, ReadOnlySpan<byte> plaintext, Span<byte> destination)
	{
		ObjectDisposedException.ThrowIf(_isDisposed, this);
		Span<byte> nonce = stackalloc byte[GcmMode<AesCipher>.NonceSize];
		WriteNonce(packetId, nonce);
		_cipher.Encrypt(nonce, plaintext, destination);
	}

	/// <summary>
	/// Tries to decrypt the body of a packet.
	/// </summary>
	/// <param name="packetId">The packet ID.</param>
	/// <param name="source">The ciphertext and the tag, which start at the same byte as <paramref name="destination" /> or do not overlap it.</param>
	/// <param name="destination">The buffer that receives the body, or zeros on failure.</param>
	/// <returns><see langword="true" /> if <paramref name="source" /> is authentic; otherwise, <see langword="false" />.</returns>
	/// <exception cref="ArgumentException"><paramref name="source" /> is shorter than a tag, or <paramref name="destination" /> is too short or overlaps it otherwise.</exception>
	public bool TryDecrypt(ulong packetId, ReadOnlySpan<byte> source, Span<byte> destination)
	{
		ObjectDisposedException.ThrowIf(_isDisposed, this);
		Span<byte> nonce = stackalloc byte[GcmMode<AesCipher>.NonceSize];
		WriteNonce(packetId, nonce);
		return _cipher.TryDecrypt(nonce, source, destination);
	}

	/// <summary>
	/// Erases the subkey.
	/// </summary>
	public void Dispose()
	{
		_isDisposed = true;
		_cipher.Dispose();
	}

	private void WriteNonce(ulong packetId, Span<byte> nonce)
	{
		BinaryPrimitives.WriteUInt32BigEndian(nonce, _noncePrefix);
		BinaryPrimitives.WriteUInt64BigEndian(nonce.Slice(sizeof(uint)), packetId);
	}
}
