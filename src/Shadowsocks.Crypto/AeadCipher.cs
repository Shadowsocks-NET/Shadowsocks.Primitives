using CryptoBase.Ciphers.Aead;
using CryptoBase.Ciphers.Blocks.Aes;
using CryptoBase.Ciphers.Modes;
using System.Buffers.Binary;
using System.Diagnostics;

namespace Shadowsocks.Crypto;

// The AEAD of one key, with the tag behind the ciphertext. A source starts at the same byte as its destination or does not overlap it.
internal union AeadCipher(GcmMode<AesCipher>, ChaCha20Poly1305Cipher, XChaCha20Poly1305Cipher)
{
	public const int TagSize = 16;

	public readonly void Encrypt(ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> plaintext, Span<byte> destination)
	{
		Span<byte> ciphertext = destination.Slice(0, plaintext.Length);
		Span<byte> tag = destination.Slice(plaintext.Length, TagSize);

		switch (this)
		{
			case GcmMode<AesCipher> aes:
				aes.Encrypt(nonce, plaintext, ciphertext, tag);
				break;
			case ChaCha20Poly1305Cipher chaCha:
				chaCha.Encrypt(nonce, plaintext, ciphertext, tag);
				break;
			case XChaCha20Poly1305Cipher xChaCha:
				xChaCha.Encrypt(nonce, plaintext, ciphertext, tag);
				break;
			default:
				throw new UnreachableException();
		}
	}

	// A failure clears the plaintext.
	public readonly bool TryDecrypt(ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> source, Span<byte> destination)
	{
		ReadOnlySpan<byte> ciphertext = source.Slice(0, source.Length - TagSize);
		ReadOnlySpan<byte> tag = source.Slice(ciphertext.Length);
		Span<byte> plaintext = destination.Slice(0, ciphertext.Length);

		return this switch
		{
			GcmMode<AesCipher> aes => aes.TryDecrypt(nonce, ciphertext, tag, plaintext),
			ChaCha20Poly1305Cipher chaCha => chaCha.TryDecrypt(nonce, ciphertext, tag, plaintext),
			XChaCha20Poly1305Cipher xChaCha => xChaCha.TryDecrypt(nonce, ciphertext, tag, plaintext)
		};
	}

	// The nonce is a little-endian counter, which advances on success and throws rather than come back; 64 bits of it serve both nonce sizes.
	public readonly void Encrypt(ref ulong counter, ReadOnlySpan<byte> plaintext, Span<byte> destination)
	{
		ulong next = checked(counter + 1);
		Span<byte> nonce = stackalloc byte[XChaCha20Poly1305Cipher.NonceSize];
		Encrypt(WriteNonce(counter, nonce), plaintext, destination);
		counter = next;
	}

	public readonly bool TryDecrypt(ref ulong counter, ReadOnlySpan<byte> source, Span<byte> destination)
	{
		ulong next = checked(counter + 1);
		Span<byte> nonce = stackalloc byte[XChaCha20Poly1305Cipher.NonceSize];

		if (!TryDecrypt(WriteNonce(counter, nonce), source, destination))
		{
			return false;
		}

		counter = next;
		return true;
	}

	public readonly void Dispose()
	{
		((IDisposable?)Value)?.Dispose();
	}

	private readonly ReadOnlySpan<byte> WriteNonce(ulong counter, Span<byte> nonce)
	{
		nonce.Clear();
		BinaryPrimitives.WriteUInt64LittleEndian(nonce, counter);
		return nonce.Slice(0, this switch
		{
			GcmMode<AesCipher> => GcmMode<AesCipher>.NonceSize,
			ChaCha20Poly1305Cipher => ChaCha20Poly1305Cipher.NonceSize,
			_ => XChaCha20Poly1305Cipher.NonceSize
		});
	}
}
