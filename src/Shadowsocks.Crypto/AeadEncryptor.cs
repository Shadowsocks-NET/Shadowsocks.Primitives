namespace Shadowsocks.Crypto;

/// <summary>
/// Encrypts one direction of a TCP connection, message by message, with a nonce that counts them. An instance is not thread-safe.
/// </summary>
public sealed class AeadEncryptor : IDisposable
{
	/// <summary>
	/// The length of the tag behind every ciphertext, in bytes.
	/// </summary>
	public const int TagSize = AeadCipher.TagSize;

	private readonly AeadCipher _cipher;

	private ulong _counter;

	private bool _isDisposed;

	internal AeadEncryptor(AeadCipher cipher)
	{
		_cipher = cipher;
	}

	/// <summary>
	/// Encrypts the next message.
	/// </summary>
	/// <param name="plaintext">The message, which starts at the same byte as <paramref name="destination" /> or does not overlap it.</param>
	/// <param name="destination">The buffer that receives the ciphertext and the tag.</param>
	/// <exception cref="ArgumentException"><paramref name="destination" /> is too short, or overlaps <paramref name="plaintext" /> otherwise.</exception>
	/// <exception cref="OverflowException">The nonces are used up.</exception>
	public void Encrypt(ReadOnlySpan<byte> plaintext, Span<byte> destination)
	{
		ObjectDisposedException.ThrowIf(_isDisposed, this);
		_cipher.Encrypt(ref _counter, plaintext, destination);
	}

	/// <summary>
	/// Erases the subkey.
	/// </summary>
	public void Dispose()
	{
		_isDisposed = true;
		_cipher.Dispose();
	}
}
