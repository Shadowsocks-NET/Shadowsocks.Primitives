namespace Shadowsocks.Crypto;

/// <summary>
/// Decrypts one direction of a TCP connection, message by message, with a nonce that counts them. An instance is not thread-safe.
/// </summary>
public sealed class AeadDecryptor : IDisposable
{
	private readonly AeadCipher _cipher;

	private ulong _counter;

	private bool _isDisposed;

	internal AeadDecryptor(AeadCipher cipher)
	{
		_cipher = cipher;
	}

	/// <summary>
	/// Tries to decrypt the next message. The nonce advances only on success.
	/// </summary>
	/// <param name="source">The ciphertext and the tag, which start at the same byte as <paramref name="destination" /> or do not overlap it.</param>
	/// <param name="destination">The buffer that receives the message, or zeros on failure.</param>
	/// <returns><see langword="true" /> if <paramref name="source" /> is authentic; otherwise, <see langword="false" />.</returns>
	/// <exception cref="ArgumentException"><paramref name="source" /> is shorter than a tag, or <paramref name="destination" /> is too short or overlaps it otherwise.</exception>
	/// <exception cref="OverflowException">The nonces are used up.</exception>
	public bool TryDecrypt(ReadOnlySpan<byte> source, Span<byte> destination)
	{
		ObjectDisposedException.ThrowIf(_isDisposed, this);
		return _cipher.TryDecrypt(ref _counter, source, destination);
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
