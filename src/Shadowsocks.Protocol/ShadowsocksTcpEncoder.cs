using Shadowsocks.Crypto;
using System.Buffers;
using System.Buffers.Binary;
using System.Security.Cryptography;

namespace Shadowsocks.Protocol;

/// <summary>
/// Encodes one direction of a TCP connection: the salt and the header together with the first data, and then chunks. An instance is not thread-safe.
/// </summary>
public sealed class ShadowsocksTcpEncoder : IDisposable
{
	internal const int MaxLegacyChunkLength = 0x3FFF;

	internal const int IdentityHeaderSize = 16;

	// The type, the timestamp, and the length of the next chunk. A response also has the salt of the request, before the length.
	internal const int FixedHeaderLength = 1 + sizeof(ulong) + sizeof(ushort);

	private const int TagSize = AeadEncryptor.TagSize;

	private const int LengthChunkSize = sizeof(ushort) + TagSize;

	private const int MaxPaddingLength = 900;

	private readonly ShadowsocksKey _key;

	private readonly TimeProvider _timeProvider;

	private readonly byte[] _requestSalt;

	private AeadEncryptor? _encryptor;

	private bool _isStarted;

	private bool _isDisposed;

	/// <summary>
	/// Initializes the encoder of a request.
	/// </summary>
	/// <param name="client">The client.</param>
	/// <param name="destination">The address that the server connects to.</param>
	public ShadowsocksTcpEncoder(ShadowsocksClient client, ShadowsocksAddress destination)
	{
		ArgumentNullException.ThrowIfNull(client);

		_key = client.Key;
		_timeProvider = client.TimeProvider;
		_requestSalt = RandomNumberGenerator.GetBytes(_key.Method.KeySize);
		Destination = destination.ToOwned();
	}

	// The encoder of the response to the request with a salt.
	internal ShadowsocksTcpEncoder(ShadowsocksKey key, byte[] requestSalt, TimeProvider timeProvider)
	{
		_key = key;
		_requestSalt = requestSalt;
		_timeProvider = timeProvider;
	}

	// Null for a response.
	internal ShadowsocksAddress? Destination { get; }

	private int MaxChunkLength => _key.Method.IsAead2022 ? ushort.MaxValue : MaxLegacyChunkLength;

	/// <summary>
	/// Returns a length of the destination with which <see cref="Encode" /> encodes a whole source at once.
	/// </summary>
	/// <param name="sourceLength">The length of the source, in bytes.</param>
	/// <returns>The length in bytes, or <see cref="int.MaxValue" /> if it is larger.</returns>
	/// <exception cref="ArgumentOutOfRangeException"><paramref name="sourceLength" /> is negative.</exception>
	public int GetMaxEncodedLength(int sourceLength)
	{
		ArgumentOutOfRangeException.ThrowIfNegative(sourceLength);

		long header = _isStarted ? 0 : _key.Method.KeySize + IdentityHeaderSize * _key.IdentityKeys.Count + FixedHeaderLength + _requestSalt.Length + ShadowsocksAddress.MaxEncodedLength + sizeof(ushort) + MaxPaddingLength;
		return (int)Math.Min(header + sourceLength + (sourceLength / MaxLegacyChunkLength + 2L) * (LengthChunkSize + TagSize), int.MaxValue);
	}

	/// <summary>
	/// Encodes data into as many chunks as the destination holds.
	/// </summary>
	/// <remarks>
	/// The first call also writes the salt and the header, with the current time, and the transport must get all of it in one write. For a request it does so with an empty source too; any other call writes nothing then.
	/// </remarks>
	/// <param name="source">The data.</param>
	/// <param name="destination">The buffer that receives the encoded bytes. It does not overlap <paramref name="source" />.</param>
	/// <param name="bytesConsumed">The number of bytes of <paramref name="source" /> that were encoded.</param>
	/// <param name="bytesWritten">The number of bytes written to <paramref name="destination" />, which are all to be sent.</param>
	/// <returns>
	/// <see cref="OperationStatus.Done" />, or <see cref="OperationStatus.DestinationTooSmall" /> if the rest of the source needs another call.
	/// A destination of <see cref="GetMaxEncodedLength" /> for one byte always takes a part.
	/// </returns>
	public OperationStatus Encode(ReadOnlySpan<byte> source, Span<byte> destination, out int bytesConsumed, out int bytesWritten)
	{
		ObjectDisposedException.ThrowIf(_isDisposed, this);
		bytesConsumed = 0;
		bytesWritten = 0;

		if (!_isStarted && (Destination is not null || !source.IsEmpty))
		{
			if (destination.Length < GetMaxEncodedLength(Math.Min(source.Length, 1)))
			{
				return OperationStatus.DestinationTooSmall;
			}

			EncodeFirst(source, destination, out bytesConsumed, out bytesWritten);
			_isStarted = true;
		}

		// The method none has neither chunks nor an encryptor.
		(int overhead, int maxLength) = _encryptor is null ? (0, int.MaxValue) : (LengthChunkSize + TagSize, MaxChunkLength);

		while (bytesConsumed < source.Length)
		{
			Span<byte> free = destination.Slice(bytesWritten);
			int length = Math.Min(Math.Min(source.Length - bytesConsumed, maxLength), free.Length - overhead);

			if (length <= 0)
			{
				return OperationStatus.DestinationTooSmall;
			}

			ReadOnlySpan<byte> data = source.Slice(bytesConsumed, length);

			if (_encryptor is null)
			{
				data.CopyTo(free);
			}
			else
			{
				BinaryPrimitives.WriteUInt16BigEndian(free, (ushort)length);
				_encryptor.Encrypt(free.Slice(0, sizeof(ushort)), free);
				_encryptor.Encrypt(data, free.Slice(LengthChunkSize));
			}

			bytesConsumed += length;
			bytesWritten += length + overhead;
		}

		return OperationStatus.Done;
	}

	/// <summary>
	/// Creates the decoder of the response to this request.
	/// </summary>
	/// <returns>The decoder.</returns>
	/// <exception cref="InvalidOperationException">This encoder is for a response.</exception>
	public ShadowsocksTcpDecoder CreateResponseDecoder()
	{
		return Destination is null ? throw new InvalidOperationException("A response has no response.") : new ShadowsocksTcpDecoder(_key, _requestSalt, _timeProvider);
	}

	/// <summary>
	/// Erases the subkey.
	/// </summary>
	public void Dispose()
	{
		_isDisposed = true;
		_encryptor?.Dispose();
	}

	private void EncodeFirst(ReadOnlySpan<byte> source, Span<byte> destination, out int bytesConsumed, out int bytesWritten)
	{
		ShadowsocksMethod method = _key.Method;

		if (method == ShadowsocksMethod.None)
		{
			bytesConsumed = 0;
			bytesWritten = Destination?.Encode(destination) ?? 0;
			return;
		}

		Span<byte> salt = destination.Slice(0, method.KeySize);
		int position = salt.Length;

		if (Destination is null)
		{
			RandomNumberGenerator.Fill(salt);
		}
		else
		{
			_requestSalt.CopyTo(salt);
			position += WriteIdentityHeaders(salt, destination.Slice(position));
		}

		// The plaintext is laid out where its ciphertext will be.
		Span<byte> header = destination.Slice(position);
		int headerLength = !method.IsAead2022 ? sizeof(ushort) : FixedHeaderLength + (Destination is null ? _requestSalt.Length : 0);
		Span<byte> body = header.Slice(headerLength + TagSize);
		int length = Destination is { } address ? WriteDestination(address, source.Length, body) : 0;

		bytesConsumed = Math.Min(source.Length, Math.Min(body.Length - TagSize, MaxChunkLength) - length);
		source.Slice(0, bytesConsumed).CopyTo(body.Slice(length));
		length += bytesConsumed;

		if (method.IsAead2022)
		{
			header[0] = Destination is null ? (byte)1 : (byte)0;
			BinaryPrimitives.WriteUInt64BigEndian(header.Slice(1), Timestamp.GetNow(_timeProvider));

			if (Destination is null)
			{
				_requestSalt.CopyTo(header.Slice(1 + sizeof(ulong)));
			}
		}

		BinaryPrimitives.WriteUInt16BigEndian(header.Slice(headerLength - sizeof(ushort)), (ushort)length);
		_encryptor = _key.CreateEncryptor(salt);
		_encryptor.Encrypt(header.Slice(0, headerLength), header);
		_encryptor.Encrypt(body.Slice(0, length), body);
		bytesWritten = position + headerLength + TagSize + length + TagSize;
	}

	// Writes the address and, for the 2022 edition, the padding. Padding hides the length of short data, and is never empty without data.
	private int WriteDestination(ShadowsocksAddress address, int dataLength, Span<byte> destination)
	{
		int length = address.Encode(destination);

		if (!_key.Method.IsAead2022)
		{
			return length;
		}

		int padding = dataLength < MaxPaddingLength ? RandomNumberGenerator.GetInt32(dataLength is 0 ? 1 : 0, MaxPaddingLength - dataLength + 1) : 0;
		BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(length), (ushort)padding);
		length += sizeof(ushort);

		// The peer can read it, and the buffer may have held data of others.
		destination.Slice(length, padding).Clear();
		return length + padding;
	}

	// One header for each identity key, which names the key after it.
	private int WriteIdentityHeaders(ReadOnlySpan<byte> salt, Span<byte> destination)
	{
		IReadOnlyList<ShadowsocksKey> identityKeys = _key.IdentityKeys;

		for (int i = 0; i < identityKeys.Count; ++i)
		{
			ShadowsocksKey next = i + 1 < identityKeys.Count ? identityKeys[i + 1] : _key;
			BinaryPrimitives.WriteUInt128BigEndian(destination.Slice(IdentityHeaderSize * i), identityKeys[i].EncryptIdentityHeader(salt, next.IdentityHash));
		}

		return IdentityHeaderSize * identityKeys.Count;
	}
}
