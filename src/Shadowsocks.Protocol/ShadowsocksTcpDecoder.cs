using Shadowsocks.Crypto;
using System.Buffers;
using System.Buffers.Binary;

namespace Shadowsocks.Protocol;

/// <summary>
/// Decodes one direction of a TCP connection, in place. An instance is not thread-safe.
/// </summary>
/// <remarks>
/// For the 2022 edition, the first source that is not empty must be the result of one read from the transport. If it is shorter than <see cref="RequiredLength" />, <see cref="TryDecode" /> throws rather than ask for more,
/// so that nobody can find out byte by byte how much a server reads. Once it threw a <see cref="ShadowsocksException" />, every further call does.
/// </remarks>
public sealed class ShadowsocksTcpDecoder : IDisposable
{
	private const int TagSize = AeadEncryptor.TagSize;

	// Null for a response.
	private readonly ShadowsocksServer? _server;

	private readonly TimeProvider _timeProvider;

	private readonly byte[] _requestSalt;

	// Collects an address that spans chunks, which only the methods before the 2022 edition allow.
	private byte[]? _address;

	private int _addressLength;

	private ShadowsocksKey _key;

	private AeadDecryptor? _decryptor;

	// What the last length chunk announced; null between chunks.
	private int? _chunkLength;

	private ShadowsocksError _error;

	private bool _isDisposed;

	/// <summary>
	/// Initializes the decoder of one request to a server.
	/// </summary>
	/// <param name="server">The server.</param>
	public ShadowsocksTcpDecoder(ShadowsocksServer server)
	{
		ArgumentNullException.ThrowIfNull(server);

		_server = server;
		_key = server.Key;
		_timeProvider = server.TimeProvider;
		_requestSalt = new byte[_key.Method.KeySize];
	}

	// The decoder of the response to the request with a salt.
	internal ShadowsocksTcpDecoder(ShadowsocksKey key, byte[] requestSalt, TimeProvider timeProvider)
	{
		_key = key;
		_requestSalt = requestSalt;
		_timeProvider = timeProvider;
	}

	/// <summary>
	/// Gets the least number of undecoded bytes with which <see cref="TryDecode" /> goes on. It is at most 65551, and a receive buffer must be able to hold it.
	/// </summary>
	public int RequiredLength => _key.Method switch
	{
		_ when _decryptor is not null => (_chunkLength ?? sizeof(ushort)) + TagSize,
		{ IsAead2022: true } method => method.KeySize + (_server is null ? method.KeySize : _server.HasUsers ? ShadowsocksTcpEncoder.IdentityHeaderSize : 0) + ShadowsocksTcpEncoder.FixedHeaderLength + TagSize,
		{ KeySize: > 0 } method => method.KeySize,
		_ => 1
	};

	/// <summary>
	/// Gets whether the stream may end here, if no undecoded bytes are left; an end elsewhere is a truncation. An end here is not authenticated, as the protocol has no end marker.
	/// </summary>
	public bool CanEnd => IsHeaderDecoded && _chunkLength is null && _error is ShadowsocksError.None;

	/// <summary>
	/// Gets the address that the client asks for, once <see cref="TryDecode" /> returned <see langword="true" /> for a request; otherwise, <see langword="null" />.
	/// </summary>
	public ShadowsocksAddress? Destination { get; private set; }

	/// <summary>
	/// Gets the name of the user, once a server with users authenticated the header of a request; otherwise, <see langword="null" />.
	/// </summary>
	public string? User { get; private set; }

	private bool IsHeaderDecoded => _server is null || Destination is not null;

	/// <summary>
	/// Tries to decode the next chunk in place.
	/// </summary>
	/// <param name="source">The undecoded bytes, of which the decoded part is overwritten.</param>
	/// <param name="bytesConsumed">The number of bytes that are done with, whatever the result. The next source starts after them.</param>
	/// <param name="payload">The data, which is a part of <paramref name="source" />. It can be empty, which is not the end of the stream.</param>
	/// <returns><see langword="true" /> if a chunk was decoded, and for a request the header before it; <see langword="false" /> if at least <see cref="RequiredLength" /> bytes are needed.</returns>
	/// <exception cref="ShadowsocksException">The data is not valid.</exception>
	public bool TryDecode(Memory<byte> source, out int bytesConsumed, out Memory<byte> payload)
	{
		ObjectDisposedException.ThrowIf(_isDisposed, this);

		if (_error is not ShadowsocksError.None)
		{
			throw new ShadowsocksException(_error);
		}

		if (_key.Method == ShadowsocksMethod.None)
		{
			bytesConsumed = source.Length;
			payload = source;
			return !source.IsEmpty && (IsHeaderDecoded || TryReadAddress(ref payload));
		}

		bytesConsumed = 0;
		payload = default;

		while (source.Length >= RequiredLength)
		{
			Memory<byte> chunk = source.Slice(0, RequiredLength);
			source = source.Slice(chunk.Length);
			bytesConsumed += chunk.Length;

			if (_decryptor is null)
			{
				_chunkLength = DecodeFirst(chunk.Span);
			}
			else if (!_decryptor.TryDecrypt(chunk.Span, chunk.Span))
			{
				throw Fail(ShadowsocksError.AuthenticationFailed);
			}
			else if (_chunkLength is not { } length)
			{
				_chunkLength = ReadLength(chunk.Span);
			}
			else
			{
				_chunkLength = null;
				payload = chunk.Slice(0, length);

				if (IsHeaderDecoded || TryReadAddress(ref payload))
				{
					return true;
				}
			}
		}

		return _decryptor is null && _key.Method.IsAead2022 && !source.IsEmpty ? throw Fail(ShadowsocksError.Truncated) : false;
	}

	/// <summary>
	/// Creates the encoder of the response to this request.
	/// </summary>
	/// <returns>The encoder.</returns>
	/// <exception cref="InvalidOperationException">This decoder is for a response, or <see cref="Destination" /> is not known yet.</exception>
	public ShadowsocksTcpEncoder CreateResponseEncoder()
	{
		return Destination is null ? throw new InvalidOperationException("There is no decoded request.") : new ShadowsocksTcpEncoder(_key, _requestSalt, _timeProvider);
	}

	/// <summary>
	/// Erases the subkey.
	/// </summary>
	public void Dispose()
	{
		_isDisposed = true;
		_decryptor?.Dispose();
	}

	private ShadowsocksException Fail(ShadowsocksError error)
	{
		_error = error;
		return new ShadowsocksException(error);
	}

	private int ReadLength(ReadOnlySpan<byte> chunk)
	{
		int length = BinaryPrimitives.ReadUInt16BigEndian(chunk);
		return _key.Method.IsAead2022 || length <= ShadowsocksTcpEncoder.MaxLegacyChunkLength ? length : throw Fail(ShadowsocksError.Malformed);
	}

	// Decodes the salt and, for the 2022 edition, the chunk behind it. Returns the length of the next chunk, or null if a length chunk is next.
	private int? DecodeFirst(Span<byte> source)
	{
		ReadOnlySpan<byte> salt = source.Slice(0, _key.Method.KeySize);
		Span<byte> header = source.Slice(salt.Length);
		string? user = null;

		if (_server is { HasUsers: true })
		{
			UInt128 identityHash = _key.DecryptIdentityHeader(salt, BinaryPrimitives.ReadUInt128BigEndian(header));

			if (!_server.TryGetUser(identityHash, out user, out ShadowsocksKey? userKey))
			{
				throw Fail(ShadowsocksError.UnknownUser);
			}

			_key = userKey;
			header = header.Slice(ShadowsocksTcpEncoder.IdentityHeaderSize);
		}

		_decryptor = _key.CreateDecryptor(salt);

		// Before the 2022 edition, the salt alone is a whole response, which a server sends before it has anything to relay.
		if (!_key.Method.IsAead2022)
		{
			return null;
		}

		if (!_decryptor.TryDecrypt(header, header))
		{
			throw Fail(ShadowsocksError.AuthenticationFailed);
		}

		User = user;

		if (header[0] != (_server is null ? 1 : 0))
		{
			throw Fail(ShadowsocksError.Malformed);
		}

		ulong timestamp = BinaryPrimitives.ReadUInt64BigEndian(header.Slice(1));

		if (!Timestamp.IsFresh(timestamp, _timeProvider))
		{
			throw Fail(ShadowsocksError.InvalidTimestamp);
		}

		header = header.Slice(1 + sizeof(ulong));

		if (_server is null)
		{
			if (!header.StartsWith(_requestSalt))
			{
				throw Fail(ShadowsocksError.WrongSession);
			}

			header = header.Slice(_requestSalt.Length);
		}
		else if (_server.Salts.TryAdd(salt, timestamp))
		{
			salt.CopyTo(_requestSalt);
		}
		else
		{
			throw Fail(ShadowsocksError.Replayed);
		}

		return ReadLength(header);
	}

	// Takes the rest of the header off the first payload, or collects a part of the address and returns false if it goes on in a later chunk.
	private bool TryReadAddress(ref Memory<byte> payload)
	{
		int collected = _addressLength;
		Memory<byte> source = payload;

		if (_address is not null)
		{
			int length = Math.Min(payload.Length, _address.Length - collected);
			payload.Slice(0, length).CopyTo(_address.AsMemory(collected));
			source = _address.AsMemory(0, collected + length);
		}

		OperationStatus status = ShadowsocksAddress.Decode(source, out ShadowsocksAddress destination, out int consumed);

		if (status is OperationStatus.NeedMoreData && !_key.Method.IsAead2022)
		{
			// source is shorter than an address here.
			_address ??= new byte[ShadowsocksAddress.MaxEncodedLength];
			source.CopyTo(_address);
			_addressLength = source.Length;
			payload = default;
			return false;
		}

		if (status is not OperationStatus.Done)
		{
			throw Fail(ShadowsocksError.Malformed);
		}

		payload = payload.Slice(consumed - collected);

		if (_key.Method.IsAead2022)
		{
			// Padding or payload must follow the address, and the padding must end in this chunk.
			int start = payload.Length > sizeof(ushort) ? sizeof(ushort) + BinaryPrimitives.ReadUInt16BigEndian(payload.Span) : int.MaxValue;
			payload = start <= payload.Length ? payload.Slice(start) : throw Fail(ShadowsocksError.Malformed);
		}

		Destination = destination.ToOwned();
		return true;
	}
}
