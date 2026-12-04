using Shadowsocks.Crypto;
using System.Buffers;
using System.Buffers.Binary;

namespace Shadowsocks.Protocol;

/// <summary>
/// Decodes the packets of one direction of one UDP session, in place. An instance is thread-safe.
/// </summary>
/// <remarks>
/// <para>
/// For the 2022 edition, the first valid packet binds a new decoder to its session, and from then on the decoder accepts only packets of this session, each of them once.
/// The caller keeps a table of decoders by session ID, and creates a decoder for a packet of an unknown session, which it adds to the table only once the decoder accepted the packet.
/// If several threads receive, they must not add two decoders for one session: the one that comes second drops its packet. A session must stay in the table until <see cref="CanForget" /> is <see langword="true" />, or its packets can be replayed.
/// </para>
/// <para>
/// For the other methods, a decoder has no state and decodes the packets of all peers; nothing detects replays, and those that encrypt allocate a cipher for every packet.
/// </para>
/// </remarks>
public sealed class ShadowsocksUdpDecoder : IDisposable
{
	private const int TagSize = AeadEncryptor.TagSize;

	private const int BlockSize = ShadowsocksUdpEncoder.BlockSize;

	private const int PacketNonceSize = ShadowsocksUdpEncoder.PacketNonceSize;

	private readonly Lock _lock = new();

	// Null for responses.
	private readonly ShadowsocksServer? _server;

	private readonly ulong _clientSessionId;

	private readonly TimeProvider _timeProvider;

	private Peer _peer;

	// Null until a packet is accepted.
	private ulong? _sessionId;

	private PacketWindow _window;

	private ReplayPeriod _replayPeriod;

	private bool _isDisposed;

	/// <summary>
	/// Initializes the decoder of the requests of one session to a server.
	/// </summary>
	/// <param name="server">The server.</param>
	public ShadowsocksUdpDecoder(ShadowsocksServer server)
	{
		ArgumentNullException.ThrowIfNull(server);

		_server = server;
		_timeProvider = server.TimeProvider;
		_peer = new Peer(server.Key, null, null);
	}

	// The decoder of the responses to a session of a client.
	internal ShadowsocksUdpDecoder(ShadowsocksKey key, ulong clientSessionId, TimeProvider timeProvider)
	{
		_clientSessionId = clientSessionId;
		_timeProvider = timeProvider;
		_peer = new Peer(key, null, null);
	}

	/// <summary>
	/// Gets the name of the user, once a server with users accepted a packet; otherwise, <see langword="null" />.
	/// </summary>
	public string? User => _peer.User;

	/// <summary>
	/// Gets whether the session can be forgotten, as none of its packets would be fresh any more. That is the case 61 seconds after the last one, or later if the clock was set back.
	/// </summary>
	public bool CanForget
	{
		get
		{
			lock (_lock)
			{
				return _sessionId is null || _replayPeriod.IsOver(_timeProvider);
			}
		}
	}

	private ShadowsocksMethod Method => _peer.Key.Method;

	/// <summary>
	/// Decodes a packet in place.
	/// </summary>
	/// <remarks>On a server, success is the moment to remember where the packet came from: responses go to the source of the last valid packet of the session.</remarks>
	/// <param name="packet">The packet, which is overwritten, also on failure.</param>
	/// <param name="address">The destination of a request or the source of a response. A domain name references <paramref name="packet" />.</param>
	/// <param name="payload">The payload, which is a part of <paramref name="packet" />.</param>
	/// <returns><see cref="ShadowsocksError.None" />, or the reason to drop the packet, which then changed nothing in the decoder. No packet causes an exception.</returns>
	public ShadowsocksError Decode(Memory<byte> packet, out ShadowsocksAddress address, out Memory<byte> payload)
	{
		address = default;
		payload = packet;
		ShadowsocksError error;

		if (Method.IsAead2022)
		{
			lock (_lock)
			{
				ObjectDisposedException.ThrowIf(_isDisposed, this);
				Peer peer = _peer;
				error = Decode2022(ref payload, ref peer, out address);

				// The cipher of a new session whose first packet was refused.
				if (peer.Cipher != _peer.Cipher)
				{
					peer.Cipher?.Dispose();
				}
			}
		}
		else
		{
			ObjectDisposedException.ThrowIf(_isDisposed, this);
			error = Method == ShadowsocksMethod.None ? ShadowsocksError.None : DecryptLegacy(ref payload);

			if (error is ShadowsocksError.None)
			{
				error = ReadAddress(ref payload, out address);
			}
		}

		if (error is not ShadowsocksError.None)
		{
			address = default;
			payload = default;
		}

		return error;
	}

	/// <summary>
	/// Creates the encoder of the responses to this session, which for the 2022 edition is a session of the server.
	/// </summary>
	/// <returns>The encoder.</returns>
	/// <exception cref="InvalidOperationException">This decoder is for responses, or of the 2022 edition and has accepted no packet yet.</exception>
	public ShadowsocksUdpEncoder CreateResponseEncoder()
	{
		lock (_lock)
		{
			return _server is null || _sessionId is null && Method.IsAead2022
				? throw new InvalidOperationException("There is no session to respond to.")
				: new ShadowsocksUdpEncoder(_peer.Key, _sessionId.GetValueOrDefault(), _timeProvider);
		}
	}

	/// <summary>
	/// Erases the subkey.
	/// </summary>
	public void Dispose()
	{
		lock (_lock)
		{
			_isDisposed = true;
			_peer.Cipher?.Dispose();
		}
	}

	// Reads the session ID and the packet ID of a packet of the 2022 edition that can hold a tag behind them, and authenticates nothing.
	internal static bool TryReadSeparateHeader(ShadowsocksKey key, ReadOnlySpan<byte> packet, out UInt128 header)
	{
		bool isChaCha = key.Method == ShadowsocksMethod.Aead2022ChaCha20Poly1305;

		if (!key.Method.IsAead2022 || packet.Length < (isChaCha ? PacketNonceSize : 0) + BlockSize + TagSize)
		{
			header = default;
			return false;
		}

		header = isChaCha ? key.PeekPacket(packet) : key.DecryptBlock(BinaryPrimitives.ReadUInt128BigEndian(packet));
		return true;
	}

	private static ShadowsocksError ReadAddress(ref Memory<byte> payload, out ShadowsocksAddress address)
	{
		OperationStatus status = ShadowsocksAddress.Decode(payload, out address, out int consumed);
		payload = payload.Slice(consumed);
		return status is OperationStatus.Done ? ShadowsocksError.None : ShadowsocksError.Malformed;
	}

	private ShadowsocksError DecryptLegacy(ref Memory<byte> payload)
	{
		int saltSize = Method.KeySize;

		if (payload.Length < saltSize + TagSize)
		{
			return ShadowsocksError.Truncated;
		}

		Span<byte> body = payload.Span.Slice(saltSize);

		// A packet has a subkey of its own, under which the first nonce is the only one.
		using AeadDecryptor decryptor = _peer.Key.CreateDecryptor(payload.Span.Slice(0, saltSize));
		payload = payload.Slice(saltSize, body.Length - TagSize);
		return decryptor.TryDecrypt(body, body) ? ShadowsocksError.None : ShadowsocksError.AuthenticationFailed;
	}

	// Nothing of the packet stays in the decoder before all of it proved valid.
	private ShadowsocksError Decode2022(ref Memory<byte> payload, ref Peer peer, out ShadowsocksAddress address)
	{
		address = default;
		ShadowsocksError error = Decrypt(ref payload, ref peer, out UInt128 separateHeader);

		if (error is not ShadowsocksError.None)
		{
			return error;
		}

		error = ReadHeader(ref payload, out ulong timestamp, out address);

		if (error is not ShadowsocksError.None)
		{
			return error;
		}

		if (!_window.TryAdd((ulong)separateHeader))
		{
			return ShadowsocksError.Replayed;
		}

		_peer = peer;
		_sessionId = (ulong)(separateHeader >> 64);
		_replayPeriod.Extend(timestamp, _timeProvider);
		return ShadowsocksError.None;
	}

	// Leaves the main header and what follows it. The peer gets the key and cipher of a new session.
	private ShadowsocksError Decrypt(ref Memory<byte> payload, ref Peer peer, out UInt128 separateHeader)
	{
		Span<byte> packet = payload.Span;
		separateHeader = default;

		if (Method == ShadowsocksMethod.Aead2022ChaCha20Poly1305)
		{
			if (packet.Length < PacketNonceSize + BlockSize + TagSize)
			{
				return ShadowsocksError.Truncated;
			}

			payload = payload.Slice(PacketNonceSize, packet.Length - PacketNonceSize - TagSize);

			if (!peer.Key.TryDecryptPacket(packet, payload.Span))
			{
				return ShadowsocksError.AuthenticationFailed;
			}

			separateHeader = BinaryPrimitives.ReadUInt128BigEndian(payload.Span);
			payload = payload.Slice(BlockSize);
			return _sessionId is null || _sessionId == (ulong)(separateHeader >> 64) ? ShadowsocksError.None : ShadowsocksError.WrongSession;
		}

		int front = BlockSize * (_server is { HasUsers: true } ? 2 : 1);

		if (packet.Length < front + TagSize)
		{
			return ShadowsocksError.Truncated;
		}

		ShadowsocksKey headerKey = _server?.Key ?? peer.Key;
		separateHeader = headerKey.DecryptBlock(BinaryPrimitives.ReadUInt128BigEndian(packet));

		if (_server is { HasUsers: true })
		{
			UInt128 identityHash = headerKey.DecryptBlock(BinaryPrimitives.ReadUInt128BigEndian(packet.Slice(BlockSize))) ^ separateHeader;

			if (!_server.TryGetUser(identityHash, out string? user, out ShadowsocksKey? key))
			{
				return ShadowsocksError.UnknownUser;
			}

			peer = peer with { Key = key, User = user };
		}

		ulong sessionId = (ulong)(separateHeader >> 64);

		if (_sessionId is not null && (_sessionId != sessionId || peer.Key.IdentityHash != _peer.Key.IdentityHash))
		{
			return ShadowsocksError.WrongSession;
		}

		AeadSessionCipher cipher = peer.Cipher ?? peer.Key.CreateSessionCipher(sessionId);
		peer = peer with { Cipher = cipher };
		Span<byte> body = packet.Slice(front);
		payload = payload.Slice(front, body.Length - TagSize);
		return cipher.TryDecrypt((ulong)separateHeader, body, body) ? ShadowsocksError.None : ShadowsocksError.AuthenticationFailed;
	}

	// Reads the main header, and leaves the payload.
	private ShadowsocksError ReadHeader(ref Memory<byte> payload, out ulong timestamp, out ShadowsocksAddress address)
	{
		bool isResponse = _server is null;
		ReadOnlySpan<byte> header = payload.Span;
		int length = 1 + sizeof(ulong) + (isResponse ? sizeof(ulong) : 0) + sizeof(ushort);
		timestamp = 0;
		address = default;

		if (header.Length < length || header[0] != (isResponse ? 1 : 0))
		{
			return ShadowsocksError.Malformed;
		}

		timestamp = BinaryPrimitives.ReadUInt64BigEndian(header.Slice(1));

		if (!Timestamp.IsFresh(timestamp, _timeProvider))
		{
			return ShadowsocksError.InvalidTimestamp;
		}

		if (isResponse && BinaryPrimitives.ReadUInt64BigEndian(header.Slice(1 + sizeof(ulong))) != _clientSessionId)
		{
			return ShadowsocksError.WrongSession;
		}

		length += BinaryPrimitives.ReadUInt16BigEndian(header.Slice(length - sizeof(ushort)));

		if (header.Length < length)
		{
			return ShadowsocksError.Malformed;
		}

		payload = payload.Slice(length);
		return ReadAddress(ref payload, out address);
	}

	// The key is that of the server until a packet of a user is accepted. The cipher is null until then, and for 2022-blake3-chacha20-poly1305, which has no subkeys.
	internal readonly record struct Peer(ShadowsocksKey Key, string? User, AeadSessionCipher? Cipher);
}
