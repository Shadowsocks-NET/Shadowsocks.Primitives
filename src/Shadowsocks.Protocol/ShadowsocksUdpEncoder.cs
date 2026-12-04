using Shadowsocks.Crypto;
using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace Shadowsocks.Protocol;

/// <summary>
/// Encodes the packets of one direction of one UDP session. An instance is thread-safe.
/// </summary>
/// <remarks>
/// For the 2022 edition, every encoder is a session of its own, and a client uses one for each source address and port that it serves.
/// For the other methods, an encoder has no state; those that encrypt allocate a cipher for every packet.
/// </remarks>
public sealed class ShadowsocksUdpEncoder : IDisposable
{
	internal const int PacketNonceSize = 24;

	internal const int BlockSize = 16;

	private const int TagSize = AeadEncryptor.TagSize;

	private const int MaxPaddingLength = 900;

	private const ushort DnsPort = 53;

	private readonly Lock _lock = new();

	private readonly ShadowsocksKey _key;

	// Null for requests.
	private readonly ulong? _clientSessionId;

	private readonly TimeProvider _timeProvider;

	private readonly ulong _sessionId;

	// Null unless the method is an AES method of the 2022 edition.
	private readonly AeadSessionCipher? _cipher;

	private ulong _packetId;

	private bool _isDisposed;

	/// <summary>
	/// Initializes the encoder of the requests of a client.
	/// </summary>
	/// <param name="client">The client.</param>
	public ShadowsocksUdpEncoder(ShadowsocksClient client) : this((client ?? throw new ArgumentNullException(nameof(client))).Key, null, client.TimeProvider)
	{
	}

	// The encoder of the responses to a session of a client, with the key of a server or user, which has no identity keys.
	internal ShadowsocksUdpEncoder(ShadowsocksKey key, ulong? clientSessionId, TimeProvider timeProvider)
	{
		_key = key;
		_clientSessionId = clientSessionId;
		_timeProvider = timeProvider;

		// Both directions derive their subkeys from the same key and the session ID, so a session of the server must not have the ID of the client's.
		do
		{
			RandomNumberGenerator.Fill(MemoryMarshal.AsBytes(new Span<ulong>(ref _sessionId)));
		}
		while (_sessionId == clientSessionId);

		_cipher = key.Method.IsAead2022 && !IsChaCha2022 ? key.CreateSessionCipher(_sessionId) : null;
	}

	private bool IsChaCha2022 => _key.Method == ShadowsocksMethod.Aead2022ChaCha20Poly1305;

	// The salt; the nonce; or the separate header and the identity headers.
	private int FrontLength => !_key.Method.IsAead2022 ? _key.Method.KeySize : IsChaCha2022 ? PacketNonceSize : BlockSize * (1 + _key.IdentityKeys.Count);

	// What precedes the padding and the address in the body.
	private int HeaderLength => !_key.Method.IsAead2022 ? 0 : (IsChaCha2022 ? BlockSize : 0) + 1 + sizeof(ulong) + (_clientSessionId is null ? 0 : sizeof(ulong)) + sizeof(ushort);

	/// <summary>
	/// Returns the length of an encoded packet. It is exact, except that random padding can make a packet of the 2022 edition from or to port 53 shorter.
	/// </summary>
	/// <param name="address">The address.</param>
	/// <param name="payloadLength">The length of the payload, in bytes.</param>
	/// <returns>The length, in bytes.</returns>
	public int GetMaxEncodedLength(ShadowsocksAddress address, int payloadLength)
	{
		ArgumentOutOfRangeException.ThrowIfNegative(payloadLength);
		return FrontLength + HeaderLength + GetMaxPaddingLength(address, payloadLength) + address.EncodedLength + payloadLength + (_key.Method == ShadowsocksMethod.None ? 0 : TagSize);
	}

	/// <summary>
	/// Encodes a packet. Those of the 2022 edition from or to port 53 are padded to a random length, with at most 900 bytes of payload and padding together, and no more than <paramref name="destination" /> can hold.
	/// </summary>
	/// <param name="address">The destination of a request, or the source of a response, which should be an IP address, as some clients accept nothing else.</param>
	/// <param name="payload">The payload, which can be empty. Like the domain name of <paramref name="address" />, it may lie anywhere in <paramref name="destination" />.</param>
	/// <param name="destination">The buffer that receives the packet.</param>
	/// <returns>The length of the packet, in bytes.</returns>
	/// <exception cref="ArgumentException"><paramref name="destination" /> is too short for the packet without padding; nothing was written.</exception>
	/// <exception cref="OverflowException">The packet IDs are used up.</exception>
	public int Encode(ShadowsocksAddress address, ReadOnlySpan<byte> payload, Span<byte> destination)
	{
		ObjectDisposedException.ThrowIf(_isDisposed, this);
		int maxPadding = GetMaxPaddingLength(address, payload.Length);
		int length = GetMaxEncodedLength(address, payload.Length) - maxPadding;
		ArgumentOutOfRangeException.ThrowIfLessThan(destination.Length, length, nameof(destination));

		maxPadding = Math.Min(maxPadding, destination.Length - length);
		int padding = maxPadding is 0 ? 0 : RandomNumberGenerator.GetInt32(1, maxPadding + 1);
		Span<byte> packet = destination.Slice(0, length + padding);
		Span<byte> body = packet.Slice(FrontLength);
		Span<byte> content = body.Slice(HeaderLength + padding);

		// The payload moves first, as the rest can overwrite the place where it comes from. It can itself overwrite the domain name.
		Span<byte> encodedAddress = stackalloc byte[address.EncodedLength];
		_ = address.Encode(encodedAddress);
		payload.CopyTo(content.Slice(encodedAddress.Length));
		encodedAddress.CopyTo(content);

		if (_key.Method.IsAead2022)
		{
			Encrypt2022(packet, body, padding);
		}
		else if (_key.Method != ShadowsocksMethod.None)
		{
			Span<byte> salt = packet.Slice(0, _key.Method.KeySize);
			RandomNumberGenerator.Fill(salt);

			// A packet has a subkey of its own, under which the first nonce is the only one.
			using AeadEncryptor encryptor = _key.CreateEncryptor(salt);
			encryptor.Encrypt(body.Slice(0, body.Length - TagSize), body);
		}

		return packet.Length;
	}

	/// <summary>
	/// Creates the decoder of a session of the server that answers this one. The first valid response determines the session; a server opens another one after a restart.
	/// </summary>
	/// <returns>The decoder.</returns>
	/// <exception cref="InvalidOperationException">This encoder is for responses.</exception>
	public ShadowsocksUdpDecoder CreateResponseDecoder()
	{
		return _clientSessionId is null ? new ShadowsocksUdpDecoder(_key, _sessionId, _timeProvider) : throw new InvalidOperationException("A response has no response.");
	}

	/// <summary>
	/// Erases the subkey.
	/// </summary>
	public void Dispose()
	{
		lock (_lock)
		{
			_isDisposed = true;
			_cipher?.Dispose();
		}
	}

	private int GetMaxPaddingLength(ShadowsocksAddress address, int payloadLength)
	{
		return _key.Method.IsAead2022 && address.Port is DnsPort ? Math.Max(MaxPaddingLength - payloadLength, 0) : 0;
	}

	// The address and the payload are in their place.
	private void Encrypt2022(Span<byte> packet, Span<byte> body, int padding)
	{
		Span<byte> plaintext = body.Slice(0, body.Length - TagSize);
		Span<byte> header = plaintext.Slice(IsChaCha2022 ? BlockSize : 0);

		header[0] = _clientSessionId is null ? (byte)0 : (byte)1;
		BinaryPrimitives.WriteUInt64BigEndian(header.Slice(1), Timestamp.GetNow(_timeProvider));
		header = header.Slice(1 + sizeof(ulong));

		if (_clientSessionId is { } clientSessionId)
		{
			BinaryPrimitives.WriteUInt64BigEndian(header, clientSessionId);
			header = header.Slice(sizeof(ulong));
		}

		BinaryPrimitives.WriteUInt16BigEndian(header, (ushort)padding);
		header.Slice(sizeof(ushort), padding).Clear();

		ulong packetId;

		lock (_lock)
		{
			packetId = _packetId;
			_packetId = checked(packetId + 1);
			_cipher?.Encrypt(packetId, plaintext, body);
		}

		UInt128 separateHeader = new(_sessionId, packetId);

		if (_cipher is null)
		{
			BinaryPrimitives.WriteUInt128BigEndian(plaintext, separateHeader);
			_key.EncryptPacket(plaintext, packet);
		}
		else
		{
			WriteHeaders(separateHeader, packet);
		}
	}

	// Writes the separate header, which the first key encrypts that the packet meets, and the identity headers, each of which names the key after it.
	private void WriteHeaders(UInt128 separateHeader, Span<byte> destination)
	{
		IReadOnlyList<ShadowsocksKey> identityKeys = _key.IdentityKeys;
		ShadowsocksKey key = identityKeys.Count is 0 ? _key : identityKeys[0];
		BinaryPrimitives.WriteUInt128BigEndian(destination, key.EncryptBlock(separateHeader));

		for (int i = 1; i <= identityKeys.Count; ++i)
		{
			ShadowsocksKey next = i < identityKeys.Count ? identityKeys[i] : _key;
			BinaryPrimitives.WriteUInt128BigEndian(destination.Slice(BlockSize * i), key.EncryptBlock(next.IdentityHash ^ separateHeader));
			key = next;
		}
	}
}
