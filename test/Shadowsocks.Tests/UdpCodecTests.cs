using Shadowsocks.Crypto;
using Shadowsocks.Protocol;
using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using System.Text;

namespace Shadowsocks.Tests;

public sealed class UdpCodecTests
{
	private static readonly ShadowsocksAddress Address = new("example.com", 443);

	private static readonly Body Good = new("0000 01 C0000201 0050 010203");

	// Each method in both directions, and those that have identity headers also with users.
	public static IEnumerable<Func<Direction>> Directions()
	{
		foreach (ShadowsocksMethod method in TestPeers.Methods())
		{
			yield return () => new Direction(method, false, false);
			yield return () => new Direction(method, false, true);

			if (method == ShadowsocksMethod.Aead2022Aes128Gcm || method == ShadowsocksMethod.Aead2022Aes256Gcm)
			{
				yield return () => new Direction(method, true, false);
				yield return () => new Direction(method, true, true);
			}
		}
	}

	public static IEnumerable<Func<Direction>> EncryptedDirections()
	{
		return Directions().Where(create => create().Method != ShadowsocksMethod.None);
	}

	public static IEnumerable<Func<Direction>> SessionDirections()
	{
		return Directions().Where(create => create().Method.IsAead2022);
	}

	public static IEnumerable<Body> Bodies()
	{
		return
		[
			Good,
			new("0000 01 C0000201 0050", Age: 30),
			new($"0400 {new string('0', 2048)} 01 C0000201 0050 01", Age: -30),
			Good with { Type = 1, Error = ShadowsocksError.Malformed },
			Good with { Type = 2, Error = ShadowsocksError.Malformed },
			Good with { Age = 31, Error = ShadowsocksError.InvalidTimestamp },
			Good with { Age = -31, Error = ShadowsocksError.InvalidTimestamp },
			Good with { ClientSessionId = 1, Error = ShadowsocksError.WrongSession },
			new("", ShadowsocksError.Malformed),
			new("00", ShadowsocksError.Malformed),
			new("0000", ShadowsocksError.Malformed),
			new("0000 01 C0000201 00", ShadowsocksError.Malformed),
			new("0000 02 C0000201 0050", ShadowsocksError.Malformed),
			new("0007 01 C0000201 0050", ShadowsocksError.Malformed),
			new("0008 01 C0000201 0050", ShadowsocksError.Malformed)
		];
	}

	[Test]
	[MethodDataSource(typeof(Vectors), nameof(Vectors.Udp))]
	public async Task Decode_ReadsTheVectors(UdpVector vector)
	{
		TestClock clock = new();
		using ShadowsocksKey key = vector.CreateKey();
		ShadowsocksClient client = new(key, clock);
		ShadowsocksServer server = vector.CreateServer(clock);
		using ShadowsocksUdpDecoder requests = new(server);
		using ShadowsocksUdpDecoder responses = new(key, Vectors.ClientSessionId, clock);
		byte[] request = TestHex.Parse(vector.Request);
		byte[] response = TestHex.Parse(vector.Response);
		(ShadowsocksError, string, string) expected = (ShadowsocksError.None, vector.Address, vector.Payload);

		await Assert.That(server.TryReadSessionId(request, out UInt128 clientSessionId)).IsEqualTo(key.Method.IsAead2022);
		await Assert.That((ulong)clientSessionId).IsEqualTo(key.Method.IsAead2022 ? Vectors.ClientSessionId : 0);
		await Assert.That(client.TryReadSessionId(response, out UInt128 serverSessionId)).IsEqualTo(key.Method.IsAead2022);
		await Assert.That(serverSessionId).IsEqualTo(key.Method.IsAead2022 ? Vectors.ServerSessionId : 0);
		await Assert.That(Decode(requests, request)).IsEqualTo(expected);
		await Assert.That(requests.User).IsEqualTo(vector.User);
		await Assert.That(Decode(responses, response)).IsEqualTo(expected);
	}

	[Test]
	[MethodDataSource(nameof(SessionDirections))]
	public async Task Encode_WritesEveryField(Direction direction)
	{
		using ShadowsocksUdpDecoder decoder = direction.CreateDecoder();
		HashSet<int> paddings = [];
		ulong packetId = 0;

		foreach ((ushort port, int size, int maxPadding) in ((ushort, int, int)[])[(80, 0, 0), (53, 900, 0), (53, 899, 1), (53, 450, 450), .. Enumerable.Repeat(((ushort)53, 0, 900), 10)])
		{
			byte[] buffer = new byte[2000];
			buffer.AsSpan().Fill(0xAA);
			int length = direction.Encoder.Encode(new ShadowsocksAddress("192.0.2.1", port), new byte[size], buffer);
			int padding = length - direction.Encoder.GetMaxEncodedLength(new ShadowsocksAddress("192.0.2.1", 80), size);
			bool isRead = ShadowsocksUdpDecoder.TryReadSeparateHeader(direction.HeaderKey, buffer.AsSpan(0, length), out UInt128 separateHeader);
			paddings.Add(padding);

			await Assert.That(isRead).IsTrue();
			await Assert.That((ulong)separateHeader).IsEqualTo(packetId++);
			await Assert.That(padding).IsBetween(Math.Min(maxPadding, 1), maxPadding);
			await Assert.That(buffer.AsSpan(length).ContainsAnyExcept((byte)0xAA)).IsFalse();

			// Decoding leaves the plaintext in the buffer.
			await Assert.That(decoder.Decode(buffer.AsMemory(0, length), out _, out _)).IsEqualTo(ShadowsocksError.None);
			await Assert.That(Convert.ToHexString(buffer.AsSpan(0, length - AeadEncryptor.TagSize)))
				.EndsWith(Convert.ToHexString(direction.CreateBody(new Body($"{padding:X4} {new string('0', 2 * padding)} 01 C0000201 {port:X4} {new string('0', 2 * size)}"))));
		}

		await Assert.That(paddings.Count).IsGreaterThan(4);
	}

	[Test]
	[MethodDataSource(nameof(Directions))]
	public async Task Encode_PadsAsFarAsTheDestinationHasRoom(Direction direction)
	{
		ShadowsocksAddress address = new("192.0.2.1", 53);
		int length = direction.Encoder.GetMaxEncodedLength(new ShadowsocksAddress("192.0.2.1", 80), 3);
		byte[] buffer = new byte[length];

		await Assert.That(direction.Encoder.GetMaxEncodedLength(address, 3)).IsEqualTo(direction.Method.IsAead2022 ? length + 897 : length);
		await Assert.That(() => direction.Encoder.Encode(address, [1, 2, 3], buffer.AsSpan(1))).ThrowsExactly<ArgumentOutOfRangeException>().WithParameterName("destination");
		await Assert.That(buffer.AsSpan().ContainsAnyExcept((byte)0)).IsFalse();
		await Assert.That(direction.Encoder.Encode(address, [1, 2, 3], buffer)).IsEqualTo(length);
		await Assert.That(direction.Encoder.Encode(address, [1, 2, 3], new byte[length + 1])).IsEqualTo(direction.Method.IsAead2022 ? length + 1 : length);
	}

	// As a relay does that decodes and encodes in one buffer.
	[Test]
	[MethodDataSource(nameof(Directions))]
	public async Task Encode_TakesAddressAndPayloadFromItsDestination(Direction direction)
	{
		byte[] buffer = new byte[200];
		using ShadowsocksUdpDecoder decoder = direction.CreateDecoder();

		foreach ((int from, int to) in ((int, int)[])[(0, 0), (0, 5), (5, 0)])
		{
			int length = direction.Encoder.Encode(Address, "payload"u8, buffer.AsSpan(from));
			await Assert.That(decoder.Decode(buffer.AsMemory(from, length), out ShadowsocksAddress address, out Memory<byte> payload)).IsEqualTo(ShadowsocksError.None);
			length = direction.Encoder.Encode(address, payload.Span, buffer.AsSpan(to));

			await Assert.That(length).IsEqualTo(direction.Encoder.GetMaxEncodedLength(Address, payload.Length));
			await Assert.That(Decode(decoder, buffer.AsSpan(to, length))).IsEqualTo((ShadowsocksError.None, "example.com:443", "payload"));
		}

		await Assert.That(decoder.User).IsEqualTo(direction is { WithUsers: true, IsResponse: false } ? TestPeers.User : null);
	}

	// A relay removes the first identity header, and encrypts the separate header for the next key.
	[Test]
	public async Task Encode_WritesAnIdentityHeaderForEachKey()
	{
		ShadowsocksMethod method = ShadowsocksMethod.Aead2022Aes128Gcm;
		string[] psks = [.. Enumerable.Range(0, 3).Select(_ => TestPeers.CreatePsk(method))];
		using ShadowsocksKey relayKey = ShadowsocksKey.FromPsk(method, psks[0]);
		using ShadowsocksKey serverKey = ShadowsocksKey.FromPsk(method, psks[1]);
		using ShadowsocksKey userKey = ShadowsocksKey.FromPsk(method, psks[2]);
		using ShadowsocksKey clientKey = ShadowsocksKey.FromPsk(method, string.Join(':', psks));
		using ShadowsocksUdpEncoder encoder = new(new ShadowsocksClient(clientKey));
		using ShadowsocksUdpDecoder decoder = new(new ShadowsocksServer(serverKey, new Dictionary<string, ShadowsocksKey> { [TestPeers.User] = userKey }));

		byte[] packet = Encode(encoder);
		UInt128 separateHeader = relayKey.DecryptBlock(BinaryPrimitives.ReadUInt128BigEndian(packet));
		UInt128 identityHash = relayKey.DecryptBlock(BinaryPrimitives.ReadUInt128BigEndian(packet.AsSpan(16))) ^ separateHeader;
		BinaryPrimitives.WriteUInt128BigEndian(packet.AsSpan(16), serverKey.EncryptBlock(separateHeader));

		await Assert.That(identityHash).IsEqualTo(serverKey.IdentityHash);
		await Assert.That(decoder.Decode(packet.AsMemory(16), out _, out _)).IsEqualTo(ShadowsocksError.None);
	}

	[Test]
	[MethodDataSource(nameof(SessionDirections))]
	public async Task Encode_NeverRepeatsAPacketId(Direction direction)
	{
		GetPacketId(direction.Encoder) = ulong.MaxValue - 1;
		_ = Encode(direction.Encoder);

		await Assert.That(() => Encode(direction.Encoder)).ThrowsExactly<OverflowException>();
		await Assert.That(() => Encode(direction.Encoder)).ThrowsExactly<OverflowException>();
	}

	[Test]
	[CombinedDataSources]
	public async Task Decode_ChecksEveryField_AndChangesNothingOnFailure([MethodDataSource(nameof(SessionDirections))] Direction direction, [MethodDataSource(nameof(Bodies))] Body body, [Arguments(true, false)] bool isBound)
	{
		using ShadowsocksUdpDecoder decoder = direction.CreateDecoder();
		byte[] good = direction.Seal(7, 5, Good);
		byte[] packet = direction.Seal(7, 5, body);
		ShadowsocksError error = body.Error is ShadowsocksError.WrongSession && !direction.IsResponse ? ShadowsocksError.None : body.Error;

		if (isBound)
		{
			await Assert.That(Decode(decoder, direction.Seal(7, 0, Good))).IsEqualTo((ShadowsocksError.None, "192.0.2.1:80", "\u0001\u0002\u0003"));
		}

		await Assert.That(Decode(decoder, packet).Error).IsEqualTo(error);
		await Assert.That(decoder.CanForget).IsEqualTo(!isBound && error is not ShadowsocksError.None);
		await Assert.That(decoder.User is null).IsEqualTo(decoder.CanForget || !direction.WithUsers || direction.IsResponse);
		await Assert.That(Decode(decoder, good).Error).IsEqualTo(error is ShadowsocksError.None ? ShadowsocksError.Replayed : ShadowsocksError.None);
		await Assert.That(Decode(decoder, direction.Seal(8, 6, Good)).Error).IsEqualTo(ShadowsocksError.WrongSession);
	}

	[Test]
	[MethodDataSource(nameof(EncryptedDirections))]
	public async Task Decode_RefusesEveryChange(Direction direction)
	{
		byte[] packet = Encode(direction.Encoder);
		using ShadowsocksUdpDecoder decoder = direction.CreateDecoder();

		int headerLength = direction.Method == ShadowsocksMethod.Aead2022ChaCha20Poly1305 ? 24 + 16 + 16 : 16 + 16;
		int minLength = !direction.Method.IsAead2022 ? direction.Method.KeySize + 16 : direction is { WithUsers: true, IsResponse: false } ? headerLength + 16 : headerLength;

		await Assert.That(Enumerable.Range(0, packet.Length).Where(length => ShadowsocksUdpDecoder.TryReadSeparateHeader(direction.HeaderKey, packet.AsSpan(0, length), out _) != (direction.Method.IsAead2022 && length >= headerLength))).IsEmpty();
		await Assert.That(Enumerable.Range(0, packet.Length).Where(length => Decode(decoder, packet.AsSpan(0, length)).Error != (length < minLength ? ShadowsocksError.Truncated : ShadowsocksError.AuthenticationFailed))).IsEmpty();
		await Assert.That(Enumerable.Range(0, packet.Length).Where(i => Decode(decoder, [.. packet.AsSpan(0, i), (byte)(packet[i] ^ 1), .. packet.AsSpan(i + 1)]).Error is ShadowsocksError.None)).IsEmpty();
		await Assert.That(Decode(decoder, packet).Error).IsEqualTo(ShadowsocksError.None);
	}

	// The identity header is not authenticated, so a user can name another one in it.
	[Test]
	public async Task Decode_RefusesAnotherUserInASession()
	{
		ShadowsocksMethod method = ShadowsocksMethod.Aead2022Aes128Gcm;
		string identityPsk = TestPeers.CreatePsk(method);
		string psk = TestPeers.CreatePsk(method);
		ShadowsocksKey identityKey = ShadowsocksKey.FromPsk(method, identityPsk);
		ShadowsocksKey otherKey = ShadowsocksKey.FromPsk(method, TestPeers.CreatePsk(method));
		using ShadowsocksUdpEncoder encoder = new(new ShadowsocksClient(ShadowsocksKey.FromPsk(method, $"{identityPsk}:{psk}")));
		using ShadowsocksUdpDecoder decoder = new(new ShadowsocksServer(identityKey, new Dictionary<string, ShadowsocksKey> { [TestPeers.User] = ShadowsocksKey.FromPsk(method, psk), ["other"] = otherKey }));
		byte[] forged = Encode(encoder);
		BinaryPrimitives.WriteUInt128BigEndian(forged.AsSpan(16), identityKey.EncryptBlock(otherKey.IdentityHash ^ identityKey.DecryptBlock(BinaryPrimitives.ReadUInt128BigEndian(forged))));

		await Assert.That(Decode(decoder, Encode(encoder)).Error).IsEqualTo(ShadowsocksError.None);
		await Assert.That(Decode(decoder, forged).Error).IsEqualTo(ShadowsocksError.WrongSession);
		await Assert.That(decoder.User).IsEqualTo(TestPeers.User);
	}

	[Test]
	[MethodDataSource(nameof(SessionDirections))]
	public async Task Codecs_AreThreadSafe(Direction direction)
	{
		// As many as the window holds, so that they can come in any order.
		byte[][] packets = new byte[PacketWindow.Size][];
		int accepted = 0;
		using ShadowsocksUdpDecoder decoder = direction.CreateDecoder();

		Parallel.For(0, packets.Length, i => packets[i] = Encode(direction.Encoder));

		Parallel.For(0, 4 * packets.Length, i =>
		{
			if (Decode(decoder, packets[i % packets.Length]).Error is ShadowsocksError.None)
			{
				Interlocked.Increment(ref accepted);
			}
		});

		await Assert.That(accepted).IsEqualTo(packets.Length);
	}

	[Test]
	public async Task CanForget_CountsFromTheLastPacket()
	{
		Direction direction = new(ShadowsocksMethod.Aead2022Aes128Gcm, false, false);
		using ShadowsocksUdpDecoder decoder = direction.CreateDecoder();
		await Assert.That(decoder.CanForget).IsTrue();

		_ = Decode(decoder, Encode(direction.Encoder));
		direction.Clock.Advance(40);
		_ = Decode(decoder, Encode(direction.Encoder));
		direction.Clock.Advance(60.5);
		await Assert.That(decoder.CanForget).IsFalse();

		direction.Clock.Advance(0.5);
		await Assert.That(decoder.CanForget).IsTrue();
	}

	[Test]
	[MethodDataSource(nameof(Directions))]
	public async Task Codecs_RefuseMisuse(Direction direction)
	{
		ShadowsocksUdpDecoder decoder = direction.CreateDecoder();

		if (direction.IsResponse)
		{
			await Assert.That(direction.Encoder.CreateResponseDecoder).ThrowsExactly<InvalidOperationException>();
		}

		if (direction.IsResponse || direction.Method.IsAead2022)
		{
			await Assert.That(decoder.CreateResponseEncoder).ThrowsExactly<InvalidOperationException>();
		}

		byte[] packet = Encode(direction.Encoder);
		await Assert.That(Decode(decoder, packet).Error).IsEqualTo(ShadowsocksError.None);
		AeadSessionCipher?[] ciphers = [GetCipher(direction.Encoder), GetPeer(decoder).Cipher];
		direction.Encoder.Dispose();
		decoder.Dispose();

		await Assert.That(() => Encode(direction.Encoder)).ThrowsExactly<ObjectDisposedException>();
		await Assert.That(() => Decode(decoder, packet)).ThrowsExactly<ObjectDisposedException>();

		foreach (AeadSessionCipher cipher in ciphers.OfType<AeadSessionCipher>())
		{
			await Assert.That(() => cipher.Encrypt(0, [], new byte[AeadEncryptor.TagSize])).ThrowsExactly<ObjectDisposedException>();
		}
	}

	[UnsafeAccessor(UnsafeAccessorKind.Field, Name = "_packetId")]
	private static extern ref ulong GetPacketId(ShadowsocksUdpEncoder encoder);

	[UnsafeAccessor(UnsafeAccessorKind.Field, Name = "_cipher")]
	private static extern ref AeadSessionCipher? GetCipher(ShadowsocksUdpEncoder encoder);

	[UnsafeAccessor(UnsafeAccessorKind.Field, Name = "_peer")]
	private static extern ref ShadowsocksUdpDecoder.Peer GetPeer(ShadowsocksUdpDecoder decoder);

	private static byte[] Encode(ShadowsocksUdpEncoder encoder)
	{
		byte[] buffer = new byte[200];
		return buffer.AsSpan(0, encoder.Encode(Address, "payload"u8, buffer)).ToArray();
	}

	private static (ShadowsocksError Error, string Address, string Payload) Decode(ShadowsocksUdpDecoder decoder, ReadOnlySpan<byte> packet)
	{
		ShadowsocksError error = decoder.Decode(packet.ToArray(), out ShadowsocksAddress address, out Memory<byte> payload);
		return (error, address.ToString(), Encoding.ASCII.GetString(payload.Span));
	}

	// What a peer with the key can send behind the separate header. The type and the session ID of the client, which only a response has, are right if they are 0 here.
	public sealed record Body(string Rest, ShadowsocksError Error = ShadowsocksError.None, int Type = 0, int Age = 0, int ClientSessionId = 0);

	public sealed class Direction
	{
		private readonly Peers _peers;

		private readonly ShadowsocksUdpEncoder _requests;

		private readonly ulong _clientSessionId;

		public Direction(ShadowsocksMethod method, bool withUsers, bool isResponse)
		{
			_peers = TestPeers.Create(method, withUsers, Clock);
			_requests = new ShadowsocksUdpEncoder(_peers.Client);
			Method = method;
			WithUsers = withUsers;
			IsResponse = isResponse;
			Encoder = _requests;

			if (isResponse)
			{
				byte[] request = Encode(_requests);
				using ShadowsocksUdpDecoder decoder = new(_peers.Server);
				_ = _peers.Server.TryReadSessionId(request, out UInt128 sessionId);
				_ = decoder.Decode(request, out _, out _);
				_clientSessionId = (ulong)sessionId;
				Encoder = decoder.CreateResponseEncoder();
			}
		}

		public ShadowsocksMethod Method { get; }

		public bool WithUsers { get; }

		public bool IsResponse { get; }

		public ShadowsocksUdpEncoder Encoder { get; }

		internal TestClock Clock { get; } = new();

		internal ShadowsocksKey HeaderKey => IsResponse ? _peers.Client.Key : _peers.Server.Key;

		public ShadowsocksUdpDecoder CreateDecoder()
		{
			return IsResponse ? _requests.CreateResponseDecoder() : new ShadowsocksUdpDecoder(_peers.Server);
		}

		public byte[] CreateBody(Body body)
		{
			string clientSessionId = IsResponse ? $"{_clientSessionId ^ (ulong)body.ClientSessionId:X16}" : "";
			return TestHex.Parse($"{(IsResponse ? 1 : 0) ^ body.Type:X2} {Clock.UnixSeconds - (ulong)body.Age:X16} {clientSessionId} {body.Rest}");
		}

		// Makes a packet with the ciphers alone.
		public byte[] Seal(ulong sessionId, ulong packetId, Body body)
		{
			ShadowsocksKey key = _peers.Client.Key;
			UInt128 separateHeader = new(sessionId, packetId);
			byte[] plaintext = CreateBody(body);
			byte[] header = new byte[16];

			if (Method == ShadowsocksMethod.Aead2022ChaCha20Poly1305)
			{
				byte[] packet = new byte[24 + 16 + plaintext.Length + 16];
				BinaryPrimitives.WriteUInt128BigEndian(header, separateHeader);
				key.EncryptPacket([.. header, .. plaintext], packet);
				return packet;
			}

			byte[] identityHeader = [];
			byte[] ciphertext = new byte[plaintext.Length + 16];
			using AeadSessionCipher cipher = key.CreateSessionCipher(sessionId);
			cipher.Encrypt(packetId, plaintext, ciphertext);
			BinaryPrimitives.WriteUInt128BigEndian(header, HeaderKey.EncryptBlock(separateHeader));

			if (WithUsers && !IsResponse)
			{
				identityHeader = new byte[16];
				BinaryPrimitives.WriteUInt128BigEndian(identityHeader, HeaderKey.EncryptBlock(key.IdentityHash ^ separateHeader));
			}

			return [.. header, .. identityHeader, .. ciphertext];
		}

		public override string ToString()
		{
			return $"{_peers}, {(IsResponse ? "responses" : "requests")}";
		}
	}
}
