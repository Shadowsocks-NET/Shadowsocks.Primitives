using Shadowsocks.Crypto;
using Shadowsocks.Protocol;
using System.Buffers;
using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text;

namespace Shadowsocks.Tests;

// What the encoder never writes is made with the ciphers, message by message.
public sealed class TcpCodecTests
{
	// 192.0.2.1:80
	private const string Address = "01C00002010050";

	private static readonly TestClock Clock = new();

	public static IEnumerable<ShadowsocksMethod> EncryptingMethods()
	{
		return TestPeers.Methods().Where(method => method != ShadowsocksMethod.None);
	}

	[Test]
	[CombinedDataSources]
	public async Task Decode_ReadsTheVectors([MethodDataSource(typeof(Vectors), nameof(Vectors.Tcp))] TcpVector vector, [Arguments(false, true)] bool isBytewise)
	{
		using ShadowsocksKey key = vector.CreateKey();
		using ShadowsocksTcpDecoder request = new(vector.CreateServer(Clock));
		using ShadowsocksTcpDecoder response = new(key, Convert.FromHexString(vector.Request.AsSpan(0, 2 * key.Method.KeySize)), Clock);

		byte[] requestData = DecodeAll(request, Convert.FromHexString(vector.Request), isBytewise);
		byte[] responseData = DecodeAll(response, Convert.FromHexString(vector.Response), isBytewise);

		await Assert.That(request.Destination.ToString()).IsEqualTo(vector.Address);
		await Assert.That(request.User).IsEqualTo(vector.User);
		await Assert.That(Encoding.ASCII.GetString(requestData)).IsEqualTo(vector.RequestData);
		await Assert.That(Encoding.ASCII.GetString(responseData)).IsEqualTo(vector.ResponseData);
	}

	// The lengths in the middle fill the first chunk of a request exactly, or are a byte too long for it.
	[Test]
	[CombinedDataSources]
	public async Task Decode_ReadsWhatTheEncoderWrites([MethodDataSource(typeof(TestPeers), nameof(TestPeers.All))] Peers peers, [Arguments(1, 900, 0x3FFF - 15, 0x3FFF - 14, 0xFFFF - 17, 0xFFFF - 16, 200_000)] int length)
	{
		byte[] data = RandomNumberGenerator.GetBytes(length);
		byte[] address = TestHex.Parse("03 0B 6578616D706C652E636F6D 01BB");
		_ = ShadowsocksAddress.Decode(address, out ShadowsocksAddress destination, out _);
		using ShadowsocksTcpEncoder request = new(peers.Client, destination);
		address.AsSpan().Clear();

		using ShadowsocksTcpDecoder accepted = new(peers.Server);
		byte[] requestData = DecodeAll(accepted, [.. Encode(request, data), .. Encode(request, data)]);
		using ShadowsocksTcpEncoder response = accepted.CreateResponseEncoder();
		using ShadowsocksTcpDecoder answer = request.CreateResponseDecoder();
		byte[] responseData = DecodeAll(answer, [.. Encode(response, data), .. Encode(response, data)]);

		await Assert.That(accepted.Destination.ToString()).IsEqualTo("example.com:443");
		await Assert.That(accepted.User).IsEqualTo(peers.Client.Key.IdentityKeys is [] ? null : TestPeers.User);
		byte[] expected = [.. data, .. data];
		await Assert.That(requestData).IsSequenceEqualTo(expected);
		await Assert.That(responseData).IsSequenceEqualTo(expected);
	}

	[Test]
	[MethodDataSource(typeof(TestPeers), nameof(TestPeers.All))]
	public async Task Encode_WithoutData_WritesOnlyARequest(Peers peers)
	{
		using ShadowsocksTcpEncoder request = new(peers.Client, default);
		using ShadowsocksTcpDecoder accepted = new(peers.Server);
		byte[] requestStart = Encode(request, []);
		int saltLength = peers.Client.Key.Method.KeySize;
		string requestSalt = Convert.ToHexString(requestStart, 0, saltLength);
		byte[] requestData = DecodeAll(accepted, requestStart);
		using ShadowsocksTcpEncoder response = accepted.CreateResponseEncoder();

		await Assert.That(requestData).IsEmpty();
		await Assert.That(accepted.Destination).IsNotNull();
		await Assert.That(Encode(request, [])).IsEmpty();
		await Assert.That(Encode(response, [])).IsEmpty();
		byte[] responseStart = Encode(response, [1]);
		await Assert.That(responseStart).IsNotEmpty();

		// The same salt would give both directions the same subkey and nonces.
		if (saltLength > 0)
		{
			await Assert.That(Convert.ToHexString(responseStart, 0, saltLength)).IsNotEqualTo(requestSalt);
		}
		await Assert.That(Encode(response, [])).IsEmpty();
	}

	[Test]
	[MethodDataSource(typeof(TestPeers), nameof(TestPeers.All))]
	public async Task Encode_TakesWhatTheDestinationHolds(Peers peers)
	{
		using ShadowsocksTcpEncoder encoder = new(peers.Client, default);
		byte[] data = RandomNumberGenerator.GetBytes(5000);
		byte[] destination = new byte[encoder.GetMaxEncodedLength(1)];
		int overhead = peers.Client.Key.Method == ShadowsocksMethod.None ? 0 : 34;
		List<byte> encoded = [];
		int position = 0;

		await Assert.That(EncodeRest(destination.Length - 1)).IsEqualTo((OperationStatus.DestinationTooSmall, 0, 0));
		await Assert.That(EncodeRest(destination.Length).Consumed).IsPositive();
		await Assert.That(EncodeRest(overhead)).IsEqualTo((OperationStatus.DestinationTooSmall, 0, 0));
		await Assert.That(EncodeRest(overhead + 1)).IsEqualTo((OperationStatus.DestinationTooSmall, 1, overhead + 1));

		while (position < data.Length)
		{
			await Assert.That(EncodeRest(destination.Length).Consumed).IsPositive();
		}

		using ShadowsocksTcpDecoder decoder = new(peers.Server);
		await Assert.That(DecodeAll(decoder, [.. encoded])).IsSequenceEqualTo(data);

		(OperationStatus Status, int Consumed, int Written) EncodeRest(int destinationLength)
		{
			OperationStatus status = encoder.Encode(data.AsSpan(position), destination.AsSpan(0, destinationLength), out int consumed, out int written);
			encoded.AddRange(destination.AsSpan(0, written));
			position += consumed;
			return (status, consumed, written);
		}
	}

	// The padding is random, so a wrong length can escape a few requests; ten thousand catch one in 901 nearly always.
	[Test]
	[Arguments(0, 1, 900)]
	[Arguments(1, 0, 899)]
	[Arguments(899, 0, 1)]
	[Arguments(900, 0, 0)]
	public async Task Request_HasTheTimeOfTheFirstEncodeAndRandomPaddingOfZeros(int dataLength, int shortest, int longest)
	{
		TestClock clock = new();
		Peers peers = TestPeers.Create(ShadowsocksMethod.Aead2022Aes128Gcm, timeProvider: clock);
		ShadowsocksAddress destination = new("192.0.2.1", 80);
		List<int> paddings = [];
		List<string> wrong = [];

		for (int i = 0; i < 10_000; ++i)
		{
			using ShadowsocksTcpEncoder encoder = new(peers.Client, destination);
			clock.Advance(1);
			byte[] request = Encode(encoder, new byte[dataLength]);
			using AeadDecryptor decryptor = peers.Client.Key.CreateDecryptor(request.AsSpan(0, 16));
			byte[] header = new byte[request.Length - 16 - 16 - 16];
			int padding = header.Length - 11 - 9 - dataLength;
			paddings.Add(padding);

			if (!decryptor.TryDecrypt(request.AsSpan(16, 27), header.AsSpan(0, 11)) || !decryptor.TryDecrypt(request.AsSpan(16 + 27), header.AsSpan(11)) || Convert.ToHexString(header) != $"00{clock.UnixSeconds:X16}{header.Length - 11:X4}{Address}{padding:X4}{new string('0', 2 * (padding + dataLength))}")
			{
				wrong.Add(Convert.ToHexString(header));
			}
		}

		await Assert.That(wrong).IsEmpty();
		int minPadding = paddings.Min();
		int maxPadding = paddings.Max();
		await Assert.That(minPadding).IsGreaterThanOrEqualTo(shortest);
		await Assert.That(maxPadding).IsLessThanOrEqualTo(longest);
		await Assert.That(minPadding < maxPadding).IsEqualTo(shortest < longest);
	}

	[Test]
	[Arguments("2022-blake3-aes-128-gcm", false, 43, 59)]
	[Arguments("2022-blake3-aes-256-gcm", false, 59, 91)]
	[Arguments("2022-blake3-chacha20-poly1305", false, 59, 91)]
	[Arguments("2022-blake3-aes-128-gcm", true, 59, 59)]
	[Arguments("2022-blake3-aes-256-gcm", true, 75, 91)]
	public async Task FirstSource_WithoutTheWholeFixedHeader_IsTruncated(string method, bool withUsers, int requestLength, int responseLength)
	{
		Peers peers = TestPeers.Create(Parse(method), withUsers);
		using ShadowsocksTcpEncoder request = new(peers.Client, default);
		using ShadowsocksTcpDecoder accepted = new(peers.Server);
		using ShadowsocksTcpDecoder answer = request.CreateResponseDecoder();

		await Assert.That(answer.CanEnd).IsTrue();
		await AssertTruncated(accepted, requestLength);
		await AssertTruncated(answer, responseLength);

		static async Task AssertTruncated(ShadowsocksTcpDecoder decoder, int length)
		{
			await Assert.That(decoder.RequiredLength).IsEqualTo(length);
			await Assert.That(decoder.TryDecode(Memory<byte>.Empty, out _, out _)).IsFalse();
			await AssertResult(decoder, new byte[length - 1], ShadowsocksError.Truncated);
		}
	}

	[Test]
	[MethodDataSource(typeof(TestPeers), nameof(TestPeers.All))]
	public async Task CanEnd_OnlyBetweenChunks(Peers peers)
	{
		ShadowsocksMethod method = peers.Client.Key.Method;
		using ShadowsocksTcpEncoder encoder = new(peers.Client, default);
		using ShadowsocksTcpDecoder decoder = new(peers.Server);
		byte[] first = Encode(encoder, [1]);
		byte[] request = [.. first, .. Encode(encoder, [2])];
		List<int> ends = [];
		int start = 0;

		for (int end = method.IsAead2022 ? decoder.RequiredLength : 0; end <= request.Length; ++end)
		{
			_ = decoder.TryDecode(request.AsMemory(start, end - start), out int consumed, out _);
			start += consumed;

			if (start == end && decoder.CanEnd)
			{
				ends.Add(end);
			}
		}

		// Without chunks, the stream may end anywhere behind the address.
		int[] expectedEnds = method == ShadowsocksMethod.None ? [7, 8, 9] : [first.Length, request.Length];
		await Assert.That(ends).IsSequenceEqualTo(expectedEnds);
	}

	[Test]
	[Arguments(0, -30, ShadowsocksError.None)]
	[Arguments(0, 30, ShadowsocksError.None)]
	[Arguments(0, -31, ShadowsocksError.InvalidTimestamp)]
	[Arguments(0, 31, ShadowsocksError.InvalidTimestamp)]
	[Arguments(1, 0, ShadowsocksError.Malformed)]
	[Arguments(2, 0, ShadowsocksError.Malformed)]
	public async Task RequestHeader_IsChecked(int type, int seconds, ShadowsocksError error)
	{
		Peers peers = CreatePeers();
		using ShadowsocksTcpDecoder decoder = new(peers.Server);

		await AssertResult(decoder, CreateRequest(peers, $"{Address} 0000 01", CreateSalt(), type, seconds), error);
	}

	[Test]
	[Arguments(1, 30, true, ShadowsocksError.None)]
	[Arguments(1, 31, true, ShadowsocksError.InvalidTimestamp)]
	[Arguments(0, 0, true, ShadowsocksError.Malformed)]
	[Arguments(1, 0, false, ShadowsocksError.WrongSession)]
	public async Task ResponseHeader_IsChecked(int type, int seconds, bool isForThisRequest, ShadowsocksError error)
	{
		ShadowsocksKey key = CreatePeers().Client.Key;
		byte[] requestSalt = CreateSalt();
		using ShadowsocksTcpDecoder decoder = new(key, isForThisRequest ? requestSalt : CreateSalt(), Clock);

		await AssertResult(decoder, CreateResponse(key, requestSalt, 1, type, seconds), error);
	}

	[Test]
	[Arguments($"{Address} 0000 01", 0, 1)]
	[Arguments($"{Address} 0001 00", 0, 0)]
	[Arguments($"{Address} 0001 00 01 02", 0, 2)]
	[Arguments($"{Address} 07D0", 2000, 0)]
	[Arguments($"{Address} 0000", 0xFFFF - 9, 0xFFFF - 9)]
	public async Task VariableHeader_EndsWithTheFirstData(string start, int zeros, int dataLength)
	{
		Peers peers = CreatePeers();
		using ShadowsocksTcpDecoder decoder = new(peers.Server);

		byte[] data = DecodeAll(decoder, CreateRequest(peers, start + new string('0', 2 * zeros), CreateSalt()));

		await Assert.That(data.Length).IsEqualTo(dataLength);
		await Assert.That(decoder.Destination.ToString()).IsEqualTo("192.0.2.1:80");
	}

	// The address has to be whole, padding or data has to follow it, and the padding has to end in the same chunk.
	[Test]
	[Arguments("")]
	[Arguments("01 C0000201 00")]
	[Arguments("02 C0000201 0050 0000 01")]
	[Arguments(Address)]
	[Arguments($"{Address} 00")]
	[Arguments($"{Address} 0000")]
	[Arguments($"{Address} 0001")]
	[Arguments($"{Address} 0002 00")]
	public async Task VariableHeader_ThatIsIncomplete_IsMalformed(string variableHeader)
	{
		Peers peers = CreatePeers();
		using ShadowsocksTcpDecoder decoder = new(peers.Server);

		await AssertResult(decoder, CreateRequest(peers, variableHeader, CreateSalt()), ShadowsocksError.Malformed);
		await Assert.That(decoder.Destination).IsNull();
	}

	// Before that, anybody could use up the salt of somebody else; after that, a copy could pass while the rest of the request is on its way.
	[Test]
	public async Task Salt_IsUsedUpByAValidFixedHeader()
	{
		Peers peers = CreatePeers();
		byte[] salt = CreateSalt();
		byte[] valid = CreateRequest(peers, $"{Address} 0000 01", salt);
		byte[] forged = [.. valid];
		forged[16 + 27 - 1] ^= 1;

		await AssertRequest(forged, ShadowsocksError.AuthenticationFailed);
		await AssertRequest(CreateRequest(peers, $"{Address} 0000 01", salt, 1), ShadowsocksError.Malformed);
		await AssertRequest(CreateRequest(peers, $"{Address} 0000 01", salt, 0, -31), ShadowsocksError.InvalidTimestamp);
		await AssertRequest(CreateRequest(peers, Address, salt), ShadowsocksError.Malformed);
		await AssertRequest(valid, ShadowsocksError.Replayed);

		async Task AssertRequest(byte[] request, ShadowsocksError error)
		{
			using ShadowsocksTcpDecoder decoder = new(peers.Server);
			await AssertResult(decoder, request, error);
		}
	}

	[Test]
	public async Task User_IsKnownOnceTheFixedHeaderIsAuthentic()
	{
		Peers peers = TestPeers.Create(ShadowsocksMethod.Aead2022Aes128Gcm, true);
		using ShadowsocksTcpEncoder encoder = new(peers.Client, default);
		byte[] valid = Encode(encoder, [1]);
		byte[] forged = [.. valid];
		forged[16 + 16 + 27 - 1] ^= 1;

		await AssertRequest(forged, ShadowsocksError.AuthenticationFailed, null);
		await AssertRequest([.. valid], ShadowsocksError.None, TestPeers.User);
		peers.Server.UpdateUsers(new Dictionary<string, ShadowsocksKey>());
		await AssertRequest([.. valid], ShadowsocksError.UnknownUser, null);

		async Task AssertRequest(byte[] request, ShadowsocksError error, string? user)
		{
			using ShadowsocksTcpDecoder decoder = new(peers.Server);
			await AssertResult(decoder, request, error);
			await Assert.That(decoder.User).IsEqualTo(user);
		}
	}

	// A relay finds the next server by the outer identity header, and strips it.
	[Test]
	public async Task Request_ThroughARelay_ReachesTheUser()
	{
		ShadowsocksMethod method = ShadowsocksMethod.Aead2022Aes128Gcm;
		string identityPsk = TestPeers.CreatePsk(method);
		string userPsk = TestPeers.CreatePsk(method);
		using ShadowsocksKey key = ShadowsocksKey.FromPsk(method, $"{TestPeers.CreatePsk(method)}:{identityPsk}:{userPsk}");
		ShadowsocksServer server = new(ShadowsocksKey.FromPsk(method, identityPsk), new Dictionary<string, ShadowsocksKey> { [TestPeers.User] = ShadowsocksKey.FromPsk(method, userPsk) });
		using ShadowsocksTcpEncoder encoder = new(new ShadowsocksClient(key), default);
		byte[] request = Encode(encoder, [1]);
		using ShadowsocksTcpDecoder decoder = new(server);

		await Assert.That(key.IdentityKeys[0].DecryptIdentityHeader(request.AsSpan(0, 16), BinaryPrimitives.ReadUInt128BigEndian(request.AsSpan(16)))).IsEqualTo(key.IdentityKeys[1].IdentityHash);
		await AssertResult(decoder, [.. request.AsSpan(0, 16), .. request.AsSpan(32)], ShadowsocksError.None);
		await Assert.That(decoder.User).IsEqualTo(TestPeers.User);
	}

	[Test]
	[Arguments("aes-128-gcm", 0, ShadowsocksError.None)]
	[Arguments("aes-128-gcm", 0x3FFF, ShadowsocksError.None)]
	[Arguments("aes-128-gcm", 0x4000, ShadowsocksError.Malformed)]
	[Arguments("2022-blake3-aes-128-gcm", 0, ShadowsocksError.None)]
	[Arguments("2022-blake3-aes-128-gcm", 0xFFFF, ShadowsocksError.None)]
	public async Task Chunk_IsAsLongAsItsEditionAllows(string method, int length, ShadowsocksError error)
	{
		ShadowsocksKey key = TestPeers.Create(Parse(method)).Client.Key;
		byte[] requestSalt = CreateSalt();
		using ShadowsocksTcpDecoder decoder = new(key, requestSalt, Clock);

		await AssertResult(decoder, CreateResponse(key, requestSalt, length), error);
	}

	[Test]
	[MethodDataSource(nameof(EncryptingMethods))]
	public async Task ChangedByte_IsNotAuthentic(ShadowsocksMethod method)
	{
		ShadowsocksKey key = TestPeers.Create(method).Client.Key;
		byte[] requestSalt = CreateSalt(method.KeySize);
		byte[] response = CreateResponse(key, requestSalt, 1);

		for (int i = 0; i < response.Length; ++i)
		{
			byte[] changed = [.. response];
			changed[i] ^= 0x80;
			using ShadowsocksTcpDecoder decoder = new(key, requestSalt, Clock);
			await AssertResult(decoder, changed, ShadowsocksError.AuthenticationFailed);
		}
	}

	[Test]
	[MatrixDataSource]
	public async Task AddressOfAnOlderMethod_MaySpanChunks([MatrixRange<int>(1, 18)] int chunkLength)
	{
		Peers peers = TestPeers.Create(ShadowsocksMethod.Aes128Gcm);
		byte[] salt = CreateSalt();
		using AeadEncryptor encryptor = peers.Client.Key.CreateEncryptor(salt);
		List<byte> request = [.. salt];

		foreach (byte[] chunk in TestHex.Parse("03 0B 6578616D706C652E636F6D 01BB 010203").Chunk(chunkLength))
		{
			request.AddRange([.. Encrypt(encryptor, [0, (byte)chunk.Length]), .. Encrypt(encryptor, chunk), .. Encrypt(encryptor, [0, 0]), .. Encrypt(encryptor, [])]);
		}

		using ShadowsocksTcpDecoder decoder = new(peers.Server);
		byte[] data = DecodeAll(decoder, [.. request]);

		await Assert.That(Convert.ToHexString(data)).IsEqualTo("010203");
		await Assert.That(decoder.Destination.ToString()).IsEqualTo("example.com:443");
	}

	[Test]
	public async Task Misuse_Throws()
	{
		Peers peers = CreatePeers();
		ShadowsocksTcpEncoder request = new(peers.Client, default);
		ShadowsocksTcpDecoder accepted = new(peers.Server);

		await Assert.That(() => request.GetMaxEncodedLength(-1)).Throws<ArgumentOutOfRangeException>();
		await Assert.That(accepted.CreateResponseEncoder).Throws<InvalidOperationException>();
		await AssertResult(accepted, Encode(request, []), ShadowsocksError.None);
		await Assert.That(accepted.CreateResponseEncoder().CreateResponseDecoder).Throws<InvalidOperationException>();
		await Assert.That(request.CreateResponseDecoder().CreateResponseEncoder).Throws<InvalidOperationException>();

		AeadEncryptor? encryptor = GetEncryptor(request);
		AeadDecryptor? decryptor = GetDecryptor(accepted);
		request.Dispose();
		accepted.Dispose();
		await Assert.That(() => request.Encode([], [], out _, out _)).Throws<ObjectDisposedException>();
		await Assert.That(() => accepted.TryDecode(Memory<byte>.Empty, out _, out _)).Throws<ObjectDisposedException>();
		await Assert.That(() => encryptor?.Encrypt([], new byte[AeadEncryptor.TagSize])).Throws<ObjectDisposedException>();
		await Assert.That(() => decryptor?.TryDecrypt(new byte[AeadEncryptor.TagSize], [])).Throws<ObjectDisposedException>();
	}

	[UnsafeAccessor(UnsafeAccessorKind.Field, Name = "_encryptor")]
	private static extern ref AeadEncryptor? GetEncryptor(ShadowsocksTcpEncoder encoder);

	[UnsafeAccessor(UnsafeAccessorKind.Field, Name = "_decryptor")]
	private static extern ref AeadDecryptor? GetDecryptor(ShadowsocksTcpDecoder decoder);

	private static ShadowsocksMethod Parse(string name)
	{
		return ShadowsocksMethod.TryParse(name, out ShadowsocksMethod? method) ? method : throw new ArgumentException($"There is no method {name}.", nameof(name));
	}

	private static Peers CreatePeers()
	{
		return TestPeers.Create(ShadowsocksMethod.Aead2022Aes128Gcm, timeProvider: Clock);
	}

	private static byte[] CreateSalt(int length = 16)
	{
		return RandomNumberGenerator.GetBytes(length);
	}

	private static byte[] CreateRequest(Peers peers, string variableHeader, byte[] salt, int type = 0, int seconds = 0)
	{
		return CreateStart(peers.Client.Key, salt, $"{type:X2}{Clock.UnixSeconds + (ulong)seconds:X16}", TestHex.Parse(variableHeader));
	}

	private static byte[] CreateResponse(ShadowsocksKey key, byte[] requestSalt, int dataLength, int type = 1, int seconds = 0)
	{
		string header = key.Method.IsAead2022 ? $"{type:X2}{Clock.UnixSeconds + (ulong)seconds:X16}{Convert.ToHexString(requestSalt)}" : "";
		return CreateStart(key, CreateSalt(key.Method.KeySize), header, new byte[dataLength]);
	}

	// The salt and the first two messages, the length of the second one at the end of the first.
	private static byte[] CreateStart(ShadowsocksKey key, byte[] salt, string header, byte[] body)
	{
		using AeadEncryptor encryptor = key.CreateEncryptor(salt);
		return [.. salt, .. Encrypt(encryptor, TestHex.Parse($"{header}{body.Length:X4}")), .. Encrypt(encryptor, body)];
	}

	private static byte[] Encrypt(AeadEncryptor encryptor, byte[] message)
	{
		byte[] encrypted = new byte[message.Length + AeadEncryptor.TagSize];
		encryptor.Encrypt(message, encrypted);
		return encrypted;
	}

	internal static byte[] Encode(ShadowsocksTcpEncoder encoder, ReadOnlySpan<byte> data)
	{
		byte[] destination = new byte[encoder.GetMaxEncodedLength(data.Length)];

		// As a buffer from a pool, it holds data of others.
		destination.AsSpan().Fill(0xAA);
		OperationStatus status = encoder.Encode(data, destination, out int consumed, out int written);
		return status is OperationStatus.Done && consumed == data.Length ? destination.AsSpan(0, written).ToArray() : throw new InvalidOperationException($"{status} after {consumed} bytes.");
	}

	// Decodes a whole direction, at once or byte by byte, and then overwrites the source.
	private static byte[] DecodeAll(ShadowsocksTcpDecoder decoder, byte[] source, bool isBytewise = false)
	{
		List<byte> data = [];
		int start = 0;

		for (int end = isBytewise ? decoder.RequiredLength : source.Length; end <= source.Length; ++end)
		{
			while (decoder.TryDecode(source.AsMemory(start, end - start), out int consumed, out Memory<byte> payload) || consumed > 0)
			{
				start += consumed;
				data.AddRange(payload.Span);
			}
		}

		source.AsSpan().Clear();
		return start == source.Length && decoder.CanEnd ? [.. data] : throw new InvalidOperationException($"{start} of {source.Length} bytes were decoded.");
	}

	// Decodes the first chunk. An error is final, so the call after it throws it too.
	private static async Task AssertResult(ShadowsocksTcpDecoder decoder, byte[] source, ShadowsocksError error)
	{
		await Assert.That(GetError(source)).IsEqualTo(error);
		await Assert.That(GetError([])).IsEqualTo(error);
		await Assert.That(decoder.CanEnd).IsEqualTo(error is ShadowsocksError.None);

		ShadowsocksError GetError(byte[] bytes)
		{
			try
			{
				_ = decoder.TryDecode(bytes, out _, out _);
				return ShadowsocksError.None;
			}
			catch (ShadowsocksException exception)
			{
				return exception.Error;
			}
		}
	}
}
