using Shadowsocks.Crypto;
using Shadowsocks.Protocol;
using System.Buffers.Binary;

namespace Shadowsocks.Tests;

public sealed class ServerTests
{
	private static readonly ShadowsocksMethod Method = ShadowsocksMethod.Aead2022Aes256Gcm;

	private static readonly ShadowsocksAddress Destination = new("192.0.2.1", 80);

	private readonly string _identity = TestPeers.CreatePsk(Method);

	private readonly string _alice = TestPeers.CreatePsk(Method);

	private readonly string _bob = TestPeers.CreatePsk(Method);

	[Test]
	public async Task KeysAndUsersThatDoNotFit_AreRefused()
	{
		Dictionary<string, ShadowsocksKey>[] refused =
		[
			new() { ["identity key"] = CreateKey(_identity) },
			new() { ["alice"] = CreateKey(_alice), ["same key"] = CreateKey(_alice) },
			new() { ["identity keys of its own"] = CreateKey($"{_bob}:{_alice}") },
			new() { ["another method"] = ShadowsocksKey.FromPsk(ShadowsocksMethod.Aead2022ChaCha20Poly1305, _alice) },
			new() { ["no key"] = null! }
		];

		foreach (Dictionary<string, ShadowsocksKey> users in refused)
		{
			await Assert.That(() => new ShadowsocksServer(CreateKey(_identity), users)).ThrowsExactly<ArgumentException>().WithParameterName("users");
		}

		await Assert.That(() => new ShadowsocksServer(CreateKey($"{_identity}:{_alice}"))).ThrowsExactly<ArgumentException>().WithParameterName("key");
		await Assert.That(() => new ShadowsocksServer(CreateKey($"{_identity}:{_alice}"), CreateUsers())).ThrowsExactly<ArgumentException>().WithParameterName("identityKey");
		await Assert.That(() => new ShadowsocksServer(ShadowsocksKey.FromPsk(ShadowsocksMethod.Aead2022ChaCha20Poly1305, _identity), CreateUsers())).ThrowsExactly<ArgumentException>().WithParameterName("identityKey");
		await Assert.That(() => new ShadowsocksServer(ShadowsocksKey.FromPassword(ShadowsocksMethod.Aes256Gcm, _identity), CreateUsers())).ThrowsExactly<ArgumentException>().WithParameterName("identityKey");
		await Assert.That(() => new ShadowsocksServer(CreateKey(_identity)).UpdateUsers(CreateUsers(_alice))).ThrowsExactly<InvalidOperationException>();
	}

	// A request or packet that was accepted is still a replay, and a session goes on until its user is removed.
	[Test]
	public async Task UpdateUsers_HoldsForConnectionsAndUdpSessions()
	{
		ShadowsocksServer server = new(CreateKey(_identity), CreateUsers(_alice));
		using ShadowsocksUdpEncoder encoder = new(CreateClient());
		using ShadowsocksUdpDecoder decoder = new(server);
		byte[] request = await ConnectAsync();
		byte[] packet = Encode();
		server.TryReadSessionId(packet, out UInt128 sessionId);

		await Assert.That((await AcceptAsync(request), Decode(packet))).IsEqualTo((ShadowsocksError.None, ShadowsocksError.None));
		server.UpdateUsers(CreateUsers(_alice, _bob));
		await Assert.That(server.TryReadSessionId(packet, out UInt128 sameSessionId)).IsTrue();
		await Assert.That(sameSessionId).IsEqualTo(sessionId);
		await Assert.That((await AcceptAsync(request), Decode(packet))).IsEqualTo((ShadowsocksError.Replayed, ShadowsocksError.Replayed));
		await Assert.That((await AcceptAsync(await ConnectAsync()), Decode(Encode()))).IsEqualTo((ShadowsocksError.None, ShadowsocksError.None));
		server.UpdateUsers(CreateUsers(_bob));
		await Assert.That((await AcceptAsync(await ConnectAsync()), Decode(Encode()))).IsEqualTo((ShadowsocksError.UnknownUser, ShadowsocksError.UnknownUser));

		async Task<byte[]> ConnectAsync()
		{
			MemoryStream transport = new();
			await using ShadowsocksStream connection = await CreateClient().ConnectAsync(transport, Destination);
			return transport.ToArray();
		}

		async Task<ShadowsocksError> AcceptAsync(byte[] bytes)
		{
			try
			{
				await using ShadowsocksStream connection = await server.AcceptAsync(new MemoryStream(bytes));
				return ShadowsocksError.None;
			}
			catch (ShadowsocksException e)
			{
				return e.Error;
			}
		}

		byte[] Encode()
		{
			byte[] buffer = new byte[encoder.GetMaxEncodedLength(Destination, 0)];
			return buffer.AsSpan(0, encoder.Encode(Destination, [], buffer)).ToArray();
		}

		ShadowsocksError Decode(byte[] bytes)
		{
			return decoder.Decode(bytes.ToArray(), out _, out _);
		}
	}

	// No user can take the session of another one.
	[Test]
	public async Task TryReadSessionId_TellsUsersWithOneSessionIdApart()
	{
		ShadowsocksKey identityKey = CreateKey(_identity);
		ShadowsocksServer server = new(identityKey, CreateUsers(_alice, _bob));
		UInt128 header = new(0x0123_4567_89AB_CDEF, 1);

		await Assert.That(server.TryReadSessionId(CreatePacket(_alice), out UInt128 alice)).IsTrue();
		await Assert.That(server.TryReadSessionId(CreatePacket(_bob), out UInt128 bob)).IsTrue();
		await Assert.That(alice).IsNotEqualTo(bob);
		await Assert.That((ulong)alice).IsEqualTo(0x0123_4567_89AB_CDEFUL);
		await Assert.That(server.TryReadSessionId(CreatePacket(_alice).AsSpan(1), out _)).IsFalse();

		// As short as a packet with a session can be.
		byte[] CreatePacket(string psk)
		{
			byte[] packet = new byte[32];
			BinaryPrimitives.WriteUInt128BigEndian(packet, identityKey.EncryptBlock(header));
			BinaryPrimitives.WriteUInt128BigEndian(packet.AsSpan(16), identityKey.EncryptBlock(CreateKey(psk).IdentityHash ^ header));
			return packet;
		}
	}

	private static ShadowsocksKey CreateKey(string psk)
	{
		return ShadowsocksKey.FromPsk(Method, psk);
	}

	// Reads every key again, as a server that loads its configuration does.
	private static Dictionary<string, ShadowsocksKey> CreateUsers(params string[] psks)
	{
		return psks.ToDictionary(psk => psk, CreateKey);
	}

	private ShadowsocksClient CreateClient()
	{
		return new ShadowsocksClient(CreateKey($"{_identity}:{_alice}"));
	}
}
