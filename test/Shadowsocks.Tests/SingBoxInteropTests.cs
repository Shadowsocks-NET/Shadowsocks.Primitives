using Shadowsocks.Crypto;
using Shadowsocks.Protocol;
using System.IO.Pipelines;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;

namespace Shadowsocks.Tests;

// Our client against the shadowsocks inbound of sing-box, and the shadowsocks outbound of sing-box against our server.
[SingBoxRequired]
[MethodDataSource(nameof(Configurations))]
public sealed class SingBoxInteropTests(ShadowsocksMethod method, bool withUsers)
{
	private const string DirectOutbound = """{ "type": "direct" }""";

	// What arrives here asks our server for example.com:53, a port for which both sides pad UDP packets.
	private const string DirectInbound = """{ "type": "direct", "listen": "127.0.0.1", "listen_port": 0, "override_address": "example.com", "override_port": 53 }""";

	private const int PayloadLength = 500;

	private static readonly ShadowsocksAddress ForwardedTo = new("example.com", 53);

	// Several chunks of every method.
	private static readonly byte[] Data = RandomNumberGenerator.GetBytes(200_000);

	private readonly string _password = TestPeers.CreatePsk(method);

	private readonly string _userPassword = TestPeers.CreatePsk(method);

	private string ClientPassword => withUsers ? $"{_password}:{_userPassword}" : _password;

	private string Inbound
	{
		get
		{
			string users = withUsers ? $$""", "users": [{ "name": "{{TestPeers.User}}", "password": "{{_userPassword}}" }]""" : "";
			return $$"""{ "type": "shadowsocks", "listen": "127.0.0.1", "listen_port": 0, "method": "{{method}}", "password": "{{_password}}"{{users}} }""";
		}
	}

	public static IEnumerable<(ShadowsocksMethod Method, bool WithUsers)> Configurations()
	{
		return [.. TestPeers.Methods().Select(method => (method, false)), (ShadowsocksMethod.Aead2022Aes128Gcm, true), (ShadowsocksMethod.Aead2022Aes256Gcm, true)];
	}

	[Test]
	[MatrixDataSource]
	public async Task ClientConnectsThroughSingBox([Matrix] bool overPipe, CancellationToken cancellationToken)
	{
		using TcpListener target = new(IPAddress.Loopback, 0);
		target.Start();
		await using SingBox singBox = await SingBox.StartAsync(Inbound, DirectOutbound, cancellationToken);
		using TcpClient tcp = new();
		await tcp.ConnectAsync(singBox.TcpEndPoint, cancellationToken);
		NetworkStream network = tcp.GetStream();
		ShadowsocksClient client = CreateClient();
		ShadowsocksAddress destination = new(target.LocalEndpoint);

		if (overPipe)
		{
			await using ShadowsocksPipe pipe = await client.ConnectAsync(new DuplexPipe(PipeReader.Create(network), PipeWriter.Create(network)), destination, cancellationToken);
			await AssertExchangesAsync(pipe.Input.AsStream(), pipe.Output.AsStream(), AcceptAsync(), cancellationToken);
		}
		else
		{
			await using ShadowsocksStream stream = await client.ConnectAsync(network, destination, cancellationToken);
			await AssertExchangesAsync(stream, stream, AcceptAsync(), cancellationToken);
		}

		async Task<Stream> AcceptAsync()
		{
			return new NetworkStream(await target.AcceptSocketAsync(cancellationToken), true);
		}
	}

	[Test]
	public async Task SingBoxConnectsThroughServer(CancellationToken cancellationToken)
	{
		using TcpListener listener = new(IPAddress.Loopback, 0);
		listener.Start();
		await using SingBox singBox = await SingBox.StartAsync(DirectInbound, Outbound(listener.LocalEndpoint), cancellationToken);
		using TcpClient tcp = new();
		await tcp.ConnectAsync(singBox.TcpEndPoint, cancellationToken);

		await AssertExchangesAsync(tcp.GetStream(), tcp.GetStream(), AcceptAsync(), cancellationToken);

		async Task<Stream> AcceptAsync()
		{
			ShadowsocksStream accepted = await CreateServer().AcceptAsync(new NetworkStream(await listener.AcceptSocketAsync(cancellationToken), true), cancellationToken);
			await Assert.That(accepted.Destination).IsEqualTo(ForwardedTo);
			await Assert.That(accepted.User).IsEqualTo(withUsers ? TestPeers.User : null);
			return accepted;
		}
	}

	[Test]
	public async Task ClientRelaysUdpThroughSingBox(CancellationToken cancellationToken)
	{
		using Socket target = BindUdp();
		using Socket udp = BindUdp();
		await using SingBox singBox = await SingBox.StartAsync(Inbound, DirectOutbound, cancellationToken);
		ShadowsocksClient client = CreateClient();
		using ShadowsocksUdpEncoder encoder = new(client);
		using ShadowsocksUdpDecoder decoder = encoder.CreateResponseDecoder();
		ShadowsocksAddress destination = new(target.LocalEndPoint!);

		for (int i = 0; i < 3; ++i)
		{
			ReadOnlyMemory<byte> packet = Encode(encoder, destination, i);
			await udp.SendToAsync(packet, singBox.UdpEndPoint, cancellationToken);
			(Memory<byte> received, EndPoint peer) = await ReceiveAsync(target, cancellationToken);
			await AssertPayloadAsync(received, i);

			await target.SendToAsync(received, peer, cancellationToken);
			(Memory<byte> response, _) = await ReceiveAsync(udp, cancellationToken);
			await Assert.That(client.TryReadSessionId(response.Span, out _)).IsEqualTo(method.IsAead2022);
			await Assert.That(decoder.Decode(response, out ShadowsocksAddress source, out Memory<byte> payload)).IsEqualTo(ShadowsocksError.None);
			await Assert.That(source).IsEqualTo(destination);
			await AssertPayloadAsync(payload, i);
		}
	}

	[Test]
	public async Task SingBoxRelaysUdpThroughServer(CancellationToken cancellationToken)
	{
		using Socket listener = BindUdp();
		using Socket udp = BindUdp();
		await using SingBox singBox = await SingBox.StartAsync(DirectInbound, Outbound(listener.LocalEndPoint!), cancellationToken);
		ShadowsocksServer server = CreateServer();
		using ShadowsocksUdpDecoder decoder = new(server);
		ShadowsocksUdpEncoder? encoder = null;

		try
		{
			for (int i = 0; i < 3; ++i)
			{
				await udp.SendToAsync(Data.AsMemory(i, PayloadLength), singBox.UdpEndPoint, cancellationToken);
				(Memory<byte> request, EndPoint peer) = await ReceiveAsync(listener, cancellationToken);
				await Assert.That(server.TryReadSessionId(request.Span, out _)).IsEqualTo(method.IsAead2022);
				await Assert.That(decoder.Decode(request, out ShadowsocksAddress destination, out Memory<byte> payload)).IsEqualTo(ShadowsocksError.None);
				await Assert.That(destination).IsEqualTo(ForwardedTo);
				await Assert.That(decoder.User).IsEqualTo(withUsers ? TestPeers.User : null);
				await AssertPayloadAsync(payload, i);

				encoder ??= decoder.CreateResponseEncoder();
				await listener.SendToAsync(Encode(encoder, ForwardedTo, i), peer, cancellationToken);
				(Memory<byte> received, _) = await ReceiveAsync(udp, cancellationToken);
				await AssertPayloadAsync(received, i);
			}
		}
		finally
		{
			encoder?.Dispose();
		}
	}

	private ShadowsocksClient CreateClient()
	{
		return new ShadowsocksClient(ShadowsocksKey.Create(method.Name, ClientPassword));
	}

	private ShadowsocksServer CreateServer()
	{
		ShadowsocksKey key = ShadowsocksKey.Create(method.Name, _password);
		return withUsers ? new ShadowsocksServer(key, new Dictionary<string, ShadowsocksKey> { [TestPeers.User] = ShadowsocksKey.Create(method.Name, _userPassword) }) : new ShadowsocksServer(key);
	}

	private string Outbound(EndPoint server)
	{
		return $$"""{ "type": "shadowsocks", "server": "127.0.0.1", "server_port": {{((IPEndPoint)server).Port}}, "method": "{{method}}", "password": "{{ClientPassword}}" }""";
	}

	private static async Task AssertExchangesAsync(Stream input, Stream output, Task<Stream> accepting, CancellationToken cancellationToken)
	{
		// sing-box may wait for data before it sends its request.
		ValueTask writing = output.WriteAsync(Data, cancellationToken);
		await using Stream accepted = await accepting;
		await AssertReceivesAsync(accepted, cancellationToken);
		await writing;

		writing = accepted.WriteAsync(Data, cancellationToken);
		await AssertReceivesAsync(input, cancellationToken);
		await writing;
	}

	private static async Task AssertReceivesAsync(Stream stream, CancellationToken cancellationToken)
	{
		byte[] received = new byte[Data.Length];
		await stream.ReadExactlyAsync(received, cancellationToken);
		await Assert.That(received).IsSequenceEqualTo(Data);
	}

	private static async Task AssertPayloadAsync(ReadOnlyMemory<byte> payload, int start)
	{
		await Assert.That(payload).IsSequenceEqualTo(new ArraySegment<byte>(Data, start, PayloadLength));
	}

	private static ReadOnlyMemory<byte> Encode(ShadowsocksUdpEncoder encoder, ShadowsocksAddress address, int start)
	{
		byte[] packet = new byte[encoder.GetMaxEncodedLength(address, PayloadLength)];
		return packet.AsMemory(0, encoder.Encode(address, Data.AsSpan(start, PayloadLength), packet));
	}

	private static Socket BindUdp()
	{
		Socket socket = new(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
		socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
		return socket;
	}

	private static async Task<(Memory<byte> Packet, EndPoint Peer)> ReceiveAsync(Socket socket, CancellationToken cancellationToken)
	{
		byte[] buffer = new byte[ushort.MaxValue];
		SocketReceiveFromResult result = await socket.ReceiveFromAsync(buffer, new IPEndPoint(IPAddress.Any, 0), cancellationToken);
		return (buffer.AsMemory(0, result.ReceivedBytes), result.RemoteEndPoint);
	}
}
