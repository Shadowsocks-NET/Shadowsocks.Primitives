using Shadowsocks.Crypto;
using Shadowsocks.Protocol;
using System.Diagnostics.CodeAnalysis;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;

namespace Shadowsocks.Tests;

public sealed class StreamTests
{
	private static readonly ShadowsocksAddress Destination = new("example.com", 443);

	private static readonly Peers Peers = TestPeers.Create(ShadowsocksMethod.Aead2022Aes128Gcm);

	[Test]
	[CombinedDataSources]
	public async Task CarriesDataBothWays([MethodDataSource(typeof(TestPeers), nameof(TestPeers.All))] Peers peers, [Arguments(0, 1, 250_000)] int initialLength)
	{
		(NetworkStream near, NetworkStream far) = await CreateSocketsAsync();
		byte[] sent = RandomNumberGenerator.GetBytes(2 * initialLength);
		Task<ShadowsocksStream> connecting = peers.Client.ConnectAsync(near, Destination, sent.AsMemory(0, initialLength)).AsTask();
		await using ShadowsocksStream server = await peers.Server.AcceptAsync(far);
		Task echoing = CopyAsync(server, server, far);
		await using ShadowsocksStream client = await connecting;
		Task sending = CopyAsync(new MemoryStream(sent, initialLength, initialLength), client, near);
		using MemoryStream received = new();
		await client.CopyToAsync(received);
		await Task.WhenAll(echoing, sending);

		await Assert.That(received.GetBuffer().AsMemory(0, (int)received.Length)).IsSequenceEqualTo(sent);
		await Assert.That((client.Destination, client.User)).IsEqualTo((Destination, null));
		await Assert.That((server.Destination, server.User)).IsEqualTo((Destination, peers.Server.HasUsers ? TestPeers.User : null));

		static async Task CopyAsync(Stream source, Stream destination, NetworkStream transport)
		{
			await source.CopyToAsync(destination);
			transport.Socket.Shutdown(SocketShutdown.Send);
		}
	}

	[Test]
	[SuppressMessage("Performance", "CA1835", Justification = "The overloads are under test.")]
	public async Task ArrayOverloadsTransferTheGivenPart()
	{
		(NetworkStream near, NetworkStream far) = await CreateSocketsAsync();
		ShadowsocksStream client = await Peers.Client.ConnectAsync(near, Destination);
		await using ShadowsocksStream server = await Peers.Server.AcceptAsync(far);
		byte[] sent = [1, 2, 3, 4, 5];
		byte[] received = new byte[5];
		IAsyncResult reading = server.BeginRead(received, 1, 2, null, null);

		await Task.Run(() => server.EndWrite(server.BeginWrite(sent, 4, 1, null, null)));
		await client.WriteAsync(sent, 1, 2, CancellationToken.None);
		await Task.Run(() => client.Write(sent, 3, 1));
		await Assert.That(await Task.Run(() => server.EndRead(reading))).IsEqualTo(2);
		await Assert.That(await Task.Run(() => server.Read(received, 3, 1))).IsEqualTo(1);
		await Assert.That(await client.ReadAsync(received, 4, 1, CancellationToken.None)).IsEqualTo(1);
		await Assert.That(received).IsSequenceEqualTo((byte[])[0, 2, 3, 4, 5]);
		await client.DisposeAsync();
		await Assert.That(client.CanRead).IsFalse();
		await Assert.That(client.CanWrite).IsFalse();
	}

	[Test]
	public async Task OnlyDataIsSentAfterTheRequest()
	{
		TestStream wire = new([]);
		await using ShadowsocksStream client = await Peers.Client.ConnectAsync(wire, Destination);
		TestStream answer = new(wire.Writes[0]);
		await using ShadowsocksStream server = await Peers.Server.AcceptAsync(answer);

		foreach (ShadowsocksStream stream in new[] { client, server })
		{
			await stream.WriteAsync(ReadOnlyMemory<byte>.Empty);
			await stream.FlushAsync();
		}

		await Assert.That((wire.Writes.Count, wire.Flushes)).IsEqualTo((1, 1));
		await Assert.That((answer.Writes.Count, answer.Flushes)).IsEqualTo((0, 0));
	}

	[Test]
	public async Task CanceledTokenChangesNothing()
	{
		TestStream wire = new([]);
		CancellationToken canceled = new(true);

		await Assert.That(async () => await Peers.Client.ConnectAsync(wire, Destination, canceled)).Throws<OperationCanceledException>();
		await Assert.That((wire.Writes.Count, wire.Disposals)).IsEqualTo((0, 0));
		await using ShadowsocksStream client = await Peers.Client.ConnectAsync(wire, Destination);
		await Assert.That(async () => await client.ReadAsync(new byte[1], canceled)).Throws<OperationCanceledException>();
		await Assert.That(async () => await client.WriteAsync(new byte[1], canceled)).Throws<OperationCanceledException>();
		await client.WriteAsync(new byte[1]);
		await Assert.That((wire.Writes.Count, wire.Flushes)).IsEqualTo((2, 2));
	}

	[Test]
	public async Task FailuresLeaveTheTransportAlone()
	{
		TestStream wire = new(RandomNumberGenerator.GetBytes(500)) { WriteFailure = new IOException() };

		await Assert.That(async () => await Peers.Client.ConnectAsync(wire, Destination)).ThrowsExactly<IOException>();
		await Assert.That(async () => await Peers.Server.AcceptAsync(wire)).ThrowsExactly<ShadowsocksException>();
		wire.IsBlocked = true;
		await Assert.That(async () => await Peers.Server.AcceptAsync(wire, new CancellationToken(true))).Throws<OperationCanceledException>();
		await Assert.That((wire.Writes.Count, wire.Flushes, wire.Disposals)).IsEqualTo((1, 0, 0));
	}

	[Test]
	[MatrixDataSource]
	public async Task DisposalSendsNothingAndEndsTheCallsInProgress([Matrix] bool isAsync)
	{
		TestStream wire = new([]);
		ShadowsocksStream client = await Peers.Client.ConnectAsync(wire, Destination);
		wire.IsBlocked = true;
		Task<int> reading = client.ReadAsync(new byte[1]).AsTask();
		Task writing = client.WriteAsync(new byte[1]).AsTask();
		await (isAsync ? client.DisposeAsync().AsTask() : Task.Run(client.Dispose));

		await Assert.That(reading).ThrowsExactly<ObjectDisposedException>();
		await Assert.That(writing).ThrowsExactly<ObjectDisposedException>();
		wire.IsBlocked = false;
		await Assert.That(async () => await client.ReadAsync(new byte[1])).ThrowsExactly<ObjectDisposedException>().WithMessageContaining(nameof(ShadowsocksStream));
		await Assert.That(async () => await client.WriteAsync(new byte[1])).ThrowsExactly<ObjectDisposedException>();
		await Assert.That((wire.Writes.Count, wire.Disposals)).IsEqualTo((2, 1));
	}

	private static async Task<(NetworkStream Client, NetworkStream Server)> CreateSocketsAsync()
	{
		using TcpListener listener = new(IPAddress.Loopback, 0);
		listener.Start();
		Socket client = new(SocketType.Stream, ProtocolType.Tcp);
		await client.ConnectAsync(listener.LocalEndpoint);
		return (new NetworkStream(client, true), new NetworkStream(await listener.AcceptSocketAsync(), true));
	}
}
