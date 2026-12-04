using Shadowsocks.Protocol;
using System.Buffers;
using System.IO.Pipelines;
using System.Net;

namespace Shadowsocks.Tests;

// The steady state, on the thread that measures, which does all the work.
public sealed class AllocationTests
{
	private static readonly ShadowsocksAddress Destination = new("example.com", 53);

	private static readonly byte[] Payload = new byte[1000];

	// The encrypting methods before the 2022 edition create a cipher for every packet.
	public static IEnumerable<Func<Peers>> PeersWithoutCipherPerPacket()
	{
		return TestPeers.All().Where(create => create().Client.Key.Method is { IsAead2022: true } or { KeySize: 0 });
	}

	[Test]
	public async Task IPAddresses_AllocateNothing()
	{
		SocketAddress socketAddress = new IPEndPoint(IPAddress.IPv6Loopback, 80).Serialize();
		byte[] encoded = new byte[ShadowsocksAddress.MaxEncodedLength];

		long allocated = Measure(() =>
		{
			_ = new ShadowsocksAddress(socketAddress).Encode(encoded);

			if (ShadowsocksAddress.Decode(encoded, out ShadowsocksAddress address, out _) is not OperationStatus.Done || !address.TryCopyTo(socketAddress))
			{
				throw new InvalidOperationException("The address is not converted.");
			}
		});

		await Assert.That(allocated).IsEqualTo(0);
	}

	[Test]
	[MethodDataSource(nameof(PeersWithoutCipherPerPacket))]
	public async Task UdpPackets_AllocateNothing(Peers peers)
	{
		byte[] packet = new byte[2 * Payload.Length];
		using ShadowsocksUdpEncoder requestEncoder = new(peers.Client);
		using ShadowsocksUdpDecoder requestDecoder = new(peers.Server);
		Pass(requestEncoder, requestDecoder, false);
		using ShadowsocksUdpEncoder responseEncoder = requestDecoder.CreateResponseEncoder();
		using ShadowsocksUdpDecoder responseDecoder = requestEncoder.CreateResponseDecoder();

		long allocated = Measure(() =>
		{
			Pass(requestEncoder, requestDecoder, false);
			Pass(responseEncoder, responseDecoder, true);
		});

		await Assert.That(allocated).IsEqualTo(0);

		void Pass(ShadowsocksUdpEncoder encoder, ShadowsocksUdpDecoder decoder, bool isResponse)
		{
			int length = encoder.Encode(Destination, Payload, packet);
			_ = isResponse ? peers.Client.TryReadSessionId(packet.AsSpan(0, length), out _) : peers.Server.TryReadSessionId(packet.AsSpan(0, length), out _);

			ShadowsocksError error = decoder.Decode(packet.AsMemory(0, length), out _, out _);

			if (error is not ShadowsocksError.None)
			{
				throw new ShadowsocksException(error);
			}
		}
	}

#if DEBUG
	[Skip("In Debug, the state machine of an async method is a class.")]
#endif
	[Test]
	[MethodDataSource(typeof(TestPeers), nameof(TestPeers.All))]
	public async Task PipeCalls_AllocateNothing(Peers peers)
	{
		// A read waits, and the pipe resumes it on the thread that writes.
		(IDuplexPipe near, IDuplexPipe far) = TestPipes.Create(new PipeOptions(readerScheduler: PipeScheduler.Inline, writerScheduler: PipeScheduler.Inline, useSynchronizationContext: false));
		await using ShadowsocksPipe client = await peers.Client.ConnectAsync(near, Destination);
		await using ShadowsocksPipe server = await peers.Server.AcceptAsync(far);

		long allocated = Measure(() =>
		{
			ValueTask<ReadResult> reading = server.Input.ReadAtLeastAsync(2 * Payload.Length);
			_ = Complete(client.Output.WriteAsync(Payload));
			client.Output.Write(Payload);
			_ = Complete(client.Output.FlushAsync());
			server.Input.AdvanceTo(Complete(reading).Buffer.End);
		});

		await Assert.That(allocated).IsEqualTo(0);
	}

#if DEBUG
	[Skip("In Debug, the state machine of an async method is a class.")]
#endif
	[Test]
	[MethodDataSource(typeof(TestPeers), nameof(TestPeers.All))]
	public async Task StreamCalls_AllocateNothing(Peers peers)
	{
		// The read of a PipeReader as a stream allocates when it waits, so here nothing waits.
		Pipe pipe = new();
		byte[] buffer = new byte[Payload.Length];
		await using ShadowsocksStream client = await peers.Client.ConnectAsync(pipe.Writer.AsStream(), Destination);
		await using ShadowsocksStream server = await peers.Server.AcceptAsync(pipe.Reader.AsStream());

		long allocated = Measure(() =>
		{
			Complete(client.WriteAsync(Payload));
			Complete(server.ReadExactlyAsync(buffer));
			client.Write(Payload);
			server.ReadExactly(buffer);
		});

		await Assert.That(allocated).IsEqualTo(0);
	}

	// The least of several runs, as the JIT, a collection or a trimmed pool add to some of them.
	private static long Measure(Action action)
	{
		return Enumerable.Range(0, 20).Min(_ =>
		{
			long before = GC.GetAllocatedBytesForCurrentThread();

			for (int i = 0; i < 50; ++i)
			{
				action();
			}

			return GC.GetAllocatedBytesForCurrentThread() - before;
		});
	}

	private static void Complete(ValueTask task)
	{
		if (!task.IsCompleted)
		{
			throw new InvalidOperationException("The call waits.");
		}

		task.GetAwaiter().GetResult();
	}

	private static T Complete<T>(ValueTask<T> task)
	{
		return task.IsCompleted ? task.Result : throw new InvalidOperationException("The call waits.");
	}
}
