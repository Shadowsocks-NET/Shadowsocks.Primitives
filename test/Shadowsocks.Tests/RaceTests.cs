using Shadowsocks.Protocol;
using System.Buffers;
using System.IO.Pipelines;
using System.Net;
using System.Net.Sockets;

namespace Shadowsocks.Tests;

public sealed class RaceTests
{
	[Test]
	[MethodDataSource(typeof(TestPeers), nameof(TestPeers.All))]
	public Task Dispose_DuringCalls(Peers peers)
	{
		return RunAsync(peers, 100);
	}

	[Test]
	[Explicit]
	[Timeout(600_000)]
	[MethodDataSource(typeof(TestPeers), nameof(TestPeers.All))]
	public Task Dispose_DuringCalls_ManyTimes(Peers peers, CancellationToken cancellationToken)
	{
		return RunAsync(peers, 3300).WaitAsync(cancellationToken);
	}

	// Two threads enter, exit and close the same gate at the same time.
	[Test]
	public async Task ExactlyOneReleases()
	{
		DirectionGate gate = default;
		// The barrier counts after each round, and once before the first one.
		int releases = 1;
		int wrongRounds = 0;
		using Barrier barrier = new(2, _ =>
		{
			wrongRounds += releases is 1 ? 0 : 1;
			releases = 0;
			gate = default;
		});

		await Task.WhenAll(Task.Factory.StartNew(Run, TaskCreationOptions.LongRunning), Task.Factory.StartNew(Run, TaskCreationOptions.LongRunning));
		await Assert.That(wrongRounds).IsEqualTo(0);

		void Run()
		{
			for (int i = 0; i < 20_000; ++i)
			{
				barrier.SignalAndWait();

				try
				{
					gate.Enter(typeof(object));
					Release(gate.Exit());
				}
				catch (InvalidOperationException)
				{
					// The other thread is in, or has closed the gate.
				}

				Release(gate.Close() is not null && gate.Exit());
			}

			barrier.SignalAndWait();
		}

		void Release(bool isLast)
		{
			if (isLast)
			{
				Interlocked.Increment(ref releases);
			}
		}
	}

	// Disposes connections while both ends read and write, over pipes and sockets. Each connection carries one byte value, so another one shows a buffer that went back to its pool while it was in use.
	private static Task RunAsync(Peers peers, int count)
	{
		return Parallel.ForEachAsync(Enumerable.Range(0, count), async (index, _) =>
		{
			Random random = new(index);
			Race race = new((byte)(1 + index % byte.MaxValue), random.Next(1, 40_000), random.Next(1, 6));
			(IAsyncDisposable client, IAsyncDisposable server) = index % 2 is 0 ? await race.StartPipesAsync(peers) : await race.StartStreamsAsync(peers);

			await Task.WhenAny(race.Reading, race.Calls);
			Thread.SpinWait(random.Next(3_000));
			await client.DisposeAsync();
			Thread.SpinWait(random.Next(3_000));
			await server.DisposeAsync();
			await race.Calls;
		});
	}

	// One connection: its data, and the calls of both ends, which go on until it ends.
	private sealed class Race(byte value, int length, int readsBeforeDisposal)
	{
		private static readonly ShadowsocksAddress Destination = new("192.0.2.1", 443);

		private readonly byte[] _data = [.. Enumerable.Repeat(value, length)];

		private readonly TaskCompletionSource _reading = new(TaskCreationOptions.RunContinuationsAsynchronously);

		private int _reads;

		public Task Reading => _reading.Task;

		public Task Calls { get; private set; } = Task.CompletedTask;

		public async Task<(IAsyncDisposable Client, IAsyncDisposable Server)> StartPipesAsync(Peers peers)
		{
			(IDuplexPipe near, IDuplexPipe far) = TestPipes.Create(new PipeOptions(pauseWriterThreshold: 20_000, resumeWriterThreshold: 10_000));
			ShadowsocksPipe client = await peers.Client.ConnectAsync(near, Destination);
			ShadowsocksPipe server = await peers.Server.AcceptAsync(far);
			Calls = Task.WhenAll(RepeatAsync(() => WriteAsync(client.Output)), RepeatAsync(() => WriteAsync(server.Output)), ReadAsync(client.Input.AsStream()), ReadAsync(server.Input.AsStream()));
			return (client, server);
		}

		public async Task<(IAsyncDisposable Client, IAsyncDisposable Server)> StartStreamsAsync(Peers peers)
		{
			using TcpListener listener = new(IPAddress.Loopback, 0);
			listener.Start();

			// Closing resets the connection, so that a long run does not use up the ports.
			Socket socket = new(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp) { LingerState = new LingerOption(true, 0) };
			await socket.ConnectAsync(listener.LocalEndpoint);
			ShadowsocksStream client = await peers.Client.ConnectAsync(new NetworkStream(socket, true), Destination);
			ShadowsocksStream server = await peers.Server.AcceptAsync(new NetworkStream(await listener.AcceptSocketAsync(), true));
			Calls = Task.WhenAll(RepeatAsync(() => WriteAsync(client)), RepeatAsync(() => WriteAsync(server)), ReadAsync(client), ReadAsync(server));
			return (client, server);
		}

		private async ValueTask<bool> WriteAsync(PipeWriter writer)
		{
			_ = await writer.WriteAsync(_data);
			writer.Write(_data);
			return await writer.FlushAsync() is { IsCanceled: false, IsCompleted: false };
		}

		private async ValueTask<bool> WriteAsync(Stream stream)
		{
			await stream.WriteAsync(_data);
			return true;
		}

		private Task ReadAsync(Stream stream)
		{
			byte[] buffer = new byte[30_000];

			return RepeatAsync(async () =>
			{
				int length = await stream.ReadAsync(buffer);

				if (buffer.AsSpan(0, length).ContainsAnyExcept(value))
				{
					throw new InvalidDataException("These are bytes of another connection.");
				}

				if (Interlocked.Increment(ref _reads) == readsBeforeDisposal)
				{
					_reading.SetResult();
				}

				return length > 0;
			});
		}

		// Calls until the connection ends, or the call throws what it may throw once its own connection or the other end is disposed. The text is that of the shell: the transport must not be used after its completion.
		// Calls that complete at once would keep a thread of the pool, which the other connections need.
		private static async Task RepeatAsync(Func<ValueTask<bool>> call)
		{
			try
			{
				do
				{
					await Task.Yield();
				}
				while (await call());
			}
			catch (Exception e) when (e is ObjectDisposedException or OperationCanceledException or ShadowsocksException { Error: ShadowsocksError.Truncated } or (IOException and not ShadowsocksException) or InvalidOperationException { Message: "Writing is not allowed after the writer was completed." })
			{
			}
		}
	}
}
