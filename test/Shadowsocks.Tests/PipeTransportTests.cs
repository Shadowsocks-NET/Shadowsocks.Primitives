using Shadowsocks.Crypto;
using Shadowsocks.Protocol;
using System.IO.Pipelines;
using System.Security.Cryptography;
using static Shadowsocks.Tests.ConnectionTests;
using static Shadowsocks.Tests.TcpCodecTests;

namespace Shadowsocks.Tests;

public sealed class PipeTransportTests
{
	// With chunks that are longer than a read, and for the 2022 edition longer than the first receive buffer.
	[Test]
	[MethodDataSource(typeof(TestPeers), nameof(TestPeers.All))]
	public async Task NothingOfAReadIsUsedAfterItWasAdvanced(Peers peers)
	{
		byte[] data = RandomNumberGenerator.GetBytes(200_000);
		RecyclingPipeReader reader = new(Encode(new ShadowsocksTcpEncoder(peers.Client, Destination), data).Chunk(9_000));

		Connection server = await AcceptAsync(new PipeTransport(new DuplexPipe(reader, new Pipe().Writer)), peers);

		await Assert.That((await ReadToEndAsync(server)).AsSpan().SequenceEqual(data)).IsTrue();
	}

	[Test]
	[Arguments(1)]
	[Arguments(300)]
	[Arguments(4096)]
	public async Task EveryByteArrivesUnderBackPressure(int segmentSize)
	{
		Peers peers = TestPeers.Create(ShadowsocksMethod.Aead2022Aes128Gcm);
		(IDuplexPipe clientEnd, IDuplexPipe serverEnd) = TestPipes.Create(new PipeOptions(pauseWriterThreshold: 16_000, resumeWriterThreshold: 8_000, minimumSegmentSize: segmentSize));
		byte[] data = RandomNumberGenerator.GetBytes(400_000);

		Task writing = Task.Run(async () =>
		{
			Connection client = CreateClient(new PipeTransport(clientEnd), peers);
			Random random = new(segmentSize);

			for (int length, position = 0; position < data.Length; position += length)
			{
				length = Math.Min(random.Next(1, 4000), data.Length - position);
				await client.WriteAsync(data.AsMemory(position, length), true, default);
			}

			client.CloseWriting(null);
		});
		byte[] received = await ReadToEndAsync(await AcceptAsync(new PipeTransport(serverEnd), peers));
		await writing;

		await Assert.That(received.AsSpan().SequenceEqual(data)).IsTrue();
	}

	[Test]
	public async Task ReadThatSomebodyElseCanceledThrowsAndLosesNothing()
	{
		Peers peers = TestPeers.Create(ShadowsocksMethod.Aead2022Aes128Gcm);
		(IDuplexPipe clientEnd, IDuplexPipe serverEnd) = TestPipes.Create();
		await CreateClient(new PipeTransport(clientEnd), peers).WriteAsync(new byte[5], true, default);
		serverEnd.Input.CancelPendingRead();

		await Assert.That(async () => await AcceptAsync(new PipeTransport(serverEnd), peers)).ThrowsExactly<OperationCanceledException>();
		await Assert.That(await (await AcceptAsync(new PipeTransport(serverEnd), peers)).ReadAsync(new byte[10], default)).IsEqualTo(5);
	}

	// It is a failure like any other, and no canceled read that could be tried again.
	[Test]
	public async Task PipeCompletedWithACancellationThrowsIt()
	{
		(IDuplexPipe clientEnd, IDuplexPipe serverEnd) = TestPipes.Create();
		OperationCanceledException failure = new();
		await serverEnd.Output.CompleteAsync(failure);
		Connection client = CreateClient(new PipeTransport(clientEnd), TestPeers.Create(ShadowsocksMethod.Aes128Gcm));

		OperationCanceledException? exception = await Assert.That(async () => await client.ReadAsync(new byte[1], default)).ThrowsExactly<OperationCanceledException>();

		await Assert.That(exception).IsSameReferenceAs(failure);
	}

	[Test]
	public async Task ClosingEndsTheCallsInProgressAndCompletesThePipe()
	{
		(IDuplexPipe clientEnd, IDuplexPipe serverEnd) = TestPipes.Create(new PipeOptions(pauseWriterThreshold: 100, resumeWriterThreshold: 50));
		ShadowsocksTcpEncoder request = new(TestPeers.Create(ShadowsocksMethod.Aead2022Aes128Gcm).Client, Destination);
		Connection client = CreateClient(new PipeTransport(clientEnd), request);
		ValueTask<FlushResult> flush = client.WriteAsync(new byte[1000], true, default);
		ValueTask<int> read = client.ReadAsync(new byte[1], default);

		client.CloseReading();
		client.CloseWriting(new TimeoutException());

		await Assert.That(async () => await read).ThrowsExactly<OperationCanceledException>();
		await Assert.That((await flush).IsCanceled).IsTrue();
		await Assert.That((await serverEnd.Output.FlushAsync()).IsCompleted).IsTrue();
		await Assert.That(async () => await serverEnd.Input.ReadAsync()).ThrowsExactly<TimeoutException>();
		await Assert.That(() => request.Encode([], new byte[100], out _, out _)).ThrowsExactly<ObjectDisposedException>();
	}

	// A writer over a stream throws if it is canceled after it was completed, as by a flush that ends meanwhile.
	[Test]
	public async Task PipeIsCompletedAfterItsFlushWasCanceled()
	{
		InlineWriter writer = new();
		Connection client = CreateClient(new PipeTransport(new DuplexPipe(new Pipe().Reader, writer)), TestPeers.Create(ShadowsocksMethod.Aead2022Aes128Gcm));
		ValueTask<FlushResult> flush = client.WriteAsync(new byte[1], true, default);

		client.CloseWriting(null);
		await flush;

		await Assert.That(string.Join(", ", writer.Events)).IsEqualTo("canceled, completed");
	}

	// Its flush ends on the thread that cancels it, before the cancellation returns.
	private sealed class InlineWriter : PipeWriter
	{
		private readonly TaskCompletionSource<FlushResult> _flush = new();

		public List<string> Events { get; } = [];

		public override void Advance(int bytes)
		{
		}

		public override Memory<byte> GetMemory(int sizeHint = 0)
		{
			return new byte[sizeHint];
		}

		public override Span<byte> GetSpan(int sizeHint = 0)
		{
			return new byte[sizeHint];
		}

		public override ValueTask<FlushResult> FlushAsync(CancellationToken cancellationToken = default)
		{
			return new ValueTask<FlushResult>(_flush.Task);
		}

		public override void CancelPendingFlush()
		{
			_flush.SetResult(new FlushResult(true, false));
			Events.Add("canceled");
		}

		public override void Complete(Exception? exception = null)
		{
			Events.Add("completed");
		}
	}
}
