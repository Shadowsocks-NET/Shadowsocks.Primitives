using Shadowsocks.Crypto;
using Shadowsocks.Protocol;
using System.Buffers;
using System.IO.Pipelines;
using System.Security.Cryptography;
using System.Text;

namespace Shadowsocks.Tests;

public sealed class PipeTests
{
	private static readonly ShadowsocksAddress Target = new("example.com", 443);

	// A request of this method is short enough for CreateNarrow.
	private static readonly Peers Peers = TestPeers.Create(ShadowsocksMethod.Aes128Gcm);

	[Test]
	[CombinedDataSources]
	public async Task CarriesDataBothWays([MethodDataSource(typeof(TestPeers), nameof(TestPeers.All))] Peers peers, [Arguments(0, 1, 250_000)] int initialLength)
	{
		(IDuplexPipe near, IDuplexPipe far) = TestPipes.Create();
		byte[] sent = RandomNumberGenerator.GetBytes(3 * initialLength);
		await using ShadowsocksPipe client = await peers.Client.ConnectAsync(near, Target, sent.AsMemory(0, initialLength));
		await using ShadowsocksPipe server = await peers.Server.AcceptAsync(far);

		// The second part is gathered before the third one.
		client.Output.Write(sent.AsSpan(initialLength, initialLength));
		await client.Output.WriteAsync(sent.AsMemory(2 * initialLength));
		await client.Output.CompleteAsync();
		await server.Input.CopyToAsync(server.Output);
		await server.Output.CompleteAsync();
		using MemoryStream received = new();
		await client.Input.CopyToAsync(received);

		await Assert.That(received.ToArray().SequenceEqual(sent)).IsTrue();
		await Assert.That((client.Destination, client.User)).IsEqualTo((Target, null));
		await Assert.That((server.Destination, server.User)).IsEqualTo((Target, peers.Server.HasUsers ? TestPeers.User : null));
	}

	[Test]
	[Arguments("aes-128-gcm", 13)]
	[Arguments("2022-blake3-aes-128-gcm", 4)]
	public async Task FlushSendsAsFewChunksAsPossibleAtOnce(string method, int chunks)
	{
		TestStream wire = new([]);
		ShadowsocksClient client = new(ShadowsocksKey.Create(method, Convert.ToBase64String(new byte[16])));
		await using ShadowsocksPipe pipe = await client.ConnectAsync(new DuplexPipe(PipeReader.Create(wire), PipeWriter.Create(wire)), Target);
		wire.Writes.Clear();

		for (int i = 0; i < 50; ++i)
		{
			_ = pipe.Output.GetSpan(4000);
			pipe.Output.Advance(4000);
		}

		await Assert.That(pipe.Output.UnflushedBytes).IsEqualTo(200_000);
		await pipe.Output.FlushAsync();
		await Assert.That(wire.Writes.Sum(write => write.Length)).IsEqualTo(200_000 + chunks * (sizeof(ushort) + 2 * AeadEncryptor.TagSize));

		// One for the request and one for the data.
		await Assert.That(wire.Flushes).IsEqualTo(2);
	}

	// The header of the request is then longer than what one write usually takes. Run elsewhere, as a write that gets nowhere would not return.
	[Test]
	public async Task RequestWithAChainOfManyIdentityKeysGoesOutWhole()
	{
		const int identityKeys = 8200;
		using ShadowsocksKey key = ShadowsocksKey.FromPsk(ShadowsocksMethod.Aead2022Aes128Gcm, string.Join(':', Enumerable.Repeat("AAECAwQFBgcICQoLDA0ODw==", identityKeys + 1)));
		(IDuplexPipe near, IDuplexPipe far) = TestPipes.Create();
		_ = await Task.Run(async () => await new ShadowsocksClient(key).ConnectAsync(near, Target)).WaitAsync(TimeSpan.FromSeconds(10));
		ReadResult result = await far.Input.ReadAsync();

		await Assert.That(result.Buffer.Length).IsGreaterThan(identityKeys * 16);
	}

	[Test]
	public async Task EmptyFlushSendsNothingAndReturnsTheStateOfTheTransport()
	{
		(IDuplexPipe near, IDuplexPipe far) = TestPipes.Create();
		(ShadowsocksPipe client, ShadowsocksPipe server) = await ConnectAsync(near, far);

		await Assert.That((await client.Output.FlushAsync()).IsCompleted || (await server.Output.FlushAsync()).IsCompleted).IsFalse();
		await Assert.That(near.Input.TryRead(out _) || far.Input.TryRead(out _)).IsFalse();
		await server.Input.CompleteAsync();
		await Assert.That((await client.Output.FlushAsync()).IsCompleted).IsTrue();
	}

	[Test]
	public async Task CanceledTokenKeepsWhatWasWritten()
	{
		(IDuplexPipe near, IDuplexPipe far) = TestPipes.Create();
		(ShadowsocksPipe client, ShadowsocksPipe server) = await ConnectAsync(near, far);
		CancellationToken canceled = new(true);

		await Assert.That(async () => await client.Output.WriteAsync("x"u8.ToArray(), canceled)).Throws<OperationCanceledException>();
		client.Output.Write("1"u8);
		await Assert.That(async () => await client.Output.WriteAsync("x"u8.ToArray(), canceled)).Throws<OperationCanceledException>();
		await Assert.That(async () => await client.Output.FlushAsync(canceled)).Throws<OperationCanceledException>();
		await client.Output.WriteAsync("2"u8.ToArray());
		await Assert.That(await ReceiveAsync(server.Input, 2)).IsEqualTo("12");
	}

	[Test]
	public async Task CanceledReadLosesNothing()
	{
		(IDuplexPipe near, IDuplexPipe far) = TestPipes.Create();
		(ShadowsocksPipe client, ShadowsocksPipe server) = await ConnectAsync(near, far);
		Task<ReadResult> reading = client.Input.ReadAsync().AsTask();
		client.Input.CancelPendingRead();

		await Assert.That((await reading).IsCanceled).IsTrue();
		client.Input.AdvanceTo((await reading).Buffer.End);
		await server.Output.WriteAsync("1"u8.ToArray());
		await Assert.That(await ReceiveAsync(client.Input, 1)).IsEqualTo("1");
	}

	[Test]
	public async Task CanceledFlushLosesNothingOverAPipe()
	{
		(IDuplexPipe near, IDuplexPipe far) = CreateNarrow();
		(ShadowsocksPipe client, ShadowsocksPipe server) = await ConnectAsync(near, far);
		Task<FlushResult> flushing = client.Output.WriteAsync(new byte[1000]).AsTask();
		client.Output.CancelPendingFlush();

		await Assert.That((await flushing).IsCanceled).IsTrue();
		flushing = client.Output.WriteAsync(new byte[1]).AsTask();
		await Assert.That((await ReceiveAsync(server.Input, 1001)).Length).IsEqualTo(1001);
		await Assert.That((await flushing).IsCanceled).IsFalse();
	}

	[Test]
	[MatrixDataSource]
	public async Task CanceledFlushEndsTheDirectionOverAStream([Matrix] bool isWrapped)
	{
		TestStream wire = new([]);
		PipeWriter output = PipeWriter.Create(wire);
		ShadowsocksPipe client = await Peers.Client.ConnectAsync(new DuplexPipe(PipeReader.Create(wire), isWrapped ? new ForwardingPipeWriter(output) : output), Target);
		wire.IsBlocked = true;
		Task<FlushResult> flushing = client.Output.WriteAsync(new byte[1000]).AsTask();
		client.Output.CancelPendingFlush();

		await Assert.That((await flushing).IsCanceled).IsTrue();
		wire.IsBlocked = false;
		await Assert.That(async () => await client.Output.WriteAsync(new byte[1])).ThrowsExactly<IOException>();
		await client.DisposeAsync();

		// Not again what the canceled flush did not finish.
		await Assert.That(wire.Writes.Count).IsEqualTo(2);
	}

	[Test]
	public async Task CompletingAfterACanceledFlushSendsEverythingOverAPipe()
	{
		(IDuplexPipe near, IDuplexPipe far) = TestPipes.Create();
		(ShadowsocksPipe client, ShadowsocksPipe server) = await ConnectAsync(near, far);
		client.Output.Write("12"u8);
		client.Output.CancelPendingFlush();
		await client.Output.CompleteAsync();

		await Assert.That(await ReceiveAsync(server.Input, 3)).IsEqualTo("12");
	}

	[Test]
	[MatrixDataSource]
	public async Task CompletingReportsWhatACanceledFlushLostOverAStream([Matrix] bool dispose)
	{
		TestStream wire = new([]);

		// Disposal completes the input first, which would otherwise dispose the stream and end the write before the flush is canceled.
		ShadowsocksPipe client = await Peers.Client.ConnectAsync(new DuplexPipe(PipeReader.Create(wire, new StreamPipeReaderOptions(leaveOpen: true)), PipeWriter.Create(wire)), Target);
		int writes = wire.Writes.Count;
		wire.IsBlocked = true;
		client.Output.Write("12"u8);

		if (!dispose)
		{
			client.Output.CancelPendingFlush();
		}

		Task completing = client.Output.CompleteAsync().AsTask();

		if (dispose)
		{
			await client.DisposeAsync();
		}

		await Assert.That(async () => await completing).ThrowsExactly<IOException>();
		await client.DisposeAsync();

		// Not again what the canceled flush did not finish.
		await Assert.That(wire.Writes.Count).IsEqualTo(writes + 1);
	}

	[Test]
	[MatrixDataSource]
	public async Task FlushThatItsTokenCancelsEndsTheDirection([Matrix] bool isAsync)
	{
		(IDuplexPipe near, IDuplexPipe far) = CreateNarrow();
		(ShadowsocksPipe client, _) = await ConnectAsync(near, far);
		using CancellationTokenSource cancellation = new();
		Task<FlushResult> flushing = client.Output.WriteAsync(new byte[1000], cancellation.Token).AsTask();
		await cancellation.CancelAsync();

		await Assert.That(async () => await flushing).Throws<OperationCanceledException>();
		await Assert.That(async () => await client.Output.WriteAsync(new byte[1])).ThrowsExactly<IOException>();
		await CompleteAsync(client.Output, isAsync);
		await Assert.That(async () => await far.Input.CopyToAsync(Stream.Null)).ThrowsExactly<IOException>();
	}

	[Test]
	[MatrixDataSource]
	public async Task CompletingOutputSendsWhatWasWrittenAndHalfCloses([Matrix] bool isAsync)
	{
		(IDuplexPipe near, IDuplexPipe far) = TestPipes.Create();
		(ShadowsocksPipe client, ShadowsocksPipe server) = await ConnectAsync(near, far);
		client.Output.Write("12"u8);
		await CompleteAsync(client.Output, isAsync);

		await Assert.That(await ReceiveAsync(server.Input, 3)).IsEqualTo("12");
		await Assert.That(() => client.Output.GetMemory()).ThrowsExactly<InvalidOperationException>();
		await Assert.That(async () => await client.Output.WriteAsync(new byte[1])).ThrowsExactly<InvalidOperationException>();
		await server.Output.WriteAsync("3"u8.ToArray());
		await Assert.That(await ReceiveAsync(client.Input, 1)).IsEqualTo("3");
	}

	[Test]
	public async Task CompleteDoesNotWaitForTheReader()
	{
		(IDuplexPipe near, IDuplexPipe far) = CreateNarrow();
		(ShadowsocksPipe client, ShadowsocksPipe server) = await ConnectAsync(near, far);
		client.Output.Write(new byte[1000]);
		await CompleteAsync(client.Output, false);

		await Assert.That((await ReceiveAsync(server.Input, 1001)).Length).IsEqualTo(1000);
	}

	[Test]
	[MatrixDataSource]
	public async Task CompletingOutputWithAnExceptionPassesItOnAndSendsNothing([Matrix] bool isAsync)
	{
		// The read would end with the data before the pipe is completed.
		(IDuplexPipe near, IDuplexPipe far) = TestPipes.Create(new PipeOptions(readerScheduler: PipeScheduler.Inline));
		(ShadowsocksPipe client, _) = await ConnectAsync(near, far);
		Task<ReadResult> reading = far.Input.ReadAsync().AsTask();
		client.Output.Write("1"u8);
		await CompleteAsync(client.Output, isAsync, new TimeoutException());

		await Assert.That(async () => await reading).ThrowsExactly<TimeoutException>();
	}

	[Test]
	[MatrixDataSource]
	public async Task DisposalEndsTheCallsInProgress([Matrix] bool gather)
	{
		(IDuplexPipe near, IDuplexPipe far) = CreateNarrow();
		(ShadowsocksPipe client, ShadowsocksPipe server) = await ConnectAsync(near, far);
		Task<ReadResult> reading = client.Input.ReadAsync().AsTask();
		Task<FlushResult> flushing;

		if (gather)
		{
			client.Output.Write(new byte[1000]);
			flushing = client.Output.FlushAsync().AsTask();
		}
		else
		{
			flushing = client.Output.WriteAsync(new byte[1000]).AsTask();
		}

		await client.DisposeAsync();
		await client.DisposeAsync();

		await Assert.That(async () => await reading).Throws<OperationCanceledException>();
		await Assert.That((await flushing).IsCanceled).IsTrue();
		await Assert.That(async () => await client.Input.ReadAsync()).ThrowsExactly<ObjectDisposedException>().WithMessageContaining(nameof(ShadowsocksPipe));

		// The pipe has everything, so the data ends normally.
		await Assert.That((await ReceiveAsync(server.Input, 1001)).Length).IsEqualTo(1000);
		await Assert.That((await server.Output.WriteAsync(new byte[1])).IsCompleted).IsTrue();
	}

	[Test]
	public async Task DisposalDuringCompletionKeepsWhatThePipeHas()
	{
		(IDuplexPipe near, IDuplexPipe far) = CreateNarrow();
		(ShadowsocksPipe client, ShadowsocksPipe server) = await ConnectAsync(near, far);
		client.Output.Write(new byte[1000]);
		Task completing = client.Output.CompleteAsync().AsTask();
		await client.DisposeAsync();

		await completing;
		await Assert.That((await ReceiveAsync(server.Input, 1001)).Length).IsEqualTo(1000);
	}

	[Test]
	[MatrixDataSource]
	public async Task DisposalCompletesTheTransportWithAnExceptionOnlyIfDataIsLost([Matrix] bool flush)
	{
		(IDuplexPipe near, IDuplexPipe far) = TestPipes.Create();
		(ShadowsocksPipe client, ShadowsocksPipe server) = await ConnectAsync(near, far);
		client.Output.Write("1"u8);

		if (flush)
		{
			await client.Output.FlushAsync();
		}

		await client.DisposeAsync();

		if (flush)
		{
			await Assert.That(await ReceiveAsync(server.Input, 2)).IsEqualTo("1");
		}
		else
		{
			await Assert.That(async () => await server.Input.ReadAsync()).ThrowsExactly<IOException>();
		}

		await Assert.That(() => client.Output.GetMemory()).ThrowsExactly<InvalidOperationException>();
		await client.Output.CompleteAsync();
	}

	// The flush has taken what was written, but the connection has not taken the direction yet.
	[Test]
	[MatrixDataSource]
	public async Task DisposalDuringAFlushLosesNothingUnnoticed([Matrix] bool complete)
	{
		(IDuplexPipe near, IDuplexPipe far) = TestPipes.Create();
		DisposingConnection connection = new(ConnectionTests.CreateClient(new PipeTransport(near), Peers));
		connection.Pipe.Output.Write("1"u8);

		await Assert.That(async () => await (complete ? connection.Pipe.Output.CompleteAsync().AsTask() : connection.Pipe.Output.FlushAsync().AsTask())).ThrowsExactly<ObjectDisposedException>();
		await Assert.That(async () => await far.Input.ReadAsync()).ThrowsExactly<IOException>();
	}

	[Test]
	public async Task FailedConnectLeavesTheTransportOpen()
	{
		(IDuplexPipe near, IDuplexPipe far) = CreateNarrow();

		// Before anything was sent.
		await Assert.That(async () => await Peers.Client.ConnectAsync(near, Target, new CancellationToken(true))).Throws<OperationCanceledException>();
		await Assert.That(far.Input.TryRead(out _)).IsFalse();

		// On the way, by the token and through the pipe.
		using CancellationTokenSource cancellation = new();
		Task<ShadowsocksPipe> connecting = Peers.Client.ConnectAsync(near, Target, new byte[1000], cancellation.Token).AsTask();
		await cancellation.CancelAsync();
		await Assert.That(async () => await connecting).Throws<OperationCanceledException>();
		Task<ShadowsocksPipe> flushing = Peers.Client.ConnectAsync(near, Target, new byte[1000]).AsTask();
		near.Output.CancelPendingFlush();
		await Assert.That(async () => await flushing).Throws<OperationCanceledException>();

		// Nobody reads.
		await far.Input.CompleteAsync();
		await Assert.That(async () => await Peers.Client.ConnectAsync(near, Target)).ThrowsExactly<IOException>();

		await Assert.That((await near.Output.WriteAsync(new byte[1])).IsCompleted).IsTrue();
		await Assert.That((await far.Output.WriteAsync(new byte[1])).IsCompleted).IsFalse();
	}

	[Test]
	public async Task FailedAcceptLeavesTheTransportAlone()
	{
		(IDuplexPipe near, IDuplexPipe far) = TestPipes.Create();

		await Assert.That(async () => await Peers.Server.AcceptAsync(far, new CancellationToken(true))).Throws<OperationCanceledException>();
		await near.Output.WriteAsync(new byte[500]);
		await Assert.That(async () => await Peers.Server.AcceptAsync(far)).ThrowsExactly<ShadowsocksException>();
		await Assert.That(near.Input.TryRead(out _)).IsFalse();
		await Assert.That((await near.Output.WriteAsync(new byte[1])).IsCompleted).IsFalse();
	}

	// A flush of more than a request waits until it was read.
	private static (IDuplexPipe Client, IDuplexPipe Server) CreateNarrow()
	{
		return TestPipes.Create(new PipeOptions(pauseWriterThreshold: 100, resumeWriterThreshold: 50));
	}

	private static async Task<(ShadowsocksPipe Client, ShadowsocksPipe Server)> ConnectAsync(IDuplexPipe near, IDuplexPipe far)
	{
		return (await Peers.Client.ConnectAsync(near, Target), await Peers.Server.AcceptAsync(far));
	}

	// Returns what is there once it has this length, or less at the end.
	private static async Task<string> ReceiveAsync(PipeReader reader, int length)
	{
		ReadResult result = await reader.ReadAtLeastAsync(length);
		string text = Encoding.ASCII.GetString(result.Buffer);
		reader.AdvanceTo(result.Buffer.End);
		return text;
	}

	private static Task CompleteAsync(PipeWriter writer, bool isAsync, Exception? exception = null)
	{
		return isAsync ? writer.CompleteAsync(exception).AsTask() : Task.Run(() => writer.Complete(exception));
	}

	private sealed class DisposingConnection : Connection
	{
		private readonly Connection _inner;

		public DisposingConnection(Connection inner)
		{
			_inner = inner;
			Pipe = new ShadowsocksPipe(this);
		}

		public ShadowsocksPipe Pipe { get; }

		public override ShadowsocksAddress Destination => _inner.Destination;

		public override string? User => _inner.User;

		public override ValueTask<int> ReadAsync(Memory<byte> destination, CancellationToken cancellationToken)
		{
			return _inner.ReadAsync(destination, cancellationToken);
		}

		public override async ValueTask<FlushResult> WriteAsync(ReadOnlyMemory<byte> source, bool flush, CancellationToken cancellationToken)
		{
			await Pipe.DisposeAsync();
			return await _inner.WriteAsync(source, flush, cancellationToken);
		}

		public override bool IsWritingBroken => _inner.IsWritingBroken;

		public override void CancelWrite()
		{
			_inner.CancelWrite();
		}

		public override void CloseReading()
		{
			_inner.CloseReading();
		}

		public override void CloseWriting(Exception? exception)
		{
			_inner.CloseWriting(exception);
		}
	}

	// Overrides only what it must, so it cannot tell how many bytes are not flushed.
	private sealed class ForwardingPipeWriter(PipeWriter inner) : PipeWriter
	{
		public override void Advance(int bytes)
		{
			inner.Advance(bytes);
		}

		public override void CancelPendingFlush()
		{
			inner.CancelPendingFlush();
		}

		public override void Complete(Exception? exception = null)
		{
			inner.Complete(exception);
		}

		public override ValueTask<FlushResult> FlushAsync(CancellationToken cancellationToken = default)
		{
			return inner.FlushAsync(cancellationToken);
		}

		public override Memory<byte> GetMemory(int sizeHint = 0)
		{
			return inner.GetMemory(sizeHint);
		}

		public override Span<byte> GetSpan(int sizeHint = 0)
		{
			return inner.GetSpan(sizeHint);
		}
	}
}
