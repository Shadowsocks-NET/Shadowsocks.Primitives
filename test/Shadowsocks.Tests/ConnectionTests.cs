using Shadowsocks.Crypto;
using Shadowsocks.Protocol;
using System.Buffers;
using System.IO.Pipelines;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using static Shadowsocks.Tests.TcpCodecTests;

namespace Shadowsocks.Tests;

// The kernel without a shell. The helpers at the end serve PipeTransportTests too.
public sealed class ConnectionTests
{
	internal static readonly ShadowsocksAddress Destination = new("example.com", 443);

	[Test]
	[MethodDataSource(typeof(TestPeers), nameof(TestPeers.All))]
	public async Task RequestAndAWriteOf64KiBAreOneWriteEach(Peers peers)
	{
		TestStream stream = new([]);
		TestStream piped = new([]);
		Connection overStream = CreateClient(new StreamTransport(stream), peers);
		Connection overPipe = CreateClient(new PipeTransport(new DuplexPipe(PipeReader.Create(piped), PipeWriter.Create(piped))), peers);

		foreach (int length in (int[])[30_000, 64 * 1024])
		{
			await overStream.WriteAsync(new byte[length], true, default);
			await overPipe.WriteAsync(new byte[length], true, default);
		}

		await Assert.That((stream.Writes.Count, stream.Flushes)).IsEqualTo((2, 2));
		await Assert.That((piped.Writes.Count, piped.Flushes)).IsEqualTo((2, 2));
	}

	// Also not before the request.
	[Test]
	[MethodDataSource(typeof(TestPeers), nameof(TestPeers.All))]
	public async Task EndIsCleanOnlyBetweenChunks(Peers peers)
	{
		ShadowsocksException? exception = await Assert.That(async () => await AcceptAsync(new StreamTransport(new TestStream([])), peers)).ThrowsExactly<ShadowsocksException>();
		await Assert.That(exception?.Error).IsEqualTo(ShadowsocksError.Truncated);

		(ShadowsocksTcpEncoder request, ShadowsocksTcpEncoder response) = Connect(peers);
		byte[][] chunks = [Encode(response, "first"u8), Encode(response, "second"u8), Encode(response, "x"u8)];
		byte[] bytes = [.. chunks.SelectMany(chunk => chunk)];
		ShadowsocksMethod method = peers.Client.Key.Method;

		// A response before the 2022 edition may end after its salt.
		IEnumerable<int> expected = method.Category switch
		{
			ShadowsocksMethodCategory.None => Enumerable.Range(0, bytes.Length + 1),
			ShadowsocksMethodCategory.Aead => [0, method.KeySize, chunks[0].Length, chunks[0].Length + chunks[1].Length, bytes.Length],
			_ => [0, chunks[0].Length, chunks[0].Length + chunks[1].Length, bytes.Length]
		};
		List<int> clean = [];

		for (int end = 0; end <= bytes.Length; ++end)
		{
			Connection connection = CreateClient(new StreamTransport(new TestStream(bytes.AsSpan(0, end).ToArray())), request);

			try
			{
				_ = await ReadToEndAsync(connection);
				clean.Add(end);
			}
			catch (ShadowsocksException e) when (e.Error is ShadowsocksError.Truncated)
			{
			}
		}

		await Assert.That(string.Join(' ', clean)).IsEqualTo(string.Join(' ', expected));
	}

	// A server that reads on after a short first read would show a probe how much it needs.
	[Test]
	[MatrixDataSource]
	public async Task OneReadDecidesARequestOfThe2022Edition([Matrix] bool withUsers)
	{
		Peers peers = TestPeers.Create(ShadowsocksMethod.Aead2022Aes128Gcm, withUsers);
		byte[] request = Encode(new ShadowsocksTcpEncoder(peers.Client, Destination), "data"u8);
		ShadowsocksTcpDecoder decoder = new(peers.Server);
		int required = decoder.RequiredLength;
		TestStream tooShort = new(request, required - 1);
		Connection<StreamTransport> rejected = new(new StreamTransport(tooShort), decoder);
		byte[] buffer = new byte[10];

		ShadowsocksException? exception = await Assert.That(async () => await rejected.AcceptAsync(default)).ThrowsExactly<ShadowsocksException>();
		Connection accepted = await AcceptAsync(new StreamTransport(new TestStream(request, required)), peers);

		await Assert.That(exception?.Error).IsEqualTo(ShadowsocksError.Truncated);
		await Assert.That((tooShort.Reads, tooShort.Writes.Count, tooShort.Flushes, tooShort.Disposals)).IsEqualTo((1, 0, 0, 0));
		await Assert.That(Fields<StreamTransport>.Received(rejected).Length).IsEqualTo(0);
		await Assert.That(() => decoder.TryDecode(Memory<byte>.Empty, out _, out _)).ThrowsExactly<ObjectDisposedException>();
		await Assert.That(await accepted.ReadAsync(buffer, default)).IsEqualTo(4);
		await Assert.That(accepted.Destination).IsEqualTo(Destination);
		await Assert.That(accepted.User).IsEqualTo(withUsers ? TestPeers.User : null);
	}

	[Test]
	public async Task DataBeforeAnInvalidChunkIsRead()
	{
		(ShadowsocksTcpEncoder request, ShadowsocksTcpEncoder response) = Connect(TestPeers.Create(ShadowsocksMethod.Aes128Gcm));
		byte[] bytes = [.. Encode(response, "first"u8), .. Encode(response, "second"u8), .. Encode(response, "x"u8)];
		bytes[^1] ^= 1;
		TestStream stream = new(bytes);
		Connection connection = CreateClient(new StreamTransport(stream), request);
		byte[] buffer = new byte[100];

		await Assert.That(await connection.ReadAsync(buffer, default)).IsEqualTo(11);
		await Assert.That(buffer.AsSpan(0, 11).SequenceEqual("firstsecond"u8)).IsTrue();
		await Assert.That(stream.Reads).IsEqualTo(1);

		for (int i = 0; i < 2; ++i)
		{
			ShadowsocksException? exception = await Assert.That(async () => await connection.ReadAsync(buffer, default)).ThrowsExactly<ShadowsocksException>();
			await Assert.That(exception?.Error).IsEqualTo(ShadowsocksError.AuthenticationFailed);
		}
	}

	[Test]
	public async Task SecondCallIsRefusedAndTheFirstGoesOn()
	{
		Peers peers = TestPeers.Create(ShadowsocksMethod.Aead2022Aes128Gcm);
		(IDuplexPipe clientEnd, IDuplexPipe serverEnd) = TestPipes.Create(new PipeOptions(pauseWriterThreshold: 100, resumeWriterThreshold: 50));
		Connection client = CreateClient(new PipeTransport(clientEnd), peers);
		byte[] buffer = new byte[2000];

		Task<FlushResult> write = client.WriteAsync(new byte[1000], true, default).AsTask();
		Task<int> read = client.ReadAsync(buffer, default).AsTask();
		await Assert.That(async () => await client.WriteAsync(new byte[1], true, default)).ThrowsExactly<InvalidOperationException>();
		await Assert.That(async () => await client.ReadAsync(buffer, default)).ThrowsExactly<InvalidOperationException>();
		await Assert.That((write.IsCompleted, read.IsCompleted)).IsEqualTo((false, false));

		Connection server = await AcceptAsync(new PipeTransport(serverEnd), peers);
		await Assert.That(await server.ReadAsync(new byte[2000], default)).IsEqualTo(1000);
		await write;
		await client.WriteAsync(new byte[2], true, default);
		await Assert.That(await server.ReadAsync(new byte[2000], default)).IsEqualTo(2);
		await server.WriteAsync(new byte[3], true, default);
		await Assert.That(await read).IsEqualTo(3);
	}

	[Test]
	public async Task CanceledReadLosesNothing()
	{
		(ShadowsocksTcpEncoder request, ShadowsocksTcpEncoder response) = Connect(TestPeers.Create(ShadowsocksMethod.Aes128Gcm));
		(IDuplexPipe clientEnd, IDuplexPipe serverEnd) = TestPipes.Create();
		Connection client = CreateClient(new PipeTransport(clientEnd), request);
		byte[] bytes = Encode(response, "data"u8);
		byte[] buffer = new byte[4];
		using CancellationTokenSource cancellation = new();

		await serverEnd.Output.WriteAsync(bytes.AsMemory(0, bytes.Length - 1));
		ValueTask<int> read = client.ReadAsync(buffer, cancellation.Token);
		await cancellation.CancelAsync();
		await Assert.That(async () => await read).Throws<OperationCanceledException>();

		await serverEnd.Output.WriteAsync(bytes.AsMemory(bytes.Length - 1));
		await Assert.That(await client.ReadAsync(buffer.AsMemory(0, 1), default)).IsEqualTo(1);

		// The rest is at hand.
		await Assert.That(async () => await client.ReadAsync(buffer, cancellation.Token)).Throws<OperationCanceledException>();
		await Assert.That(await client.ReadAsync(buffer.AsMemory(1), default)).IsEqualTo(3);
		await Assert.That(buffer.AsSpan().SequenceEqual("data"u8)).IsTrue();
	}

	[Test]
	[MatrixDataSource]
	public async Task NothingFollowsAWriteThatFailedOrWasCanceled([Matrix] bool isCanceled)
	{
		TestStream stream = new([]);
		Connection connection = CreateClient(new StreamTransport(stream), TestPeers.Create(ShadowsocksMethod.Aead2022Aes128Gcm));
		using CancellationTokenSource cancellation = new();
		await connection.WriteAsync(new byte[1], true, default);
		stream.IsBlocked = isCanceled;
		stream.WriteFailure = isCanceled ? null : new IOException();

		Task write = connection.WriteAsync(new byte[1], true, cancellation.Token).AsTask();
		await cancellation.CancelAsync();

		// The stream may still read the memory, so it is not in the pool.
		_ = MemoryMarshal.TryGetArray(stream.LastWritten, out ArraySegment<byte> written);
		bool isReturned = Enumerable.Range(0, 100).Any(_ => ArrayPool<byte>.Shared.Rent(written.Array?.Length ?? 0) == written.Array);
		Exception? failure = await Assert.That(async () => await write).Throws<Exception>();
		IOException? later = await Assert.That(async () => await connection.WriteAsync(new byte[1], true, default)).ThrowsExactly<IOException>();

		await Assert.That(isReturned).IsFalse();
		await Assert.That(failure is OperationCanceledException).IsEqualTo(isCanceled);
		await Assert.That(later?.InnerException).IsSameReferenceAs(failure);
		await Assert.That(stream.Writes.Count).IsEqualTo(2);
	}

	[Test]
	public async Task WaitHoldsNoBuffer()
	{
		(ShadowsocksTcpEncoder request, ShadowsocksTcpEncoder response) = Connect(TestPeers.Create(ShadowsocksMethod.Aead2022Aes128Gcm));
		TestStream stream = new(Encode(response, "data"u8));
		Connection<StreamTransport> connection = CreateClient(new StreamTransport(stream), request);
		await connection.ReadAsync(new byte[10], default);
		stream.IsBlocked = true;

		ValueTask<int> read = connection.ReadAsync(new byte[10], default);

		await Assert.That((stream.Reads, stream.EmptyReads)).IsEqualTo((1, 2));
		await Assert.That(Fields<StreamTransport>.Received(connection).Length).IsEqualTo(0);
		await stream.DisposeAsync();
		await Assert.That(async () => await read).ThrowsExactly<ObjectDisposedException>();
	}

	// Closing does not end a read of a stream, which may still write to the buffer.
	[Test]
	public async Task ReadInProgressKeepsItsBufferWhenClosed()
	{
		(ShadowsocksTcpEncoder request, ShadowsocksTcpEncoder response) = Connect(TestPeers.Create(ShadowsocksMethod.Aes128Gcm));
		byte[] bytes = Encode(response, "data"u8);
		TestStream stream = new(bytes.AsSpan(0, bytes.Length - 1).ToArray());
		Connection<StreamTransport> connection = CreateClient(new StreamTransport(stream), request);
		await Assert.That(async () => await connection.ReadAsync(new byte[10], default)).ThrowsExactly<ShadowsocksException>();
		stream.IsBlocked = true;

		ValueTask<int> read = connection.ReadAsync(new byte[10], default);
		connection.CloseReading();

		await Assert.That(Fields<StreamTransport>.Received(connection).Length).IsGreaterThan(0);
		await stream.DisposeAsync();
		await Assert.That(async () => await read).ThrowsExactly<ObjectDisposedException>();
		await Assert.That(Fields<StreamTransport>.Received(connection).Length).IsEqualTo(0);
		await Assert.That(async () => await connection.ReadAsync(new byte[10], default)).ThrowsExactly<ObjectDisposedException>();
	}

	internal static Connection<TTransport> CreateClient<TTransport>(TTransport transport, Peers peers) where TTransport : struct, ITransport
	{
		return CreateClient(transport, new ShadowsocksTcpEncoder(peers.Client, Destination));
	}

	internal static Connection<TTransport> CreateClient<TTransport>(TTransport transport, ShadowsocksTcpEncoder request) where TTransport : struct, ITransport
	{
		return new Connection<TTransport>(transport, request.CreateResponseDecoder(), request);
	}

	internal static async Task<Connection> AcceptAsync<TTransport>(TTransport transport, Peers peers) where TTransport : struct, ITransport
	{
		Connection<TTransport> connection = new(transport, new ShadowsocksTcpDecoder(peers.Server));
		await connection.AcceptAsync(default);
		return connection;
	}

	// Takes a request through the codecs, so that a test has the bytes of the response.
	internal static (ShadowsocksTcpEncoder Request, ShadowsocksTcpEncoder Response) Connect(Peers peers)
	{
		ShadowsocksTcpEncoder request = new(peers.Client, Destination);
		ShadowsocksTcpDecoder decoder = new(peers.Server);
		_ = decoder.TryDecode(Encode(request, []), out _, out _);
		return (request, decoder.CreateResponseEncoder());
	}

	internal static async Task<byte[]> ReadToEndAsync(Connection connection)
	{
		ArrayBufferWriter<byte> received = new();
		int length;

		while ((length = await connection.ReadAsync(received.GetMemory(5000), default)) is not 0)
		{
			received.Advance(length);
		}

		return received.WrittenSpan.ToArray();
	}

	private static class Fields<TTransport> where TTransport : struct, ITransport
	{
		[UnsafeAccessor(UnsafeAccessorKind.Field, Name = "_received")]
		public static extern ref byte[] Received(Connection<TTransport> connection);
	}
}
