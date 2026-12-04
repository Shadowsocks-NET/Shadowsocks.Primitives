using System.Buffers;
using System.IO.Pipelines;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace Shadowsocks.Protocol;

// ShadowsocksStream disposes the stream, which also ends the calls in progress.
internal readonly struct StreamTransport(Stream stream) : ITransport
{
	public static Type Shell => typeof(ShadowsocksStream);

	public bool MayHaveUnsentBytes => false;

	public ValueTask<int> ReceiveAsync(Memory<byte> destination, CancellationToken cancellationToken)
	{
		return stream.ReadAsync(destination, cancellationToken);
	}

	public Memory<byte> Rent(int length)
	{
		return ArrayPool<byte>.Shared.Rent(length);
	}

	[AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
	public async ValueTask<FlushResult> SendAsync(ReadOnlyMemory<byte> data, bool flush, CancellationToken cancellationToken)
	{
		await stream.WriteAsync(data, cancellationToken).ConfigureAwait(false);

		if (flush)
		{
			await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
		}

		// Not after a failure, when the stream may still read the memory.
		if (MemoryMarshal.TryGetArray(data, out ArraySegment<byte> segment) && segment.Array is { } array)
		{
			ArrayPool<byte>.Shared.Return(array);
		}

		return default;
	}

	public void CancelReceive()
	{
	}

	public void CancelSend()
	{
	}

	public void CompleteInput()
	{
	}

	public void CompleteOutput(Exception? exception)
	{
	}
}
