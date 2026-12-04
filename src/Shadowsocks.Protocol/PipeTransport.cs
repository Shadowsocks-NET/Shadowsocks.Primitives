using System.Buffers;
using System.IO.Pipelines;
using System.Runtime.CompilerServices;

namespace Shadowsocks.Protocol;

internal readonly struct PipeTransport(IDuplexPipe pipe) : ITransport
{
	public static Type Shell => typeof(ShadowsocksPipe);

	// A writer over a stream keeps what a canceled flush did not finish to write, and one that cannot tell how much it keeps may wrap such a writer.
	public bool MayHaveUnsentBytes => pipe.Output is not { CanGetUnflushedBytes: true, UnflushedBytes: 0 };

	[AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
	public async ValueTask<int> ReceiveAsync(Memory<byte> destination, CancellationToken cancellationToken)
	{
		while (true)
		{
			ReadResult result = await pipe.Input.ReadAsync(cancellationToken).ConfigureAwait(false);
			ReadOnlySequence<byte> buffer = result.Buffer;

			if (result.IsCanceled)
			{
				pipe.Input.AdvanceTo(buffer.Start);
				throw new OperationCanceledException();
			}

			// Nothing of the buffer may be used after AdvanceTo, not even its length.
			long available = buffer.Length;
			int length = (int)Math.Min(available, destination.Length);
			buffer.Slice(0, length).CopyTo(destination.Span);
			pipe.Input.AdvanceTo(buffer.GetPosition(length));

			// Only a completed pipe is at its end: a read may also return with nothing.
			if (available is not 0 || result.IsCompleted)
			{
				return length;
			}
		}
	}

	public Memory<byte> Rent(int length)
	{
		return pipe.Output.GetMemory(length);
	}

	public ValueTask<FlushResult> SendAsync(ReadOnlyMemory<byte> data, bool flush, CancellationToken cancellationToken)
	{
		pipe.Output.Advance(data.Length);
		return flush ? pipe.Output.FlushAsync(cancellationToken) : default;
	}

	public void CancelReceive()
	{
		pipe.Input.CancelPendingRead();
	}

	public void CancelSend()
	{
		pipe.Output.CancelPendingFlush();
	}

	public void CompleteInput()
	{
		pipe.Input.Complete();
	}

	public void CompleteOutput(Exception? exception)
	{
		pipe.Output.Complete(exception);
	}
}
