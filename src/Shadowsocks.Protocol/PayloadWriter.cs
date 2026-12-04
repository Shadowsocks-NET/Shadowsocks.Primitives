using System.Buffers;
using System.IO.Pipelines;
using System.Runtime.CompilerServices;

namespace Shadowsocks.Protocol;

// The output of a ShadowsocksPipe. It gathers what is written into one buffer, so that a flush encodes it into as few chunks and writes as possible.
// A token that is canceled before a flush leaves what was written for the next one.
internal sealed class PayloadWriter(Connection connection) : PipeWriter
{
	private const int MinimumBufferSize = 4096;

	private byte[] _buffer = [];

	private int _length;

	// What a flush took away before the connection took the direction, when disposal would see nothing to lose. Afterwards the connection knows whether a disposal loses anything.
	private int _sending;

	private bool _isCompleted;

	public override bool CanGetUnflushedBytes => true;

	public override long UnflushedBytes => _length;

	public override Memory<byte> GetMemory(int sizeHint = 0)
	{
		ArgumentOutOfRangeException.ThrowIfNegative(sizeHint);
		ThrowIfCompleted();

		int required = checked(_length + Math.Max(sizeHint, 1));

		if (required > _buffer.Length)
		{
			byte[] buffer = ArrayPool<byte>.Shared.Rent(Math.Max(MinimumBufferSize, Math.Max(required, 2 * _length)));
			_buffer.AsSpan(0, _length).CopyTo(buffer);
			ArrayPool<byte>.Shared.Return(_buffer);
			_buffer = buffer;
		}

		return _buffer.AsMemory(_length);
	}

	public override Span<byte> GetSpan(int sizeHint = 0)
	{
		return GetMemory(sizeHint).Span;
	}

	public override void Advance(int bytes)
	{
		ArgumentOutOfRangeException.ThrowIfNegative(bytes);
		ArgumentOutOfRangeException.ThrowIfGreaterThan(bytes, _buffer.Length - _length);
		_length += bytes;
	}

	[AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
	public override async ValueTask<FlushResult> FlushAsync(CancellationToken cancellationToken = default)
	{
		ThrowIfCompleted();
		cancellationToken.ThrowIfCancellationRequested();
		ReadOnlyMemory<byte> written = Detach(out byte[] buffer);

		try
		{
			// The connection takes the direction before the write first waits.
			ValueTask<FlushResult> writing = connection.WriteAsync(written, true, cancellationToken);
			_sending = 0;
			return await writing.ConfigureAwait(false);
		}
		finally
		{
			ArrayPool<byte>.Shared.Return(buffer);
		}
	}

	public override ValueTask<FlushResult> WriteAsync(ReadOnlyMemory<byte> source, CancellationToken cancellationToken = default)
	{
		ThrowIfCompleted();

		if (cancellationToken.IsCancellationRequested)
		{
			return ValueTask.FromCanceled<FlushResult>(cancellationToken);
		}

		// With nothing gathered, the source needs no copy.
		return _length is 0 ? connection.WriteAsync(source, true, cancellationToken) : base.WriteAsync(source, cancellationToken);
	}

	public override void CancelPendingFlush()
	{
		connection.CancelWrite();
	}

	public override void Complete(Exception? exception = null)
	{
		// Without a flush nothing waits, and completing the transport hands over what was sent.
		CompleteAsync(false, exception).AsTask().GetAwaiter().GetResult();
	}

	public override ValueTask CompleteAsync(Exception? exception = null)
	{
		return CompleteAsync(true, exception);
	}

	// Completes without sending anything. The buffer is left to the garbage collector, as the application may be writing to it.
	public void Abort()
	{
		_isCompleted = true;

		// _length first, as Detach zeroes it after setting _sending.
		connection.CloseWriting(Volatile.Read(ref _length) + _sending is 0 ? null : new IOException("The connection was disposed before everything written was flushed."));
	}

	private async ValueTask CompleteAsync(bool flush, Exception? exception)
	{
		if (_isCompleted)
		{
			return;
		}

		_isCompleted = true;
		ReadOnlyMemory<byte> written = Detach(out byte[] buffer);

		try
		{
			if (exception is null && !written.IsEmpty)
			{
				ValueTask<FlushResult> writing = connection.WriteAsync(written, flush, CancellationToken.None);
				_sending = 0;
				_ = await writing.ConfigureAwait(false);

				// A flush canceled by CancelPendingFlush or by disposal returns rather than throws. Over a pipe it still sends everything, over a stream it may not, and completion has no result to report that in.
				if (connection.IsWritingBroken)
				{
					throw new IOException("What was written last may not have been sent, as its flush was canceled or the pipe was disposed.");
				}
			}
		}
		finally
		{
			connection.CloseWriting(exception);
			ArrayPool<byte>.Shared.Return(buffer);
		}
	}

	// Takes the buffer away, so that no later call touches it while it is being encoded.
	private ReadOnlyMemory<byte> Detach(out byte[] buffer)
	{
		buffer = _buffer;
		ReadOnlyMemory<byte> written = buffer.AsMemory(0, _length);
		_buffer = [];
		_sending = _length;
		Volatile.Write(ref _length, 0);
		return written;
	}

	private void ThrowIfCompleted()
	{
		if (_isCompleted)
		{
			throw new InvalidOperationException("Writing is not allowed after the writer was completed.");
		}
	}
}
