namespace Shadowsocks.Tests;

// Reads given bytes, the first time at most firstReadLength of them, and records what is done to it. Every call completes synchronously unless the stream is blocked.
internal sealed class TestStream(byte[] source, int firstReadLength = int.MaxValue) : Stream
{
	private readonly TaskCompletionSource _disposal = new(TaskCreationOptions.RunContinuationsAsynchronously);

	private int _position;

	// While set, reads and writes end only by their token or by disposing the stream.
	public bool IsBlocked { get; set; }

	// Those with a buffer.
	public int Reads { get; private set; }

	public int EmptyReads { get; private set; }

	public List<byte[]> Writes { get; } = [];

	// The memory itself, not a copy.
	public ReadOnlyMemory<byte> LastWritten { get; private set; }

	// Thrown by writes, after they are recorded.
	public Exception? WriteFailure { get; set; }

	public int Flushes { get; private set; }

	public int Disposals { get; private set; }

	public override bool CanRead => true;

	public override bool CanSeek => false;

	public override bool CanWrite => true;

	public override long Length => throw new NotSupportedException();

	public override long Position
	{
		get => throw new NotSupportedException();
		set => throw new NotSupportedException();
	}

	public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
	{
		if (buffer.IsEmpty)
		{
			++EmptyReads;
			await BlockAsync(cancellationToken);
			return 0;
		}

		int length = Math.Min(Math.Min(buffer.Length, Reads++ is 0 ? firstReadLength : int.MaxValue), source.Length - _position);
		await BlockAsync(cancellationToken);
		source.AsMemory(_position, length).CopyTo(buffer);
		_position += length;
		return length;
	}

	public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
	{
		Writes.Add(buffer.ToArray());
		LastWritten = buffer;
		await BlockAsync(cancellationToken);

		if (WriteFailure is not null)
		{
			throw WriteFailure;
		}
	}

	public override Task FlushAsync(CancellationToken cancellationToken)
	{
		++Flushes;
		return Task.CompletedTask;
	}

	public override int Read(byte[] buffer, int offset, int count)
	{
		throw new NotSupportedException();
	}

	// A PipeWriter over a stream uses it when it is completed.
	public override void Write(byte[] buffer, int offset, int count)
	{
		Writes.Add(buffer.AsSpan(offset, count).ToArray());
	}

	public override void Flush()
	{
		++Flushes;
	}

	public override long Seek(long offset, SeekOrigin origin)
	{
		throw new NotSupportedException();
	}

	public override void SetLength(long value)
	{
		throw new NotSupportedException();
	}

	protected override void Dispose(bool disposing)
	{
		++Disposals;
		_disposal.TrySetResult();
		base.Dispose(disposing);
	}

	private async ValueTask BlockAsync(CancellationToken cancellationToken)
	{
		if (IsBlocked)
		{
			await _disposal.Task.WaitAsync(cancellationToken);
			throw new ObjectDisposedException(nameof(TestStream));
		}
	}
}
