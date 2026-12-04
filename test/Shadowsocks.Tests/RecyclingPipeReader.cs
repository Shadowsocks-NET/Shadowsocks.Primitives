using System.Buffers;
using System.IO.Pipelines;

namespace Shadowsocks.Tests;

// Overwrites its memory and resets its segments in AdvanceTo, as a pipe may that returns them to a pool, so what is taken from a buffer later is wrong. A BCL pipe shows that only now and then.
// Before each result it returns nothing twice, which is not the end.
internal sealed class RecyclingPipeReader(IEnumerable<byte[]> reads) : PipeReader
{
	private readonly Stack<byte[]> _reads = new(reads.Reverse());

	private byte[] _memory = [];

	private Segment? _first;

	private Segment? _last;

	private int _count;

	public override ValueTask<ReadResult> ReadAsync(CancellationToken cancellationToken = default)
	{
		if (++_count > 1000)
		{
			throw new InvalidOperationException("The reader is asked again and again.");
		}

		if (_count % 3 is not 0)
		{
			return ValueTask.FromResult(new ReadResult(default, false, false));
		}

		if (!_reads.TryPop(out byte[]? read))
		{
			return ValueTask.FromResult(new ReadResult(default, false, true));
		}

		// Two segments, as the length of a buffer within one does not depend on the segment.
		_memory = [.. read];
		_last = new Segment([], _memory.Length, null);
		_first = new Segment(_memory, 0, _last);
		return ValueTask.FromResult(new ReadResult(new ReadOnlySequence<byte>(_first, 0, _last, 0), false, false));
	}

	public override void AdvanceTo(SequencePosition consumed)
	{
		AdvanceTo(consumed, consumed);
	}

	public override void AdvanceTo(SequencePosition consumed, SequencePosition examined)
	{
		if (_first is null || _last is null)
		{
			return;
		}

		byte[] rest = new ReadOnlySequence<byte>(_first, 0, _last, 0).Slice(consumed).ToArray();

		if (rest.Length > 0)
		{
			_reads.Push(rest);
		}

		_memory.AsSpan().Fill(0xEE);
		_last.Reset();
		_first = null;
	}

	public override bool TryRead(out ReadResult result)
	{
		throw new NotSupportedException();
	}

	public override void CancelPendingRead()
	{
	}

	public override void Complete(Exception? exception = null)
	{
	}

	private sealed class Segment : ReadOnlySequenceSegment<byte>
	{
		public Segment(byte[] memory, long runningIndex, Segment? next)
		{
			Memory = memory;
			RunningIndex = runningIndex;
			Next = next;
		}

		public void Reset()
		{
			RunningIndex = 0;
		}
	}
}
