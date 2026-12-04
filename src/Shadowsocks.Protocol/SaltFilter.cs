using System.Buffers.Binary;

namespace Shadowsocks.Protocol;

// The salts of accepted requests, in two generations: the older one is dropped as a whole once none of its requests could be replayed.
internal sealed class SaltFilter(TimeProvider timeProvider)
{
	private readonly Lock _lock = new();

	private Generation _current = new();

	private Generation _previous = new();

	// The request is authentic and its timestamp fresh, so strangers cannot fill the filter.
	public bool TryAdd(ReadOnlySpan<byte> salt, ulong timestamp)
	{
		// The first 16 bytes and the last 16, which of the shorter salts are the same.
		(UInt128, UInt128) value = (BinaryPrimitives.ReadUInt128LittleEndian(salt), BinaryPrimitives.ReadUInt128LittleEndian(salt.Slice(salt.Length - 16)));

		lock (_lock)
		{
			if (_previous.Period.IsOver(timeProvider))
			{
				(_current, _previous) = (_previous, _current);
				_current.Salts.Clear();
			}

			// The request may have gone stale since the caller checked it, and its salt may have been dropped.
			if (!Timestamp.IsFresh(timestamp, timeProvider) || _previous.Salts.Contains(value) || !_current.Salts.Add(value))
			{
				return false;
			}

			_current.Period.Extend(timestamp, timeProvider);
			return true;
		}
	}

	private sealed class Generation
	{
		public readonly HashSet<(UInt128, UInt128)> Salts = [];

		public ReplayPeriod Period;
	}
}
