namespace Shadowsocks.Protocol;

// How long accepted messages have to be remembered, as they could be replayed. A message is fresh for almost 61 seconds, as a timestamp has whole seconds and may be 30 seconds ahead.
// Both clocks must agree that the time is over: the wall clock decides what is fresh but can be set back, and the monotonic clock does not know the timestamps.
internal struct ReplayPeriod
{
	private static readonly TimeSpan Length = TimeSpan.FromSeconds(2 * Timestamp.Tolerance + 1);

	private long _lastAccepted;

	private ulong _newestTimestamp;

	public void Extend(ulong timestamp, TimeProvider timeProvider)
	{
		_lastAccepted = timeProvider.GetTimestamp();
		_newestTimestamp = Math.Max(_newestTimestamp, timestamp);
	}

	public readonly bool IsOver(TimeProvider timeProvider)
	{
		return timeProvider.GetElapsedTime(_lastAccepted) >= Length && Timestamp.GetNow(timeProvider) > _newestTimestamp + Timestamp.Tolerance;
	}
}
