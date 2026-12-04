namespace Shadowsocks.Tests;

// Stands still until a test moves it, at first at the time of vectors.json.
internal sealed class TestClock : TimeProvider
{
	private DateTimeOffset _utcNow = DateTimeOffset.FromUnixTimeSeconds(1_700_000_000);

	private TimeSpan _elapsed;

	public ulong UnixSeconds => (ulong)_utcNow.ToUnixTimeSeconds();

	public override long TimestampFrequency => TimeSpan.TicksPerSecond;

	public void Advance(double seconds)
	{
		ShiftWallClock(seconds);
		_elapsed += TimeSpan.FromSeconds(seconds);
	}

	// Moves the wall clock alone, as somebody who corrects it does.
	public void ShiftWallClock(double seconds)
	{
		_utcNow = _utcNow.AddSeconds(seconds);
	}

	public override long GetTimestamp()
	{
		return _elapsed.Ticks;
	}

	public override DateTimeOffset GetUtcNow()
	{
		return _utcNow;
	}
}
