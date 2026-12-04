namespace Shadowsocks.Protocol;

internal static class Timestamp
{
	public const int Tolerance = 30;

	public static ulong GetNow(TimeProvider timeProvider)
	{
		return (ulong)timeProvider.GetUtcNow().ToUnixTimeSeconds();
	}

	// Wrapping arithmetic holds for every value that a peer can send.
	public static bool IsFresh(ulong timestamp, TimeProvider timeProvider)
	{
		return unchecked(timestamp - GetNow(timeProvider) + Tolerance) <= 2 * Tolerance;
	}
}
