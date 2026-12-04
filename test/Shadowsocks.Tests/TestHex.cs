namespace Shadowsocks.Tests;

// Bytes on the wire are written as hex, with spaces at will for reading.
internal static class TestHex
{
	public static byte[] Parse(string hex)
	{
		return Convert.FromHexString(hex.Replace(" ", "", StringComparison.Ordinal));
	}
}
