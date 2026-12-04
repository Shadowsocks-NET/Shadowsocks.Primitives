namespace Shadowsocks.Protocol;

/// <summary>
/// The exception that is thrown when the peer of a TCP connection sent something that is not valid. Failures of the transport keep their own exceptions.
/// </summary>
/// <param name="error">The reason.</param>
public sealed class ShadowsocksException(ShadowsocksError error) : IOException($"The peer sent invalid Shadowsocks data: {error}.")
{
	/// <summary>
	/// Gets the reason.
	/// </summary>
	public ShadowsocksError Error { get; } = error;
}
