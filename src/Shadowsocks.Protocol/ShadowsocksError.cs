namespace Shadowsocks.Protocol;

/// <summary>
/// Tells why data from a peer was rejected.
/// </summary>
public enum ShadowsocksError
{
	/// <summary>
	/// The data is valid.
	/// </summary>
	None,

	/// <summary>
	/// The data ends inside a header, chunk or packet, or the first read of a connection of the 2022 edition did not bring the whole header.
	/// </summary>
	Truncated,

	/// <summary>
	/// The data is not authentic: it was changed on the way, or the peer has another method or key.
	/// </summary>
	AuthenticationFailed,

	/// <summary>
	/// The identity header names none of the users of the server.
	/// </summary>
	UnknownUser,

	/// <summary>
	/// The data is authentic, but breaks a rule of the protocol.
	/// </summary>
	Malformed,

	/// <summary>
	/// The timestamp differs from the clock by more than 30 seconds. The clock of one of the peers is wrong, or the data is a replay.
	/// </summary>
	InvalidTimestamp,

	/// <summary>
	/// The data was accepted before, or a packet is too old to tell.
	/// </summary>
	Replayed,

	/// <summary>
	/// The response belongs to another request, or the packet to another session.
	/// </summary>
	WrongSession
}
