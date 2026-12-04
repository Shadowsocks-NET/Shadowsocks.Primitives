using System.IO.Pipelines;

namespace Shadowsocks.Protocol;

// The kernel as the shells see it, whatever the transport.
internal abstract class Connection
{
	public abstract ShadowsocksAddress Destination { get; }

	public abstract string? User { get; }

	// Returns 0 at the end, and for an empty destination once there is something to read.
	public abstract ValueTask<int> ReadAsync(Memory<byte> destination, CancellationToken cancellationToken);

	// Does not check the token itself, as the shells would lose what they gathered. Over a pipe, a call without flush completes synchronously.
	public abstract ValueTask<FlushResult> WriteAsync(ReadOnlyMemory<byte> source, bool flush, CancellationToken cancellationToken);

	// Set once an unknown part of what was sent may be missing, so that nothing can follow it.
	public abstract bool IsWritingBroken { get; }

	// Cancels a pending flush of the transport, whose result WriteAsync then returns.
	public abstract void CancelWrite();

	// Closing a direction ends the call in progress, if the transport can do that. The last user of the direction erases its subkey, returns its buffer and completes its end of the transport.
	public abstract void CloseReading();

	// With an exception if the peer must not take what was sent for complete.
	public abstract void CloseWriting(Exception? exception);
}
