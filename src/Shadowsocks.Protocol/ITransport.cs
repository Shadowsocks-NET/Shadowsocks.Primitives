using System.IO.Pipelines;

namespace Shadowsocks.Protocol;

// The encoded side of a connection. Implementations are readonly structs, as their async methods work on a copy. Receiving and sending each have one call in progress at most.
internal interface ITransport
{
	// The public type of a connection over this transport.
	static abstract Type Shell { get; }

	// Whether a canceled flush may have left bytes that the next one would send again.
	bool MayHaveUnsentBytes { get; }

	// Reads once what is there, up to the length of destination; 0 is the end. With an empty destination, waits until there is something to read, and takes nothing.
	ValueTask<int> ReceiveAsync(Memory<byte> destination, CancellationToken cancellationToken);

	// Lends contiguous memory of at least this length, for the next call of SendAsync.
	Memory<byte> Rent(int length);

	// Sends data, the start of the memory lent, in one write, and takes the memory back. Without flush, more follows.
	ValueTask<FlushResult> SendAsync(ReadOnlyMemory<byte> data, bool flush, CancellationToken cancellationToken);

	// Ends the call in progress, if the transport can do that.
	void CancelReceive();

	void CancelSend();

	// Called once nothing uses the direction any more.
	void CompleteInput();

	// With an exception if the peer must not take what was sent for complete.
	void CompleteOutput(Exception? exception);
}
