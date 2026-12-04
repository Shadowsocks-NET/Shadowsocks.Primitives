using System.IO.Pipelines;

namespace Shadowsocks.Protocol;

/// <summary>
/// Represents a Shadowsocks connection over a pipe. <see cref="Input" /> and <see cref="Output" /> carry the proxied data.
/// </summary>
/// <remarks>
/// <para>
/// The remarks of <see cref="ShadowsocksStream" /> on reading, on the end of the data and on exceptions hold here too.
/// </para>
/// <para>
/// Completing <see cref="Input" /> or <see cref="Output" /> completes that end of the transport. Completing <see cref="Output" /> first sends what was written, or with an exception nothing, and passes the exception on. An exception that <see cref="Input" /> is completed with is not passed on: the transport only learns that nothing more is read.
/// </para>
/// <para>
/// A flush returns the result of the transport. <see cref="PipeWriter.CancelPendingFlush" /> loses nothing over a <see cref="Pipe" />. Over a writer that writes to a stream, or one that cannot get its <see cref="PipeWriter.UnflushedBytes" />, it ends the sending direction, as a flush that fails or that its token cancels on its way does over every transport.
/// If that keeps <see cref="PipeWriter.CompleteAsync" /> from sending what was written, it throws an <see cref="IOException" />.
/// </para>
/// </remarks>
public sealed class ShadowsocksPipe : IDuplexPipe, IAsyncDisposable
{
	// The buffer holds a chunk of the methods before the 2022 edition, so that one read returns it.
	private static readonly StreamPipeReaderOptions ReaderOptions = new(bufferSize: 16 * 1024, useZeroByteReads: true);

	private readonly Connection _connection;

	private readonly PayloadWriter _output;

	internal ShadowsocksPipe(Connection connection)
	{
		_connection = connection;
		_output = new PayloadWriter(connection);
		// A reader over a stream drops the exception that it is completed with. Passing it on to the transport would take a reader of our own, for little more than a diagnosis.
		Input = PipeReader.Create(new PayloadStream(connection), ReaderOptions);
	}

	/// <inheritdoc />
	public PipeReader Input { get; }

	/// <inheritdoc />
	public PipeWriter Output => _output;

	/// <inheritdoc cref="ShadowsocksStream.Destination" />
	public ShadowsocksAddress Destination => _connection.Destination;

	/// <inheritdoc cref="ShadowsocksStream.User" />
	public string? User => _connection.User;

	/// <summary>
	/// Ends the calls in progress and completes both ends of the transport, without sending anything. If data that was written gets lost, the output is completed with an exception.
	/// </summary>
	/// <returns>A completed task.</returns>
	public ValueTask DisposeAsync()
	{
		// Input is not completed, as a read in progress or the application may still use its buffers.
		_connection.CloseReading();
		_output.Abort();
		return ValueTask.CompletedTask;
	}
}
