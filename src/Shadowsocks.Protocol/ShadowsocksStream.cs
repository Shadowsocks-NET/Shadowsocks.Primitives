using System.Runtime.CompilerServices;

namespace Shadowsocks.Protocol;

/// <summary>
/// Represents a Shadowsocks connection over a stream, such as a <see cref="System.Net.Sockets.NetworkStream" />. Reads and writes carry the proxied data.
/// </summary>
/// <remarks>
/// <para>
/// One read and one write can be in progress at a time; another one throws an <see cref="InvalidOperationException" />. Read while writing: a response of the 2022 edition that waits for more than 30 seconds is rejected.
/// Every write is flushed. To half-close, shut down sending on the socket after the last write.
/// </para>
/// <para>
/// A read returns 0 at the end of the data, which the protocol does not authenticate: whoever can end the transport can end the data between two chunks unnoticed. An end elsewhere throws a <see cref="ShadowsocksException" />.
/// After an exception, reset the transport rather than close it, and whatever the data is passed on to as well, so that nobody takes the data for complete.
/// </para>
/// <para>
/// A canceled read loses no data if the transport loses none. A write that fails or is canceled on its way ends the sending direction, and later writes throw an <see cref="IOException" />.
/// Disposing sends nothing, and ends the calls in progress as far as disposing the transport does.
/// </para>
/// </remarks>
public sealed class ShadowsocksStream : Stream
{
	private readonly Connection _connection;

	private readonly Stream _transport;

	internal ShadowsocksStream(Connection connection, Stream transport)
	{
		_connection = connection;
		_transport = transport;
	}

	/// <summary>
	/// Gets the address that the client asks for.
	/// </summary>
	public ShadowsocksAddress Destination => _connection.Destination;

	/// <summary>
	/// Gets the name of the user on a server with users; otherwise, <see langword="null" />.
	/// </summary>
	public string? User => _connection.User;

	/// <inheritdoc />
	public override bool CanRead => _transport.CanRead;

	/// <inheritdoc />
	public override bool CanWrite => _transport.CanWrite;

	/// <inheritdoc />
	public override bool CanSeek => false;

	/// <inheritdoc />
	public override long Length => throw new NotSupportedException();

	/// <inheritdoc />
	public override long Position
	{
		get => throw new NotSupportedException();
		set => throw new NotSupportedException();
	}

	/// <inheritdoc />
	public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
	{
		return _connection.ReadAsync(buffer, cancellationToken);
	}

	/// <inheritdoc />
	public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
	{
		ValidateBufferArguments(buffer, offset, count);
		return ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();
	}

	/// <inheritdoc />
	public override int Read(byte[] buffer, int offset, int count)
	{
		ValidateBufferArguments(buffer, offset, count);
		ValueTask<int> read = _connection.ReadAsync(buffer.AsMemory(offset, count), CancellationToken.None);
		return read.IsCompleted ? read.GetAwaiter().GetResult() : read.AsTask().GetAwaiter().GetResult();
	}

	/// <inheritdoc />
	public override IAsyncResult BeginRead(byte[] buffer, int offset, int count, AsyncCallback? callback, object? state)
	{
		return TaskToAsyncResult.Begin(ReadAsync(buffer, offset, count, CancellationToken.None), callback, state);
	}

	/// <inheritdoc />
	public override int EndRead(IAsyncResult asyncResult)
	{
		return TaskToAsyncResult.End<int>(asyncResult);
	}

	/// <inheritdoc />
	[AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder))]
	public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
	{
		cancellationToken.ThrowIfCancellationRequested();

		if (!buffer.IsEmpty)
		{
			_ = await _connection.WriteAsync(buffer, true, cancellationToken).ConfigureAwait(false);
		}
	}

	/// <inheritdoc />
	public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
	{
		ValidateBufferArguments(buffer, offset, count);
		return WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();
	}

	/// <inheritdoc />
	public override void Write(byte[] buffer, int offset, int count)
	{
		WriteAsync(buffer, offset, count, CancellationToken.None).GetAwaiter().GetResult();
	}

	/// <inheritdoc />
	public override IAsyncResult BeginWrite(byte[] buffer, int offset, int count, AsyncCallback? callback, object? state)
	{
		return TaskToAsyncResult.Begin(WriteAsync(buffer, offset, count, CancellationToken.None), callback, state);
	}

	/// <inheritdoc />
	public override void EndWrite(IAsyncResult asyncResult)
	{
		TaskToAsyncResult.End(asyncResult);
	}

	/// <inheritdoc cref="Flush" />
	public override Task FlushAsync(CancellationToken cancellationToken)
	{
		return Task.CompletedTask;
	}

	/// <summary>
	/// Does nothing, as every write is flushed.
	/// </summary>
	public override void Flush()
	{
	}

	/// <inheritdoc />
	public override long Seek(long offset, SeekOrigin origin)
	{
		throw new NotSupportedException();
	}

	/// <inheritdoc />
	public override void SetLength(long value)
	{
		throw new NotSupportedException();
	}

	/// <inheritdoc />
	public override ValueTask DisposeAsync()
	{
		_connection.CloseReading();
		_connection.CloseWriting(null);
		return _transport.DisposeAsync();
	}

	/// <inheritdoc />
	protected override void Dispose(bool disposing)
	{
		if (disposing)
		{
			_connection.CloseReading();
			_connection.CloseWriting(null);
			_transport.Dispose();
		}
	}
}
