using Shadowsocks.Crypto;
using System.IO.Pipelines;

namespace Shadowsocks.Protocol;

/// <summary>
/// Opens connections and UDP sessions to one server with one key. An instance is thread-safe, and does not own the key.
/// </summary>
/// <remarks>
/// For the 2022 edition, the first read from a transport must return the whole header of the response, as that from a TCP connection does. After a failed connect the transport is still the caller's, but a part of the request may be on its way.
/// </remarks>
/// <param name="key">The key.</param>
/// <param name="timeProvider">The clock; <see cref="TimeProvider.System" /> by default.</param>
public sealed class ShadowsocksClient(ShadowsocksKey key, TimeProvider? timeProvider = null)
{
	internal ShadowsocksKey Key { get; } = key ?? throw new ArgumentNullException(nameof(key));

	internal TimeProvider TimeProvider { get; } = timeProvider ?? TimeProvider.System;

	/// <summary>
	/// Sends a request without data over a stream that is connected to the server.
	/// </summary>
	/// <param name="transport">The stream, which the result disposes.</param>
	/// <param name="destination">The address that the server connects to.</param>
	/// <param name="cancellationToken">A token to cancel the operation.</param>
	/// <returns>The connection.</returns>
	public ValueTask<ShadowsocksStream> ConnectAsync(Stream transport, ShadowsocksAddress destination, CancellationToken cancellationToken = default)
	{
		return ConnectAsync(transport, destination, ReadOnlyMemory<byte>.Empty, cancellationToken);
	}

	/// <summary>
	/// Sends a request and the first data over a stream that is connected to the server.
	/// </summary>
	/// <param name="transport">The stream, which the result disposes.</param>
	/// <param name="destination">The address that the server connects to.</param>
	/// <param name="initialData">The first data for the destination, which goes out with the request, such as the start of a TLS handshake. The connection is returned only once all of it is sent, and nothing reads the answer before, so a long one can wait for ever if the answer comes before all of it is read; write the rest to the connection.</param>
	/// <param name="cancellationToken">A token to cancel the operation.</param>
	/// <returns>The connection.</returns>
	public async ValueTask<ShadowsocksStream> ConnectAsync(Stream transport, ShadowsocksAddress destination, ReadOnlyMemory<byte> initialData, CancellationToken cancellationToken = default)
	{
		ArgumentNullException.ThrowIfNull(transport);
		return new ShadowsocksStream(await ConnectAsync(new StreamTransport(transport), destination, initialData, cancellationToken).ConfigureAwait(false), transport);
	}

	/// <summary>
	/// Sends a request without data over a pipe that is connected to the server.
	/// </summary>
	/// <param name="transport">The pipe, whose ends the result completes.</param>
	/// <param name="destination">The address that the server connects to.</param>
	/// <param name="cancellationToken">A token to cancel the operation.</param>
	/// <returns>The connection.</returns>
	public ValueTask<ShadowsocksPipe> ConnectAsync(IDuplexPipe transport, ShadowsocksAddress destination, CancellationToken cancellationToken = default)
	{
		return ConnectAsync(transport, destination, ReadOnlyMemory<byte>.Empty, cancellationToken);
	}

	/// <summary>
	/// Sends a request and the first data over a pipe that is connected to the server.
	/// </summary>
	/// <param name="transport">The pipe, whose ends the result completes.</param>
	/// <param name="destination">The address that the server connects to.</param>
	/// <param name="initialData">The first data for the destination, which goes out with the request, such as the start of a TLS handshake. The connection is returned only once all of it is sent, and nothing reads the answer before, so a long one can wait for ever if the answer comes before all of it is read; write the rest to the connection.</param>
	/// <param name="cancellationToken">A token to cancel the operation.</param>
	/// <returns>The connection.</returns>
	/// <exception cref="IOException">The reader of the pipe is completed.</exception>
	public async ValueTask<ShadowsocksPipe> ConnectAsync(IDuplexPipe transport, ShadowsocksAddress destination, ReadOnlyMemory<byte> initialData, CancellationToken cancellationToken = default)
	{
		ArgumentNullException.ThrowIfNull(transport);
		return new ShadowsocksPipe(await ConnectAsync(new PipeTransport(transport), destination, initialData, cancellationToken).ConfigureAwait(false));
	}

	/// <summary>
	/// Tries to read the session of a response of the 2022 edition, by which the caller finds its decoder. The packet is not changed, and nothing is authenticated.
	/// </summary>
	/// <param name="packet">The packet.</param>
	/// <param name="sessionId">The session ID, of which every value is valid.</param>
	/// <returns><see langword="true" /> on success; <see langword="false" /> if the packet is too short, or the method is not of the 2022 edition and has no sessions.</returns>
	public bool TryReadSessionId(ReadOnlySpan<byte> packet, out UInt128 sessionId)
	{
		bool isRead = ShadowsocksUdpDecoder.TryReadSeparateHeader(Key, packet, out UInt128 header);
		sessionId = header >> 64;
		return isRead;
	}

	private async ValueTask<Connection> ConnectAsync<TTransport>(TTransport transport, ShadowsocksAddress destination, ReadOnlyMemory<byte> initialData, CancellationToken cancellationToken) where TTransport : struct, ITransport
	{
		cancellationToken.ThrowIfCancellationRequested();
		ShadowsocksTcpEncoder encoder = new(this, destination);
		Connection<TTransport> connection = new(transport, encoder.CreateResponseDecoder(), encoder);

		try
		{
			return await connection.WriteAsync(initialData, true, cancellationToken).ConfigureAwait(false) switch
			{
				{ IsCanceled: true } => throw new OperationCanceledException(),
				{ IsCompleted: true } => throw new IOException("The reader of the transport is completed."),
				_ => connection
			};
		}
		catch
		{
			encoder.Dispose();
			throw;
		}
	}
}
