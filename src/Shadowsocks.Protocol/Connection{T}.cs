using System.Buffers;
using System.IO.Pipelines;
using System.Runtime.CompilerServices;

namespace Shadowsocks.Protocol;

// The two directions share no mutable state: the decoder belongs to the call that reads, and the encoder to the one that writes.
// A server has no encoder before its first write, which gets it from the decoder of the request.
internal sealed class Connection<TTransport>(TTransport transport, ShadowsocksTcpDecoder decoder, ShadowsocksTcpEncoder? encoder = null) : Connection where TTransport : struct, ITransport
{
	// Holds a chunk of the methods before the 2022 edition. A longer one of the 2022 edition makes the buffer grow.
	private const int ReceiveSize = 32 * 1024;

	// Holds a source of 64 KiB together with its chunk overhead, so that such a write takes one transport write.
	private const int SendSize = 128 * 1024;

	private DirectionGate _reading;

	private DirectionGate _writing;

	private ShadowsocksTcpEncoder? _encoder = encoder;

	// Why nothing can follow what was sent: an unknown part of a chunk may be on its way.
	private Exception? _writeFailure;

	private Exception? _writeCompletion;

	// Undecoded bytes from _start to _end.
	private byte[] _received = [];

	private int _start;

	private int _end;

	// The rest of the last chunk, decoded in place before _start.
	private Memory<byte> _payload;

	public override ShadowsocksAddress Destination => decoder.Destination ?? _encoder?.Destination ?? default;

	public override string? User => decoder.User;

	public override bool IsWritingBroken => _writeFailure is not null;

	// Reads the request. A failure releases everything but leaves the transport as it is.
	public async ValueTask AcceptAsync(CancellationToken cancellationToken)
	{
		try
		{
			while (!TryDecode())
			{
				_ = await ReceiveAsync(cancellationToken).ConfigureAwait(false);
			}
		}
		catch
		{
			ReleaseReader();
			throw;
		}
	}

	[AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
	public override async ValueTask<int> ReadAsync(Memory<byte> destination, CancellationToken cancellationToken)
	{
		_reading.Enter(TTransport.Shell);

		try
		{
			cancellationToken.ThrowIfCancellationRequested();

			while (_payload.IsEmpty)
			{
				if (!TryDecode() && !await ReceiveAsync(cancellationToken).ConfigureAwait(false))
				{
					return 0;
				}
			}

			return Take(destination.Span);
		}
		finally
		{
			ExitReading();
		}
	}

	[AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
	public override async ValueTask<FlushResult> WriteAsync(ReadOnlyMemory<byte> source, bool flush, CancellationToken cancellationToken)
	{
		_writing.Enter(TTransport.Shell);

		try
		{
			if (_writeFailure is not null)
			{
				throw BrokenWrite();
			}

			ShadowsocksTcpEncoder encoder = _encoder ??= decoder.CreateResponseEncoder();

			while (true)
			{
				// At least what takes a part of the source: the header of a request with many identity keys can be longer than SendSize.
				Memory<byte> lent = transport.Rent(Math.Min(encoder.GetMaxEncodedLength(source.Length), Math.Max(SendSize, encoder.GetMaxEncodedLength(Math.Min(source.Length, 1)))));
				bool isLast = encoder.Encode(source.Span, lent.Span, out int consumed, out int written) is OperationStatus.Done;
				source = source.Slice(consumed);
				FlushResult result = await transport.SendAsync(lent.Slice(0, written), flush && isLast, cancellationToken).ConfigureAwait(false);

				if (result.IsCanceled && transport.MayHaveUnsentBytes)
				{
					_writeFailure = new OperationCanceledException("A flush was canceled on the way.");
				}

				if (isLast)
				{
					return result;
				}
			}
		}
		catch (Exception exception)
		{
			_writeFailure ??= exception;
			throw;
		}
		finally
		{
			ExitWriting();
		}
	}

	public override void CancelWrite()
	{
		transport.CancelSend();
	}

	public override void CloseReading()
	{
		if (_reading.Close() is not { } isBusy)
		{
			return;
		}

		if (isBusy)
		{
			transport.CancelReceive();
		}

		ExitReading();
	}

	public override void CloseWriting(Exception? exception)
	{
		_writeCompletion ??= exception;

		if (_writing.Close() is not { } isBusy)
		{
			return;
		}

		if (isBusy)
		{
			transport.CancelSend();
		}

		ExitWriting();
	}

	private void ExitReading()
	{
		if (_reading.Exit())
		{
			ReleaseReader();
			transport.CompleteInput();
		}
	}

	private void ExitWriting()
	{
		if (_writing.Exit())
		{
			_encoder?.Dispose();
			transport.CompleteOutput(_writeFailure is null ? _writeCompletion : BrokenWrite());
		}
	}

	private IOException BrokenWrite()
	{
		return new IOException("An earlier write failed or was canceled on the way, so nothing can follow it.", _writeFailure);
	}

	private void ReleaseReader()
	{
		_payload = default;
		ReturnBuffer();
		decoder.Dispose();
	}

	// Copies the payload, and that of the chunks behind it that are complete.
	private int Take(Span<byte> destination)
	{
		int taken = 0;

		while (true)
		{
			int length = Math.Min(_payload.Length, destination.Length - taken);
			_payload.Span.Slice(0, length).CopyTo(destination.Slice(taken));
			_payload = _payload.Slice(length);
			taken += length;

			try
			{
				if (taken == destination.Length || !TryDecode())
				{
					return taken;
				}
			}
			catch (ShadowsocksException)
			{
				// What came before is valid, and the decoder throws again at the next read.
				return taken;
			}
		}
	}

	private bool TryDecode()
	{
		bool isDecoded = decoder.TryDecode(_received.AsMemory(_start, _end - _start), out int consumed, out _payload);
		_start += consumed;
		return isDecoded;
	}

	// Receives once, and returns false at the end.
	[AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
	private async ValueTask<bool> ReceiveAsync(CancellationToken cancellationToken)
	{
		if (_start == _end)
		{
			// Nothing is buffered, so the wait needs no buffer.
			ReturnBuffer();
			_ = await transport.ReceiveAsync(Memory<byte>.Empty, cancellationToken).ConfigureAwait(false);
		}

		MakeRoom(decoder.RequiredLength);
		int length = await transport.ReceiveAsync(_received.AsMemory(_end), cancellationToken).ConfigureAwait(false);
		_end += length;

		if (length is not 0)
		{
			return true;
		}

		if (_start != _end || !decoder.CanEnd)
		{
			throw new ShadowsocksException(ShadowsocksError.Truncated);
		}

		ReturnBuffer();
		return false;
	}

	// Makes the buffer hold at least this many bytes from _start on. Fewer are there, so it has room behind _end.
	private void MakeRoom(int required)
	{
		if (_received.Length - _start >= required)
		{
			return;
		}

		byte[] buffer = _received.Length >= required ? _received : ArrayPool<byte>.Shared.Rent(Math.Max(required, ReceiveSize));
		_received.AsSpan(_start, _end - _start).CopyTo(buffer);

		if (buffer != _received)
		{
			ArrayPool<byte>.Shared.Return(_received);
			_received = buffer;
		}

		_end -= _start;
		_start = 0;
	}

	private void ReturnBuffer()
	{
		ArrayPool<byte>.Shared.Return(_received);
		_received = [];
		_start = 0;
		_end = 0;
	}
}
