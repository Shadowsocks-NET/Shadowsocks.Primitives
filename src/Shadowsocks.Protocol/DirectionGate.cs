namespace Shadowsocks.Protocol;

// Admits one call of a direction at a time. Once it is closed, its last user releases what the direction holds: the call in progress, or whoever closes it and first cancels that call.
// Not readonly where it is a field.
internal struct DirectionGate
{
	// More than there are users at any time.
	private const int Closed = 4;

	// The number of users, plus Closed.
	private int _state;

	// Once the gate is closed, the ObjectDisposedException names the shell, as the kernel is not public.
	public void Enter(Type shell)
	{
		int state = Interlocked.CompareExchange(ref _state, 1, 0);
		ObjectDisposedException.ThrowIf(state >= Closed, shell);

		if (state is not 0)
		{
			throw new InvalidOperationException("Another call of the same direction is in progress.");
		}
	}

	// Returns whether the gate is closed and has no user left, so that the one that leaves has to release.
	public bool Exit()
	{
		return Interlocked.Decrement(ref _state) is Closed;
	}

	// Returns null if the gate was closed before. Otherwise the caller is a user too and has to exit, and the result tells whether a call is in progress.
	public bool? Close()
	{
		while (true)
		{
			int state = Volatile.Read(ref _state);

			if (state >= Closed)
			{
				return null;
			}

			if (Interlocked.CompareExchange(ref _state, state + 1 + Closed, state) == state)
			{
				return state is not 0;
			}
		}
	}
}
