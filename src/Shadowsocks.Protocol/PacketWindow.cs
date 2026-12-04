using System.Runtime.CompilerServices;

namespace Shadowsocks.Protocol;

// The packet IDs accepted so far, as a ring of bits (RFC 6479): an ID is new if it is above the newest one, or less than Size below it and not seen yet.
internal struct PacketWindow
{
	private const int Words = 128;

	public const int Size = (Words - 1) * 64;

	private Bits _bits;

	private ulong _newest;

	public bool TryAdd(ulong id)
	{
		if (id > _newest)
		{
			ulong newer = Math.Min((id >> 6) - (_newest >> 6), Words);

			for (ulong i = 1; i <= newer; ++i)
			{
				_bits[(int)(((_newest >> 6) + i) % Words)] = 0;
			}

			_newest = id;
		}
		else if (_newest - id >= Size)
		{
			return false;
		}

		ref ulong word = ref _bits[(int)((id >> 6) % Words)];
		ulong bit = 1UL << (int)(id & 63);
		bool isNew = (word & bit) is 0;
		word |= bit;
		return isNew;
	}

	[InlineArray(Words)]
	private struct Bits
	{
		private ulong _element;
	}
}
