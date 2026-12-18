using Shadowsocks.Protocol;
using System.Buffers.Binary;

namespace Shadowsocks.Tests;

public sealed class ReplayTests
{
	[Test]
	[Arguments(1_699_999_969UL, false)]
	[Arguments(1_699_999_970UL, true)]
	[Arguments(1_700_000_030UL, true)]
	[Arguments(1_700_000_031UL, false)]
	[Arguments(0UL, false)]
	[Arguments(0x7FFF_FFFF_FFFF_FFFFUL, false)]
	[Arguments(0x8000_0000_0000_0000UL, false)]
	[Arguments(0xFFFF_FFFF_FFFF_FFFFUL, false)]
	public async Task Timestamp_IsFreshWithin30Seconds(ulong timestamp, bool isFresh)
	{
		await Assert.That(Timestamp.IsFresh(timestamp, new TestClock())).IsEqualTo(isFresh);
	}

	// A salt that is remembered is refused, even with a timestamp that is fresh.
	[Test]
	[Arguments(100, 60.5, -100, true)]
	[Arguments(-1, 61, 0, true)]
	[Arguments(0, 61, 0, false)]
	public async Task SaltFilter_ForgetsOnceBothClocksAgree(double shiftBefore, double elapsed, double shiftAfter, bool isRemembered)
	{
		TestClock clock = new();
		SaltFilter filter = new(clock);
		filter.TryAdd(CreateSalt(0), clock.UnixSeconds + 30);
		filter.TryAdd(CreateSalt(1), clock.UnixSeconds);
		clock.ShiftWallClock(shiftBefore);
		clock.Advance(elapsed);

		// One request closes their generation, and the next one drops it, if the time is over.
		filter.TryAdd(CreateSalt(2), clock.UnixSeconds);
		filter.TryAdd(CreateSalt(3), clock.UnixSeconds);
		clock.ShiftWallClock(shiftAfter);

		await Assert.That(filter.TryAdd(CreateSalt(0), clock.UnixSeconds)).IsEqualTo(!isRemembered);
	}

	[Test]
	public async Task SaltFilter_RefusesEveryReplayAndStaleRequestUnderSteadyLoad()
	{
		TestClock clock = new();
		SaltFilter filter = new(clock);
		List<int> wrong = [];

		for (int second = 0; second < 400; ++second)
		{
			bool isAccepted = filter.TryAdd(CreateSalt(second), clock.UnixSeconds + 30);

			// The newest request, and the oldest one that is still fresh.
			bool isReplayed = filter.TryAdd(CreateSalt(second), clock.UnixSeconds + 30) || second >= 60 && filter.TryAdd(CreateSalt(second - 60), clock.UnixSeconds - 30);

			if (!isAccepted || isReplayed)
			{
				wrong.Add(second);
			}

			clock.Advance(1);
		}

		await Assert.That(wrong).IsEmpty();
		await Assert.That(filter.TryAdd(CreateSalt(-1), clock.UnixSeconds - 31)).IsFalse();
	}

	[Test]
	[Arguments(16)]
	[Arguments(32)]
	public async Task SaltFilter_ComparesEveryByte(int length)
	{
		TestClock clock = new();
		SaltFilter filter = new(clock);
		byte[][] salts = new byte[length][];

		for (int i = 0; i < length; ++i)
		{
			salts[i] = new byte[length];
			salts[i][i] = 1;
		}

		await Assert.That(salts.Count(salt => filter.TryAdd(salt, clock.UnixSeconds))).IsEqualTo(length);
		await Assert.That(salts.Count(salt => filter.TryAdd(salt, clock.UnixSeconds))).IsZero();
	}

	[Test]
	public async Task SaltFilter_AcceptsOneOfConcurrentRequestsWithOneSalt()
	{
		const int count = 20_000;
		TestClock clock = new();
		SaltFilter filter = new(clock);
		int accepted = 0;

		Parallel.For(0, 4, _ =>
		{
			for (int i = 0; i < count; ++i)
			{
				if (filter.TryAdd(CreateSalt(i), clock.UnixSeconds))
				{
					Interlocked.Increment(ref accepted);
				}
			}
		});

		await Assert.That(accepted).IsEqualTo(count);
	}

	[Test]
	public async Task PacketWindow_AgreesWithASet()
	{
		PacketWindow window = default;
		HashSet<ulong> seen = [];
		ulong newest = 0;
		List<ulong> wrong = [];

		foreach (ulong id in PacketIds())
		{
			bool isNew = (id > newest || newest - id < PacketWindow.Size) && seen.Add(id);
			newest = Math.Max(newest, id);

			if (window.TryAdd(id) != isNew)
			{
				wrong.Add(id);
			}
		}

		await Assert.That(wrong).IsEmpty();
	}

	private static byte[] CreateSalt(int number)
	{
		byte[] salt = new byte[32];
		BinaryPrimitives.WriteInt32LittleEndian(salt, number);
		return salt;
	}

	// Around a newest ID that mostly moves in small steps and sometimes jumps, and at the end of the range.
	private static IEnumerable<ulong> PacketIds()
	{
		Random random = new(1);
		ulong newest = 0;

		for (int i = 0; i < 100_000; ++i)
		{
			newest += (ulong)random.Next(random.Next(1000) is 0 ? 5000 : 4);
			yield return newest - Math.Min(newest, (ulong)random.Next(2100));
		}

		foreach (ulong distance in (ulong[])[0, 0, PacketWindow.Size - 1, PacketWindow.Size])
		{
			yield return ulong.MaxValue - distance;
		}
	}
}
