using CryptoBase.Ciphers.Blocks.Aes;
using Shadowsocks.Crypto;
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Runtime.CompilerServices;

namespace Shadowsocks.Tests;

public sealed class KeyTests
{
	private const string Aes128 = "2022-blake3-aes-128-gcm";

	private const string Aes256 = "2022-blake3-aes-256-gcm";

	private const string ChaCha20 = "2022-blake3-chacha20-poly1305";

	// The bytes 0, 1, ...
	private const string Psk128 = "AAECAwQFBgcICQoLDA0ODw==";

	private const string Psk256 = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";

	// The keys that openssl enc -aes-256-cbc -md md5 -nosalt -P prints.
	[Test]
	[Arguments("barfoo!", "b3adc47839e047eb228870526dc8fc30b347287ffca3045dcea06b3fdf090acb")]
	[Arguments("\u5BC6\u7801", "a8105204604a0b11e916f3879aae3b0bce5c69f758514149da605abbf1680194")]
	[Arguments("a password which is longer than one sixty-four byte MD5 block, for sure", "670bf62dcc8512334c8181a59c64431955c276d31657738e7cbfc0034415c80b")]
	public async Task APasswordGivesTheKeyOfOpenSsl(string password, string expected)
	{
		using ShadowsocksKey key = ShadowsocksKey.FromPassword(ShadowsocksMethod.Aes256Gcm, password);

		await Assert.That(Convert.ToHexStringLower(GetBytes(key))).IsEqualTo(expected);
	}

	[Test]
	[MethodDataSource(typeof(TestPeers), nameof(TestPeers.Methods))]
	public async Task AMethodTakesOneKindOfSecret(ShadowsocksMethod method)
	{
		string psk = TestPeers.CreatePsk(method);

		using ShadowsocksKey key = ShadowsocksKey.Create(method.Name, psk);
		await Assert.That(key.Method).IsEqualTo(method);

		await CheckFactory(() => ShadowsocksKey.FromPsk(method, psk), method.IsAead2022);
		await CheckFactory(() => ShadowsocksKey.FromPassword(method, "password"), method.Category is ShadowsocksMethodCategory.Aead);

		async Task CheckFactory(Func<ShadowsocksKey> create, bool supported)
		{
			if (supported)
			{
				using ShadowsocksKey created = create();
				await Assert.That(created.Method).IsEqualTo(method);
			}
			else
			{
				await Assert.That(create).ThrowsExactly<ArgumentException>();
			}
		}
	}

	[Test]
	[Arguments("none")]
	[Arguments("plain")]
	public async Task NoneIgnoresTheSecret(string method)
	{
		await Assert.That(ShadowsocksKey.Create(method, "secret")).IsSameReferenceAs(ShadowsocksKey.None);
	}

	[Test]
	[Arguments("rc4-md5", "password")]
	[Arguments("AES-128-GCM", "password")]
	[Arguments("aes-128-gcm", "")]
	[Arguments(Aes128, "")]
	[Arguments(Aes128, "password")]
	[Arguments(Aes128, Psk128 + " ")]
	[Arguments(Aes128, ":" + Psk128)]
	[Arguments(Aes128, Psk128 + ":")]
	// Without padding, with bits that belong to no byte, and with the alphabet of URLs.
	[Arguments(Aes128, "AAECAwQFBgcICQoLDA0ODw")]
	[Arguments(Aes128, "AAECAwQFBgcICQoLDA0ODx==")]
	[Arguments(Aes256, "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh9=")]
	[Arguments(Aes128, "__-_AwQFBgcICQoLDA0ODw==")]
	// 17 and 31 bytes, whose text is as long as that of 16 and 32, and 30 bytes with white space.
	[Arguments(Aes128, "AAECAwQFBgcICQoLDA0ODxA=")]
	[Arguments(Aes256, "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHg==")]
	[Arguments(Aes256, "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwd    ")]
	[Arguments(Aes256, Psk128)]
	[Arguments(ChaCha20, Psk256 + ":" + Psk256)]
	public async Task AnInvalidSecretIsRefused(string method, string secret)
	{
		await Assert.That(() => ShadowsocksKey.Create(method, secret)).ThrowsExactly<ArgumentException>().WithParameterName(ShadowsocksMethod.TryParse(method, out _) ? "secret" : "method");
	}

	[Test]
	public async Task IdentityKeysBelongToTheKey()
	{
		string[] psks = [TestPeers.CreatePsk(ShadowsocksMethod.Aead2022Aes128Gcm), TestPeers.CreatePsk(ShadowsocksMethod.Aead2022Aes128Gcm), Psk128];
		ShadowsocksKey key = ShadowsocksKey.FromPsk(ShadowsocksMethod.Aead2022Aes128Gcm, string.Join(':', psks));
		byte[][] chain = [.. key.IdentityKeys.Append(key).Select(k => GetBytes(k))];
		AesCipher? block = GetBlock(key);

		await Assert.That(chain.Select(Convert.ToBase64String)).IsSequenceEqualTo(psks);
		await Assert.That(key.IdentityHash.ToString("x32")).IsEqualTo("a6a492965517a830cb75fdb713465aa4");

		key.Dispose();
		await Assert.That(chain).All(bytes => !bytes.ContainsAnyExcept((byte)0));
		await Assert.That(() => block?.EncryptBlock(new byte[16], new byte[16])).ThrowsExactly<ObjectDisposedException>();
	}

	[Test]
	[MethodDataSource(typeof(TestPeers), nameof(TestPeers.Methods))]
	public async Task OperationsNeedTheirMethodAndAnUndisposedKey(ShadowsocksMethod method)
	{
		ShadowsocksKey key = ShadowsocksKey.Create(method.Name, TestPeers.CreatePsk(method));
		bool isChaCha = method == ShadowsocksMethod.Aead2022ChaCha20Poly1305;
		bool isAes = method.IsAead2022 && !isChaCha;
		byte[] salt = new byte[method.KeySize];
		byte[] packet = new byte[40];

		(string Name, bool IsSupported, Action Run)[] operations =
		[
			(nameof(key.CreateEncryptor), method != ShadowsocksMethod.None, () => key.CreateEncryptor(salt).Dispose()),
			(nameof(key.CreateDecryptor), method != ShadowsocksMethod.None, () => key.CreateDecryptor(salt).Dispose()),
			(nameof(key.CreateSessionCipher), isAes, () => key.CreateSessionCipher(0).Dispose()),
			(nameof(key.EncryptBlock), isAes, () => key.EncryptBlock(0)),
			(nameof(key.DecryptBlock), isAes, () => key.DecryptBlock(0)),
			(nameof(key.EncryptIdentityHeader), isAes, () => key.EncryptIdentityHeader(salt, 0)),
			(nameof(key.DecryptIdentityHeader), isAes, () => key.DecryptIdentityHeader(salt, 0)),
			(nameof(key.EncryptPacket), isChaCha, () => key.EncryptPacket([], packet)),
			(nameof(key.TryDecryptPacket), isChaCha, () => key.TryDecryptPacket(packet, [])),
			(nameof(key.PeekPacket), isChaCha, () => key.PeekPacket(packet))
		];

		await CheckOperations(disposed: false);
		key.Dispose();
		await CheckOperations(disposed: true);

		async Task CheckOperations(bool disposed)
		{
			foreach ((string name, bool supported, Action run) in operations)
			{
				if (!supported)
				{
					await Assert.That(run).ThrowsExactly<InvalidOperationException>().Because(name);
				}
				else if (disposed)
				{
					ObjectDisposedException? exception = await Assert.That(run).ThrowsExactly<ObjectDisposedException>().Because(name);
					await Assert.That(exception?.ObjectName).IsEqualTo(typeof(ShadowsocksKey).FullName).Because(name);
				}
				else
				{
					await Assert.That(run).ThrowsNothing().Because(name);
				}
			}
		}
	}

	[Test]
	public async Task ASaltOfAnotherLengthIsRefused()
	{
		using ShadowsocksKey key = ShadowsocksKey.FromPsk(ShadowsocksMethod.Aead2022Aes128Gcm, Psk128);
		byte[] salt = new byte[17];

		await Assert.That(() => key.CreateEncryptor(salt)).Throws<ArgumentOutOfRangeException>();
		await Assert.That(() => key.CreateDecryptor(salt)).Throws<ArgumentOutOfRangeException>();
		await Assert.That(() => key.EncryptIdentityHeader(salt, 0)).Throws<ArgumentOutOfRangeException>();
		await Assert.That(() => key.DecryptIdentityHeader(salt, 0)).Throws<ArgumentOutOfRangeException>();
	}

	// Every packet has a nonce of its own. A packet cipher goes back to the key, also after a failure, and is erased with it.
	[Test]
	public async Task PacketCiphersBelongToTheKey()
	{
		ShadowsocksKey key = ShadowsocksKey.FromPsk(ShadowsocksMethod.Aead2022ChaCha20Poly1305, Psk256);
		byte[] first = new byte[40];
		byte[] second = new byte[40];
		key.EncryptPacket([], first);
		key.EncryptPacket([], second);
		await Assert.That(() => key.EncryptPacket([], new byte[39])).Throws<ArgumentException>();
		AeadCipher[] ciphers = [.. GetPacketCiphers(key) ?? []];
		key.Dispose();

		await Assert.That(Convert.ToHexString(first, 0, 24)).IsNotEqualTo(Convert.ToHexString(second, 0, 24));
		AeadCipher cipher = await Assert.That(ciphers).HasSingleItem();
		await Assert.That(() => cipher.Encrypt(new byte[24], [], new byte[16])).ThrowsExactly<ObjectDisposedException>();
	}

	// The cipher sees only what follows the nonce, which is written or read before.
	[Test]
	public async Task PacketBuffersAreCheckedBeforeAnythingIsWritten()
	{
		using ShadowsocksKey key = ShadowsocksKey.FromPsk(ShadowsocksMethod.Aead2022ChaCha20Poly1305, Psk256);
		byte[] buffer = [.. Enumerable.Range(1, 60).Select(i => (byte)i)];
		string original = Convert.ToHexString(buffer);
		byte[] packet = new byte[44];
		key.EncryptPacket([1, 2, 3, 4], packet);
		string encrypted = Convert.ToHexString(packet);

		await Assert.That(() => key.EncryptPacket(buffer.AsSpan(4, 4), buffer)).ThrowsExactly<ArgumentException>();
		await Assert.That(() => key.EncryptPacket([1, 2, 3, 4], buffer.AsSpan(0, 43))).Throws<ArgumentException>();
		await Assert.That(Convert.ToHexString(buffer)).IsEqualTo(original);
		await Assert.That(() => key.TryDecryptPacket(packet, packet.AsSpan(4, 4))).ThrowsExactly<ArgumentException>();
		await Assert.That(Convert.ToHexString(packet)).IsEqualTo(encrypted);
	}

	[Test]
	public async Task OneKeyServesManyThreads()
	{
		const int threads = 16;
		using ShadowsocksKey aes = ShadowsocksKey.FromPsk(ShadowsocksMethod.Aead2022Aes256Gcm, Psk256);
		using ShadowsocksKey chaCha = ShadowsocksKey.FromPsk(ShadowsocksMethod.Aead2022ChaCha20Poly1305, Psk256);
		using Barrier barrier = new(threads);
		UInt128[] blocks = [.. Enumerable.Range(0, 256).Select(i => aes.EncryptBlock((UInt128)i))];

		int[] wrong = await Task.WhenAll(Enumerable.Range(0, threads).Select(_ => Task.Factory.StartNew(CountWrong, TaskCreationOptions.LongRunning)));

		await Assert.That(wrong).All(count => count == 0);

		int CountWrong()
		{
			byte[] packet = new byte[56];
			int count = 0;
			barrier.SignalAndWait();

			for (int i = 0; i < 5000; ++i)
			{
				UInt128 block = (UInt128)(i & 255);
				BinaryPrimitives.WriteUInt128BigEndian(packet.AsSpan(24), block);
				chaCha.EncryptPacket(packet.AsSpan(24, 16), packet);

				bool isRight = chaCha.PeekPacket(packet) == block
					&& chaCha.TryDecryptPacket(packet, packet.AsSpan(24))
					&& BinaryPrimitives.ReadUInt128BigEndian(packet.AsSpan(24)) == block
					&& aes.EncryptBlock(block) == blocks[i & 255]
					&& aes.DecryptBlock(blocks[i & 255]) == block;
				count += isRight ? 0 : 1;
			}

			return count;
		}
	}

	[UnsafeAccessor(UnsafeAccessorKind.Field, Name = "_key")]
	private static extern ref byte[] GetBytes(ShadowsocksKey key);

	[UnsafeAccessor(UnsafeAccessorKind.Field, Name = "_block")]
	private static extern ref AesCipher? GetBlock(ShadowsocksKey key);

	[UnsafeAccessor(UnsafeAccessorKind.Field, Name = "_packetCiphers")]
	private static extern ref ConcurrentQueue<AeadCipher>? GetPacketCiphers(ShadowsocksKey key);
}
