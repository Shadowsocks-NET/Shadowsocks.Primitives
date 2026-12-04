using Shadowsocks.Crypto;
using Shadowsocks.Protocol;
using System.Security.Cryptography;

namespace Shadowsocks.Tests;

public sealed record Peers(string Name, ShadowsocksClient Client, ShadowsocksServer Server)
{
	public override string ToString()
	{
		return Name;
	}
}

public static class TestPeers
{
	public const string User = "user";

	public static IEnumerable<ShadowsocksMethod> Methods()
	{
		return
		[
			ShadowsocksMethod.Aead2022Aes128Gcm, ShadowsocksMethod.Aead2022Aes256Gcm, ShadowsocksMethod.Aead2022ChaCha20Poly1305,
			ShadowsocksMethod.Aes128Gcm, ShadowsocksMethod.Aes192Gcm, ShadowsocksMethod.Aes256Gcm, ShadowsocksMethod.ChaCha20Poly1305, ShadowsocksMethod.XChaCha20Poly1305,
			ShadowsocksMethod.None
		];
	}

	// Every method, and those that have identity headers also with users.
	public static IEnumerable<Func<Peers>> All()
	{
		foreach (ShadowsocksMethod method in Methods())
		{
			yield return () => Create(method);
		}

		yield return () => Create(ShadowsocksMethod.Aead2022Aes128Gcm, true);
		yield return () => Create(ShadowsocksMethod.Aead2022Aes256Gcm, true);
	}

	public static Peers Create(ShadowsocksMethod method, bool withUsers = false, TimeProvider? timeProvider = null)
	{
		string psk = CreatePsk(method);

		if (!withUsers)
		{
			ShadowsocksKey key = ShadowsocksKey.Create(method.Name, psk);
			return new Peers(method.Name, new ShadowsocksClient(key, timeProvider), new ShadowsocksServer(key, timeProvider));
		}

		string identityPsk = CreatePsk(method);
		Dictionary<string, ShadowsocksKey> users = new() { ["other"] = ShadowsocksKey.FromPsk(method, CreatePsk(method)), [User] = ShadowsocksKey.FromPsk(method, psk) };
		return new Peers($"{method.Name} with users", new ShadowsocksClient(ShadowsocksKey.FromPsk(method, $"{identityPsk}:{psk}"), timeProvider), new ShadowsocksServer(ShadowsocksKey.FromPsk(method, identityPsk), users, timeProvider));
	}

	// Also serves as the password of the methods before the 2022 edition.
	public static string CreatePsk(ShadowsocksMethod method)
	{
		return Convert.ToBase64String(RandomNumberGenerator.GetBytes(method.KeySize));
	}
}
