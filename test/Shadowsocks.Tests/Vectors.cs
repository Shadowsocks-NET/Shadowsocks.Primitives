using Shadowsocks.Crypto;
using Shadowsocks.Protocol;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Shadowsocks.Tests;

// What an independent implementation made from the specifications, at the time at which TestClock starts. Messages are hex.
public static class Vectors
{
	public const ulong ClientSessionId = 0xE0E1E2E3E4E5E6E7;

	public const ulong ServerSessionId = 0xF0F1F2F3F4F5F6F7;

	private static readonly VectorFile File = Load();

	public static IEnumerable<Func<TcpVector>> Tcp()
	{
		return File.Tcp.Select(vector => new Func<TcpVector>(() => vector));
	}

	public static IEnumerable<Func<UdpVector>> Udp()
	{
		return File.Udp.Select(vector => new Func<UdpVector>(() => vector));
	}

	private static VectorFile Load()
	{
		using Stream stream = typeof(Vectors).Assembly.GetManifestResourceStream("Shadowsocks.Tests.vectors.json") ?? throw new InvalidOperationException("The vectors are not embedded.");
		return JsonSerializer.Deserialize(stream, VectorContext.Default.VectorFile) ?? throw new JsonException();
	}
}

// The secret is a password, a pre-shared key, or an identity key and the key of the user.
public abstract record Vector(string Method, string Secret, string Address)
{
	public string? User => Secret.Contains(':') ? TestPeers.User : null;

	public ShadowsocksKey CreateKey()
	{
		return ShadowsocksKey.Create(Method, Secret);
	}

	public ShadowsocksServer CreateServer(TimeProvider timeProvider)
	{
		return Secret.Split(':') is [{ } identityKey, { } key]
			? new ShadowsocksServer(ShadowsocksKey.Create(Method, identityKey), new Dictionary<string, ShadowsocksKey> { [TestPeers.User] = ShadowsocksKey.Create(Method, key) }, timeProvider)
			: new ShadowsocksServer(CreateKey(), timeProvider);
	}

	public sealed override string ToString()
	{
		return User is null ? Method : $"{Method} with a user";
	}
}

// Both directions of a connection, which begin with their salts. MessagesSha256 is the hash of other messages under the salt of the request, see AeadTests.
public sealed record TcpVector(string Method, string Secret, string Address, string Request, string RequestData, string Response, string ResponseData, string MessagesSha256) : Vector(Method, Secret, Address);

// A packet in each direction. For the 2022 edition, its ID is 0x0102030405060708 in both.
public sealed record UdpVector(string Method, string Secret, string Address, string Payload, string Request, string Response) : Vector(Method, Secret, Address);

internal sealed record VectorFile(TcpVector[] Tcp, UdpVector[] Udp);

[JsonSourceGenerationOptions(JsonSerializerDefaults.Strict, PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase)]
[JsonSerializable(typeof(VectorFile))]
internal sealed partial class VectorContext : JsonSerializerContext;
