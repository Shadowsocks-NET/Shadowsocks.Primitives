using Shadowsocks.Protocol;

namespace Shadowsocks.Tests;

public sealed class UriTests
{
	// What ToString writes.
	public static IEnumerable<(string Text, ShadowsocksUri Uri)> Canonical()
	{
		// The examples of SIP002.
		yield return ("ss://YWVzLTEyOC1nY206dGVzdA@192.168.100.1:8888#Example1", new ShadowsocksUri("aes-128-gcm", "test", "192.168.100.1", 8888) { Name = "Example1" });
		yield return ("ss://cmM0LW1kNTpwYXNzd2Q@192.168.100.1:8888/?plugin=obfs-local%3Bobfs%3Dhttp#Example2", new ShadowsocksUri("rc4-md5", "passwd", "192.168.100.1", 8888) { Plugin = "obfs-local", PluginOptions = "obfs=http", Name = "Example2" });
		yield return ("ss://2022-blake3-aes-256-gcm:YctPZ6U7xPPcU%2Bgp3u%2B0tx%2FtRizJN9K8y%2BuKlW2qjlI%3D@192.168.100.1:8888/?plugin=v2ray-plugin%3Bserver#Example3", new ShadowsocksUri("2022-blake3-aes-256-gcm", "YctPZ6U7xPPcU+gp3u+0tx/tRizJN9K8y+uKlW2qjlI=", "192.168.100.1", 8888) { Plugin = "v2ray-plugin", PluginOptions = "server", Name = "Example3" });

		// A password with a colon, '-' and '_' in its Base64URL and beyond ASCII; an empty one; one with an identity key.
		yield return ("ss://YWVzLTEyOC1nY206Pz8-Ojw_w7w@a:1", new ShadowsocksUri("aes-128-gcm", "??>:<?ü", "a", 1));
		yield return ("ss://bm9uZTo@[2001:db8::1]:65535", new ShadowsocksUri("none", "", "2001:db8::1", 65535));
		yield return ("ss://2022-blake3-aes-128-gcm:AAAA%3D%3D%3ABBBB%3D%3D@a:1", new ShadowsocksUri("2022-blake3-aes-128-gcm", "AAAA==:BBBB==", "a", 1));

		// Options keep their own escapes.
		yield return (@"ss://bm9uZTo@a:1/?plugin=p%3Ba%3D1%2B2%5C%3B%203%3Bb#%E4%B8%AD%20%2B", new ShadowsocksUri("none", "", "a", 1) { Plugin = "p", PluginOptions = @"a=1+2\; 3;b", Name = "中 +" });
	}

	// What others write.
	public static IEnumerable<(string Text, ShadowsocksUri Uri)> Accepted()
	{
		// The example of SIP002 with an argument to ignore.
		yield return ("ss://YmYtY2ZiOnRlc3Q@192.168.100.1:8888/?plugin=url-encoded-plugin-argument-value&unsupported-arguments=should-be-ignored#Dummy+profile+name", new ShadowsocksUri("bf-cfb", "test", "192.168.100.1", 8888) { Plugin = "url-encoded-plugin-argument-value", Name = "Dummy+profile+name" });

		// An example of the 2022 edition, with a slash but no plugin.
		yield return ("ss://2022-blake3-aes-256-gcm:t7XRzLCvgsH4r4r669cyqPnVNFG2c%2FHC5Tt%2BMjINJB0%3D@[2001:db8:1f74:3c86:aef9:a75:5d2a:425e]:20220/#name", new ShadowsocksUri("2022-blake3-aes-256-gcm", "t7XRzLCvgsH4r4r669cyqPnVNFG2c/HC5Tt+MjINJB0=", "2001:db8:1f74:3c86:aef9:a75:5d2a:425e", 20220) { Name = "name" });

		// shadowsocks-rust escapes everything but letters and digits.
		yield return ("ss://bm9uZTo@a:1/?plugin=v2ray%2Dplugin%3Bhost%3Da%2Eb#a%2Db", new ShadowsocksUri("none", "", "a", 1) { Plugin = "v2ray-plugin", PluginOptions = "host=a.b", Name = "a-b" });

		// Percent-encoded user information of an older method, and characters left as they are.
		yield return ("ss://aes-128-gcm:a%40b:c+d=@a:1", new ShadowsocksUri("aes-128-gcm", "a@b:c+d=", "a", 1));

		// Padded Base64URL.
		yield return ("ss://bm9uZTo=@a:1", new ShadowsocksUri("none", "", "a", 1));
		yield return ("ss://bm9uZTo%3D@a:1", new ShadowsocksUri("none", "", "a", 1));

		// A form-encoded query, one that is not encoded, and an empty argument.
		yield return ("ss://bm9uZTo@a:1?plugin=p%3Ba%3Db+c", new ShadowsocksUri("none", "", "a", 1) { Plugin = "p", PluginOptions = "a=b c" });
		yield return ("ss://bm9uZTo@a:1/?x=1&plugin=p;a=b;c", new ShadowsocksUri("none", "", "a", 1) { Plugin = "p", PluginOptions = "a=b;c" });
		yield return ("ss://bm9uZTo@a:1/?plugin=#", new ShadowsocksUri("none", "", "a", 1));

		// A host that is not ASCII.
		yield return ("ss://bm9uZTo@例え.jp:1", new ShadowsocksUri("none", "", "xn--r8jz45g.jp", 1));
	}

	[Test]
	[MethodDataSource(nameof(Canonical))]
	public async Task ToString_WritesWhatParseReads(string text, ShadowsocksUri uri)
	{
		await Assert.That(uri.ToString()).IsEqualTo(text);
		await Assert.That(ShadowsocksUri.Parse(text)).IsEqualTo(uri);
	}

	[Test]
	[MethodDataSource(nameof(Accepted))]
	public async Task Parse_ReadsWhatOthersWrite(string text, ShadowsocksUri uri)
	{
		await Assert.That(ShadowsocksUri.Parse(text)).IsEqualTo(uri);
	}

	[Test]
	[Arguments("", "port")]
	[Arguments("http://bm9uZTo@a:1", "port")]
	[Arguments("ss:bm9uZTo@a:1", "port")]
	[Arguments("ss://bm9uZTo@a", "port")]
	[Arguments("ss://bm9uZTo@a:0", "port")]
	[Arguments("ss://bm9uZTo@xn--ü:1", "port")] // Not a valid internationalized name.
	[Arguments("ss://bm9uZTo@a:1/config", "path")]
	[Arguments("ss://bm9uZTo@a:1//?plugin=p", "path")]
	[Arguments("ss://bm9uZTo@a:1/%2F#name", "path")]
	[Arguments("ss://a:1", "neither")]
	[Arguments("ss://***@a:1", "neither")]
	[Arguments("ss://:password@a:1", "neither")]
	[Arguments("ss://bm9uZQ@a:1", "neither")] // "none" without a colon.
	[Arguments("ss://bm9uZTr_@a:1", "neither")] // "none:" and a byte that is not UTF-8.
	[Arguments("ss://bm9uZTo6*@a:1", "neither")] // "none::" and a character that is not Base64URL.
	[Arguments("ss://MjAyMi1ibGFrZTMtYWVzLTEyOC1nY206eA@a:1", "2022")] // "2022-blake3-aes-128-gcm:x".
	public async Task Parse_Invalid_GivesTheReason(string text, string reason)
	{
		await Assert.That(() => ShadowsocksUri.Parse(text)).Throws<FormatException>().WithMessageContaining(reason);
		await Assert.That(ShadowsocksUri.TryParse(text, out ShadowsocksUri? uri)).IsFalse();
		await Assert.That(uri).IsNull();
	}
}
