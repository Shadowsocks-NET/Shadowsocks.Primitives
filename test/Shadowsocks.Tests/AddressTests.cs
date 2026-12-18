using Shadowsocks.Protocol;
using System.Buffers;
using System.Net;
using System.Net.Sockets;

namespace Shadowsocks.Tests;

public sealed class AddressTests
{
	[Test]
	[Arguments("192.0.2.1", "01 C0000201 0050", "192.0.2.1:80")]
	[Arguments("255.255.255.255", "01 FFFFFFFF 0050", "255.255.255.255:80")]
	[Arguments("2001:DB8::1", "04 20010DB8000000000000000000000001 0050", "[2001:db8::1]:80")]
	[Arguments("::ffff:192.0.2.1", "01 C0000201 0050", "192.0.2.1:80")]
	[Arguments("127.1", "03 05 3132372E31 0050", "127.1:80")]
	[Arguments("1.2.3.04", "03 08 312E322E332E3034 0050", "1.2.3.04:80")]
	[Arguments("1.2.3.256", "03 09 312E322E332E323536 0050", "1.2.3.256:80")]
	[Arguments("a:b", "03 03 613A62 0050", "a:b:80")]
	[Arguments("ü.example", "03 0A C3BC2E6578616D706C65 0050", "ü.example:80")]
	public async Task Host_IsReadByTheRule(string host, string encoded, string text)
	{
		ShadowsocksAddress address = new(host, 80);
		byte[] destination = new byte[address.EncodedLength];

		await Assert.That(address.Encode(destination)).IsEqualTo(destination.Length);
		await Assert.That(destination).IsSequenceEqualTo(TestHex.Parse(encoded));
		await Assert.That(address.ToString()).IsEqualTo(text);
		await Assert.That(new ShadowsocksAddress(new DnsEndPoint(host, 80))).IsEqualTo(address);
		await Assert.That(new ShadowsocksAddress(address.ToEndPoint())).IsEqualTo(address);
	}

	// A host has at most 255 bytes of UTF-8.
	[Test]
	public async Task InvalidArguments_AreRefusedByName()
	{
		await Assert.That(new ShadowsocksAddress(new string('a', 255), 80).EncodedLength).IsEqualTo(ShadowsocksAddress.MaxEncodedLength);

		foreach (string host in (string[])["", "[::1]", "fe80::1%3", new string('a', 256), new string('ü', 128)])
		{
			await Assert.That(() => new ShadowsocksAddress(host, 80)).Throws<ArgumentException>().WithParameterName("host");
		}

		foreach ((AddressFamily family, int size) in ((AddressFamily, int)[])[(AddressFamily.Unix, 28), (AddressFamily.InterNetwork, 7), (AddressFamily.InterNetworkV6, 23)])
		{
			await Assert.That(() => new ShadowsocksAddress(new SocketAddress(family, 128) { Size = size })).Throws<ArgumentException>().WithParameterName("socketAddress");
		}

		await Assert.That(() => new ShadowsocksAddress(new UnixDomainSocketEndPoint("a"))).Throws<ArgumentException>().WithParameterName("endPoint");
		await Assert.That(() => new ShadowsocksAddress(new DnsEndPoint("fe80::1%3", 80))).Throws<ArgumentException>().WithParameterName("endPoint");
		await Assert.That(() => default(ShadowsocksAddress).Encode(new byte[6])).Throws<ArgumentException>().WithParameterName("destination");
	}

	// A decoded domain name may lie in the buffer that the address is encoded to, as when a packet is rewritten in place.
	[Test]
	[MatrixDataSource]
	public async Task Encode_MovesADecodedDomainNameWithinItsBuffer([MatrixRange<int>(-4, 4)] int shift)
	{
		byte[] encoded = TestHex.Parse("03 03 616263 0050");
		byte[] buffer = new byte[encoded.Length + 8];
		encoded.CopyTo(buffer, 4);
		_ = ShadowsocksAddress.Decode(buffer.AsMemory(4), out ShadowsocksAddress address, out _);

		await Assert.That(address.Encode(buffer.AsSpan(4 + shift))).IsEqualTo(encoded.Length);
		await Assert.That(buffer.AsMemory(4 + shift, encoded.Length)).IsSequenceEqualTo(encoded);
	}

	[Test]
	[Arguments("01 C0000201 0050", "192.0.2.1")]
	[Arguments("03 01 61 0050", "a")]
	[Arguments("04 20010DB8000000000000000000000001 0050", "2001:db8::1")]
	[Arguments("04 00000000000000000000FFFFC0000201 0050", "192.0.2.1")]
	public async Task Decode_NeedsTheWholeAddressAndNoMore(string encoded, string host)
	{
		byte[] source = [.. TestHex.Parse(encoded), 0xFF];
		ShadowsocksAddress expected = new(host, 80);

		for (int i = 0; i < source.Length - 1; ++i)
		{
			await Assert.That(ShadowsocksAddress.Decode(source.AsMemory(0, i), out ShadowsocksAddress partial, out int none)).IsEqualTo(OperationStatus.NeedMoreData);
			await Assert.That((partial, none)).IsDefault();
		}

		await Assert.That(ShadowsocksAddress.Decode(source, out ShadowsocksAddress address, out int consumed)).IsEqualTo(OperationStatus.Done);
		ShadowsocksAddress owned = address.ToOwned();
		source.AsSpan().Clear();
		await Assert.That((owned, consumed)).IsEqualTo((expected, source.Length - 1));
		await Assert.That(owned.GetHashCode()).IsEqualTo(expected.GetHashCode());
	}

	[Test]
	[Arguments("00")]
	[Arguments("02 C0000201 0050")]
	[Arguments("03 00")]
	public async Task Decode_Invalid_IsRefusedAtOnce(string encoded)
	{
		await Assert.That(ShadowsocksAddress.Decode(TestHex.Parse(encoded), out _, out _)).IsEqualTo(OperationStatus.InvalidData);
	}

	[Test]
	public async Task Equality_ComparesKindAndPort()
	{
		ShadowsocksAddress address = new("abcd", 80);

		await Assert.That(address).IsNotEqualTo(new ShadowsocksAddress("abcd", 81));
		await Assert.That(address).IsNotEqualTo(new ShadowsocksAddress("97.98.99.100", 80)); // The same bytes.
		await Assert.That(new ShadowsocksAddress("0.0.0.0", 0)).IsDefault();
	}

	[Test]
	[Arguments("192.0.2.1", AddressFamily.InterNetwork, "192.0.2.1")]
	[Arguments("192.0.2.1", AddressFamily.InterNetworkV6, "::ffff:192.0.2.1")]
	[Arguments("2001:db8::1", AddressFamily.InterNetworkV6, "2001:db8::1")]
	public async Task SocketAddress_RoundTrips(string host, AddressFamily family, string written)
	{
		ShadowsocksAddress address = new(host, 443);
		SocketAddress socketAddress = new(family, 128);
		byte[] header = socketAddress.Buffer.Slice(0, 2).ToArray();
		socketAddress.Buffer.Span.Slice(2).Fill(0xFF);

		await Assert.That(address.TryCopyTo(socketAddress)).IsTrue();
		IPAddress ip = IPAddress.Parse(written);
		SocketAddress expected = new IPEndPoint(ip, 443).Serialize();
		await Assert.That(socketAddress.Buffer.Slice(0, socketAddress.Size)).IsSequenceEqualTo([.. header, .. expected.Buffer.Span.Slice(2, expected.Size - 2)]);
		await Assert.That(new ShadowsocksAddress(socketAddress)).IsEqualTo(address);
		await Assert.That(new ShadowsocksAddress(ip, 443)).IsEqualTo(address);
	}

	[Test]
	[Arguments("example.com", AddressFamily.InterNetworkV6, 28)]
	[Arguments("2001:db8::1", AddressFamily.InterNetwork, 28)]
	[Arguments("192.0.2.1", AddressFamily.Unix, 128)]
	[Arguments("192.0.2.1", AddressFamily.InterNetwork, 15)]
	[Arguments("192.0.2.1", AddressFamily.InterNetworkV6, 27)]
	public async Task TryCopyTo_WithoutRoom_WritesNothing(string host, AddressFamily family, int size)
	{
		SocketAddress socketAddress = new(family, size);

		await Assert.That(new ShadowsocksAddress(host, 80).TryCopyTo(socketAddress)).IsFalse();
		await Assert.That(socketAddress).IsEqualTo(new SocketAddress(family, size));
	}
}
