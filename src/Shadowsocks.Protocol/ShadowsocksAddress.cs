using System.Buffers;
using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;
using System.Net;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Text;

namespace Shadowsocks.Protocol;

/// <summary>
/// Represents the destination or source of proxied data: an IP address or a domain name, and a port, encoded like a SOCKS5 address.
/// </summary>
/// <remarks>
/// <para>
/// An IP address is held inline, but a decoded domain name references the buffer that it was decoded from: use <see cref="ToOwned" /> to keep the address longer than the buffer.
/// An IPv4-mapped IPv6 address is held as IPv4, so <see cref="EncodedLength" /> can differ from the length that <see cref="Decode" /> consumed. The default value is 0.0.0.0:0.
/// </para>
/// <para>
/// A host given as text is an IPv4 address if it is exactly four dot-separated decimal octets without leading zeros, an IPv6 address if it contains ':' and parses as one, and otherwise a domain name.
/// </para>
/// </remarks>
public readonly record struct ShadowsocksAddress
{
	/// <summary>
	/// The maximum length of an encoded address, in bytes: that of a domain name of 255 bytes.
	/// </summary>
	public const int MaxEncodedLength = 1 + 1 + byte.MaxValue + 2;

	private const int IPv4Length = 4;

	private const int IPv6Length = 16;

	private readonly InlineArray16<byte> _ipAddress;

	private readonly bool _isIPv6;

	/// <summary>
	/// Initializes an address from an IP address and a port.
	/// </summary>
	/// <param name="address">The IP address; its scope ID is dropped.</param>
	/// <param name="port">The port.</param>
	/// <exception cref="ArgumentNullException"><paramref name="address" /> is <see langword="null" />.</exception>
	public ShadowsocksAddress(IPAddress address, ushort port)
	{
		ArgumentNullException.ThrowIfNull(address);

		Span<byte> bytes = stackalloc byte[IPv6Length];
		_ = address.TryWriteBytes(bytes, out int length);
		this = new ShadowsocksAddress(bytes.Slice(0, length), port);
	}

	/// <summary>
	/// Initializes an address from a host and a port.
	/// </summary>
	/// <param name="host">The host, by the rule of the remarks; a domain name is copied in UTF-8.</param>
	/// <param name="port">The port.</param>
	/// <exception cref="ArgumentException"><paramref name="host" /> is empty, is longer than 255 bytes in UTF-8, or contains '%' or '['.</exception>
	public ShadowsocksAddress(string host, ushort port)
	{
		this = FromHost(host, port, nameof(host));
	}

	/// <summary>
	/// Initializes an address from an <see cref="IPEndPoint" />, or from a <see cref="DnsEndPoint" /> whose host follows the rule of the remarks.
	/// </summary>
	/// <param name="endPoint">The end point; the scope ID of an IPv6 address is dropped.</param>
	/// <exception cref="ArgumentException"><paramref name="endPoint" /> is of another type, or its host is invalid.</exception>
	public ShadowsocksAddress(EndPoint endPoint)
	{
		ArgumentNullException.ThrowIfNull(endPoint);

		this = endPoint switch
		{
			IPEndPoint ip => new ShadowsocksAddress(ip.Address, (ushort)ip.Port),
			DnsEndPoint dns => FromHost(dns.Host, (ushort)dns.Port, nameof(endPoint)),
			_ => throw new ArgumentException("The end point is neither an IPEndPoint nor a DnsEndPoint.", nameof(endPoint))
		};
	}

	/// <summary>
	/// Initializes an address from an IPv4 or IPv6 socket address, without allocating.
	/// </summary>
	/// <param name="socketAddress">The socket address; the flow information and scope ID of an IPv6 address are dropped.</param>
	/// <exception cref="ArgumentException"><paramref name="socketAddress" /> is of another family, or shorter than its family requires.</exception>
	public ShadowsocksAddress(SocketAddress socketAddress)
	{
		ArgumentNullException.ThrowIfNull(socketAddress);

		// sockaddr_in and sockaddr_in6 hold the port at bytes 2 and 3, the IPv4 address at 4 and the IPv6 address at 8, on Windows, Linux and macOS alike.
		ReadOnlySpan<byte> buffer = socketAddress.Buffer.Span.Slice(0, socketAddress.Size);

		ReadOnlySpan<byte> address = socketAddress.Family switch
		{
			AddressFamily.InterNetwork when buffer.Length >= 4 + IPv4Length => buffer.Slice(4, IPv4Length),
			AddressFamily.InterNetworkV6 when buffer.Length >= 8 + IPv6Length => buffer.Slice(8, IPv6Length),
			_ => throw new ArgumentException("The socket address is neither a complete IPv4 nor a complete IPv6 address.", nameof(socketAddress))
		};

		this = new ShadowsocksAddress(address, BinaryPrimitives.ReadUInt16BigEndian(buffer.Slice(2)));
	}

	private ShadowsocksAddress(ReadOnlySpan<byte> address, ushort port)
	{
		if (address.StartsWith(IPv4MappedPrefix))
		{
			address = address.Slice(IPv4MappedPrefix.Length);
		}

		_isIPv6 = address.Length is IPv6Length;
		address.CopyTo(_ipAddress);
		Port = port;
	}

	/// <summary>
	/// Gets the port.
	/// </summary>
	public ushort Port { get; private init; }

	/// <summary>
	/// Gets the bytes of the domain name; empty for an IP address.
	/// </summary>
	public ReadOnlyMemory<byte> DomainName { get; private init; }

	/// <summary>
	/// Gets the length of the encoded address, in bytes.
	/// </summary>
	public int EncodedLength => (DomainName.IsEmpty ? 1 : 2) + Host.Length + 2;

	private static ReadOnlySpan<byte> IPv4MappedPrefix => [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF];

	[UnscopedRef]
	private ReadOnlySpan<byte> Host => DomainName.IsEmpty ? ((ReadOnlySpan<byte>)_ipAddress).Slice(0, _isIPv6 ? IPv6Length : IPv4Length) : DomainName.Span;

	/// <summary>
	/// Decodes an address from the start of <paramref name="source" />.
	/// </summary>
	/// <param name="source">The bytes to decode; a decoded domain name references them.</param>
	/// <param name="value">The address; <see langword="default" /> unless the result is <see cref="OperationStatus.Done" />.</param>
	/// <param name="bytesConsumed">The length of the address; 0 unless the result is <see cref="OperationStatus.Done" />.</param>
	/// <returns>
	/// <see cref="OperationStatus.Done" />; <see cref="OperationStatus.NeedMoreData" /> if <paramref name="source" /> ends before the address does;
	/// or <see cref="OperationStatus.InvalidData" /> for an unknown address type or an empty domain name.
	/// </returns>
	public static OperationStatus Decode(ReadOnlyMemory<byte> source, out ShadowsocksAddress value, out int bytesConsumed)
	{
		value = default;
		bytesConsumed = 0;

		ReadOnlySpan<byte> span = source.Span;

		if (span is [] or [3])
		{
			return OperationStatus.NeedMoreData;
		}

		(int offset, int hostLength) = span[0] switch
		{
			1 => (1, IPv4Length),
			3 => (2, span[1]),
			4 => (1, IPv6Length),
			_ => default
		};

		if (hostLength is 0)
		{
			return OperationStatus.InvalidData;
		}

		if (span.Length < offset + hostLength + 2)
		{
			return OperationStatus.NeedMoreData;
		}

		ushort port = BinaryPrimitives.ReadUInt16BigEndian(span.Slice(offset + hostLength));
		value = offset is 2 ? new ShadowsocksAddress { DomainName = source.Slice(offset, hostLength), Port = port } : new ShadowsocksAddress(span.Slice(offset, hostLength), port);
		bytesConsumed = offset + hostLength + 2;
		return OperationStatus.Done;
	}

	/// <summary>
	/// Writes the encoded address to <paramref name="destination" />.
	/// </summary>
	/// <param name="destination">The buffer that receives the address. It may hold the domain name of the address, as one decoded from the same buffer does.</param>
	/// <returns>The number of bytes written, which is <see cref="EncodedLength" />.</returns>
	/// <exception cref="ArgumentException"><paramref name="destination" /> is shorter than <see cref="EncodedLength" />.</exception>
	public int Encode(Span<byte> destination)
	{
		int length = EncodedLength;
		ArgumentOutOfRangeException.ThrowIfLessThan(destination.Length, length, nameof(destination));

		// The host goes first, as a decoded domain name may lie in the destination where the rest goes.
		ReadOnlySpan<byte> host = Host;
		host.CopyTo(destination.Slice(length - 2 - host.Length));
		BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(length - 2), Port);

		if (DomainName.IsEmpty)
		{
			destination[0] = (byte)(_isIPv6 ? 4 : 1);
		}
		else
		{
			destination[0] = 3;
			destination[1] = (byte)host.Length;
		}

		return length;
	}

	/// <summary>
	/// Returns the address with a copy of its domain name, for use after the buffer that it was decoded from.
	/// </summary>
	/// <returns>The address, which references no buffer of others.</returns>
	public ShadowsocksAddress ToOwned()
	{
		return DomainName.IsEmpty ? this : this with { DomainName = DomainName.ToArray() };
	}

	/// <summary>
	/// Returns the address as an end point.
	/// </summary>
	/// <returns>An <see cref="IPEndPoint" /> for an IP address; a <see cref="DnsEndPoint" /> for a domain name, decoded from UTF-8.</returns>
	public EndPoint ToEndPoint()
	{
		return DomainName.IsEmpty ? new IPEndPoint(new IPAddress(Host), Port) : new DnsEndPoint(Encoding.UTF8.GetString(DomainName.Span), Port);
	}

	/// <summary>
	/// Tries to write the IP address and port to <paramref name="destination" />, without allocating, and sets its <see cref="SocketAddress.Size" />.
	/// </summary>
	/// <param name="destination">
	/// The socket address, whose family stays as it is; an IPv4 address is written IPv4-mapped into an IPv6 one.
	/// As with the setter of <see cref="SocketAddress.Size" />, a length at the start of the buffer, which macOS and other BSD systems have, stays as it is too.
	/// </param>
	/// <returns><see langword="true" /> on success; <see langword="false" />, with nothing written, for a domain name, or if <paramref name="destination" /> cannot hold the address.</returns>
	public bool TryCopyTo(SocketAddress destination)
	{
		ArgumentNullException.ThrowIfNull(destination);

		bool toIPv6 = destination.Family is AddressFamily.InterNetworkV6;

		if (!DomainName.IsEmpty || !toIPv6 && (_isIPv6 || destination.Family is not AddressFamily.InterNetwork))
		{
			return false;
		}

		int size = SocketAddress.GetMaximumAddressSize(destination.Family);
		Span<byte> buffer = destination.Buffer.Span;

		if (buffer.Length < size)
		{
			return false;
		}

		// Everything after the family is written, so that sin_zero, sin6_flowinfo and sin6_scope_id are zero.
		buffer = buffer.Slice(0, size);
		buffer.Slice(2).Clear();
		BinaryPrimitives.WriteUInt16BigEndian(buffer.Slice(2), Port);

		if (toIPv6 && !_isIPv6)
		{
			IPv4MappedPrefix.CopyTo(buffer.Slice(8));
		}

		Host.CopyTo(buffer.Slice(!toIPv6 ? 4 : _isIPv6 ? 8 : 8 + IPv4MappedPrefix.Length));
		destination.Size = size;
		return true;
	}

	/// <summary>
	/// Determines whether <paramref name="other" /> has the same host, byte by byte, and the same port.
	/// </summary>
	/// <param name="other">The address to compare with.</param>
	/// <returns><see langword="true" /> if the addresses are equal; otherwise, <see langword="false" />.</returns>
	public bool Equals(ShadowsocksAddress other)
	{
		return Port == other.Port && DomainName.IsEmpty == other.DomainName.IsEmpty && Host.SequenceEqual(other.Host);
	}

	/// <inheritdoc />
	public override int GetHashCode()
	{
		HashCode hash = new();
		hash.Add(Port);
		hash.AddBytes(Host);
		return hash.ToHashCode();
	}

	/// <summary>
	/// Returns the address and port as text, such as <c>192.0.2.1:80</c>, <c>[2001:db8::1]:80</c> or <c>example.com:80</c>.
	/// </summary>
	/// <returns>The text.</returns>
	public override string ToString()
	{
		return DomainName.IsEmpty ? new IPEndPoint(new IPAddress(Host), Port).ToString() : $"{Encoding.UTF8.GetString(DomainName.Span)}:{Port}";
	}

	// paramName is the name of the host in the public constructor that was called.
	private static ShadowsocksAddress FromHost(string host, ushort port, string paramName)
	{
		ArgumentException.ThrowIfNullOrEmpty(host, paramName);

		if (host.AsSpan().ContainsAny('%', '[') || Encoding.UTF8.GetByteCount(host) > byte.MaxValue)
		{
			throw new ArgumentException("A host is at most 255 bytes long and has neither brackets nor a zone.", paramName);
		}

		// TryParse also reads IPv4 addresses such as 127.1 and 010.0.0.1, which are domain names here; ToString writes only the form of the rule.
		if (IPAddress.TryParse(host, out IPAddress? address) && (address.AddressFamily is AddressFamily.InterNetworkV6 || address.ToString() == host))
		{
			return new ShadowsocksAddress(address, port);
		}

		return new ShadowsocksAddress { DomainName = Encoding.UTF8.GetBytes(host), Port = port };
	}
}
