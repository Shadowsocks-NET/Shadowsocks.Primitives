using System.Buffers;
using System.Buffers.Text;
using System.Diagnostics.CodeAnalysis;
using System.Text;
using System.Text.Unicode;
using System.Web;

namespace Shadowsocks.Protocol;

/// <summary>
/// Represents the URI of a server (SIP002): <c>ss://userinfo@host:port/?plugin=name;options#name</c>.
/// </summary>
/// <remarks>The method is text, so that a URI with a method that is not supported can be read too. <c>ShadowsocksKey.Create(uri.Method, uri.Password)</c> creates the key.</remarks>
/// <param name="Method">The name of the method.</param>
/// <param name="Password">The password, or for a method of the 2022 edition the pre-shared key.</param>
/// <param name="Host">The domain name or IP address of the server, without brackets.</param>
/// <param name="Port">The port of the server.</param>
public sealed record ShadowsocksUri(string Method, string Password, string Host, ushort Port)
{
	/// <summary>
	/// Gets the name of the plugin (SIP003), or <see langword="null" />.
	/// </summary>
	public string? Plugin { get; init; }

	/// <summary>
	/// Gets the options of the plugin as its environment variable SS_PLUGIN_OPTIONS takes them, with their escapes, or <see langword="null" />.
	/// </summary>
	public string? PluginOptions { get; init; }

	/// <summary>
	/// Gets the name that people give the server, or <see langword="null" />.
	/// </summary>
	public string? Name { get; init; }

	/// <summary>
	/// Parses a URI.
	/// </summary>
	/// <param name="uri">The URI.</param>
	/// <returns>The parts of the URI, with a domain name in its ASCII form.</returns>
	/// <exception cref="FormatException"><paramref name="uri" /> is not valid, for the reason that the message gives.</exception>
	public static ShadowsocksUri Parse(string uri)
	{
		ArgumentNullException.ThrowIfNull(uri);
		return TryParse(uri, out ShadowsocksUri? result, out string? reason) ? result : throw new FormatException(reason);
	}

	/// <summary>
	/// Tries to parse a URI.
	/// </summary>
	/// <param name="uri">The URI.</param>
	/// <param name="result">The parts of the URI, or <see langword="null" />.</param>
	/// <returns><see langword="true" /> if <paramref name="uri" /> is valid; otherwise, <see langword="false" />.</returns>
	public static bool TryParse([NotNullWhen(true)] string? uri, [NotNullWhen(true)] out ShadowsocksUri? result)
	{
		return TryParse(uri, out result, out _);
	}

	/// <summary>
	/// Returns the URI, which contains the password.
	/// </summary>
	/// <returns>The URI.</returns>
	public override string ToString()
	{
		string userInfo = Is2022(Method) ? $"{Uri.EscapeDataString(Method)}:{Uri.EscapeDataString(Password)}" : Base64Url.EncodeToString(Encoding.UTF8.GetBytes($"{Method}:{Password}"));
		string host = Host.Contains(':') ? $"[{Host}]" : Host;
		string plugin = Plugin is null ? "" : $"/?plugin={Uri.EscapeDataString(PluginOptions is null ? Plugin : $"{Plugin};{PluginOptions}")}";
		string name = Name is null ? "" : $"#{Uri.EscapeDataString(Name)}";
		return $"ss://{userInfo}@{host}:{Port}{plugin}{name}";
	}

	private static bool TryParse([NotNullWhen(true)] string? uri, [NotNullWhen(true)] out ShadowsocksUri? result, [NotNullWhen(false)] out string? reason)
	{
		result = null;

		if (!Uri.TryCreate(uri, UriKind.Absolute, out Uri? parsed) || parsed is not { Scheme: "ss", Port: > 0 } || GetHost(parsed) is not { } host)
		{
			reason = "The text is not an ss:// URI with a host and a port.";
			return false;
		}

		// System.Uri has removed dot segments by now, so a path that they reduce to nothing passes, such as /a/.. too. Disabling that canonicalization would also stop it from splitting off the fragment.
		if (parsed.AbsolutePath is not ("" or "/"))
		{
			reason = "The URI has a path, where SIP002 allows a slash at most.";
			return false;
		}

		// Percent-encoded user information has a colon between the method and the password, and Base64URL has none.
		bool isPercentEncoded = parsed.UserInfo.Contains(':');
		string userInfo = isPercentEncoded ? parsed.UserInfo : DecodeBase64Url(Uri.UnescapeDataString(parsed.UserInfo));

		if (userInfo.Split(':', 2) is not [{ Length: > 0 } method, { } password])
		{
			reason = "The user information is neither a method and a password nor their Base64URL.";
			return false;
		}

		if (isPercentEncoded)
		{
			method = Uri.UnescapeDataString(method);
			password = Uri.UnescapeDataString(password);
		}
		else if (Is2022(method))
		{
			reason = "The user information of a method of the 2022 edition is not Base64URL but percent-encoded.";
			return false;
		}

		string[] plugin = HttpUtility.ParseQueryString(parsed.Query).GetValues("plugin") is [.., { Length: > 0 } argument] ? argument.Split(';', 2) : [];

		result = new ShadowsocksUri(method, password, host, (ushort)parsed.Port)
		{
			Plugin = plugin.ElementAtOrDefault(0),
			PluginOptions = plugin.ElementAtOrDefault(1),
			Name = parsed.Fragment.Length > 1 ? Uri.UnescapeDataString(parsed.Fragment.AsSpan(1)) : null
		};
		reason = null;
		return true;
	}

	private static bool Is2022(string method)
	{
		return method.StartsWith("2022-", StringComparison.Ordinal);
	}

	private static string? GetHost(Uri uri)
	{
		try
		{
			return uri.IdnHost;
		}
		catch (UriFormatException)
		{
			// TryCreate accepts Unicode hosts that have no ASCII form.
			return null;
		}
	}

	// Returns an empty string for text that is not the Base64URL of UTF-8.
	private static string DecodeBase64Url(string text)
	{
		byte[] buffer = new byte[Base64Url.GetMaxDecodedLength(text.Length)];
		OperationStatus status = Base64Url.DecodeFromChars(text, buffer, out _, out int length);
		ReadOnlySpan<byte> utf8 = buffer.AsSpan(0, length);
		return status is OperationStatus.Done && Utf8.IsValid(utf8) ? Encoding.UTF8.GetString(utf8) : "";
	}
}
