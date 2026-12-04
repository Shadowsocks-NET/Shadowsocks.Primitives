namespace Shadowsocks.Crypto;

/// <summary>
/// Specifies the category of a <see cref="ShadowsocksMethod" />.
/// </summary>
public enum ShadowsocksMethodCategory
{
	/// <summary>
	/// No encryption: <see cref="ShadowsocksMethod.None" />.
	/// </summary>
	None,

	/// <summary>
	/// The AEAD methods before the 2022 edition, which take a password.
	/// </summary>
	Aead,

	/// <summary>
	/// The methods of the 2022 edition (SIP022), which take a pre-shared key.
	/// </summary>
	Aead2022
}
