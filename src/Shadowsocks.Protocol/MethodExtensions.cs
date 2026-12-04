using Shadowsocks.Crypto;

namespace Shadowsocks.Protocol;

internal static class MethodExtensions
{
	extension(ShadowsocksMethod method)
	{
		public bool IsAead2022 => method.Category is ShadowsocksMethodCategory.Aead2022;
	}
}
