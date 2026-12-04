using CryptoBase.Ciphers.Aead;
using CryptoBase.Ciphers.Blocks.Aes;
using CryptoBase.Ciphers.Modes;
using System.Diagnostics.CodeAnalysis;

namespace Shadowsocks.Crypto;

/// <summary>
/// Identifies a Shadowsocks encryption method.
/// </summary>
public sealed class ShadowsocksMethod
{
	private ShadowsocksMethod(string name, ShadowsocksMethodCategory category, int keySize, Func<ReadOnlySpan<byte>, AeadCipher> createCipher)
	{
		Name = name;
		Category = category;
		KeySize = keySize;
		CreateCipher = createCipher;
	}

	/// <summary>
	/// Gets 2022-blake3-aes-128-gcm.
	/// </summary>
	public static ShadowsocksMethod Aead2022Aes128Gcm { get; } = new("2022-blake3-aes-128-gcm", ShadowsocksMethodCategory.Aead2022, 16, static key => GcmMode<AesCipher>.Create(key));

	/// <summary>
	/// Gets 2022-blake3-aes-256-gcm.
	/// </summary>
	public static ShadowsocksMethod Aead2022Aes256Gcm { get; } = new("2022-blake3-aes-256-gcm", ShadowsocksMethodCategory.Aead2022, 32, static key => GcmMode<AesCipher>.Create(key));

	/// <summary>
	/// Gets 2022-blake3-chacha20-poly1305.
	/// </summary>
	public static ShadowsocksMethod Aead2022ChaCha20Poly1305 { get; } = new("2022-blake3-chacha20-poly1305", ShadowsocksMethodCategory.Aead2022, 32, static key => new ChaCha20Poly1305Cipher(key));

	/// <summary>
	/// Gets aes-128-gcm.
	/// </summary>
	public static ShadowsocksMethod Aes128Gcm { get; } = new("aes-128-gcm", ShadowsocksMethodCategory.Aead, 16, static key => GcmMode<AesCipher>.Create(key));

	/// <summary>
	/// Gets aes-192-gcm.
	/// </summary>
	public static ShadowsocksMethod Aes192Gcm { get; } = new("aes-192-gcm", ShadowsocksMethodCategory.Aead, 24, static key => GcmMode<AesCipher>.Create(key));

	/// <summary>
	/// Gets aes-256-gcm.
	/// </summary>
	public static ShadowsocksMethod Aes256Gcm { get; } = new("aes-256-gcm", ShadowsocksMethodCategory.Aead, 32, static key => GcmMode<AesCipher>.Create(key));

	/// <summary>
	/// Gets chacha20-ietf-poly1305.
	/// </summary>
	public static ShadowsocksMethod ChaCha20Poly1305 { get; } = new("chacha20-ietf-poly1305", ShadowsocksMethodCategory.Aead, 32, static key => new ChaCha20Poly1305Cipher(key));

	/// <summary>
	/// Gets xchacha20-ietf-poly1305.
	/// </summary>
	public static ShadowsocksMethod XChaCha20Poly1305 { get; } = new("xchacha20-ietf-poly1305", ShadowsocksMethodCategory.Aead, 32, static key => new XChaCha20Poly1305Cipher(key));

	/// <summary>
	/// Gets none, which neither encrypts nor authenticates: anyone on the path can read and change the data.
	/// </summary>
	public static ShadowsocksMethod None { get; } = new("none", ShadowsocksMethodCategory.None, 0, static _ => throw new InvalidOperationException("The method none has no cipher."));

	// Static initializers run in textual order, so this follows the properties that it lists.
	private static readonly ShadowsocksMethod[] Methods = [Aead2022Aes128Gcm, Aead2022Aes256Gcm, Aead2022ChaCha20Poly1305, Aes128Gcm, Aes192Gcm, Aes256Gcm, ChaCha20Poly1305, XChaCha20Poly1305, None];

	/// <summary>
	/// Gets the name used in configurations and URIs, such as <c>2022-blake3-aes-256-gcm</c>.
	/// </summary>
	public string Name { get; }

	/// <summary>
	/// Gets the length of a key and of a salt, in bytes; 0 for <see cref="None" />.
	/// </summary>
	public int KeySize { get; }

	/// <summary>
	/// Gets the category: the methods of the 2022 edition take a pre-shared key, and the AEAD methods before them a password.
	/// </summary>
	public ShadowsocksMethodCategory Category { get; }

	internal bool IsAead2022 => Category is ShadowsocksMethodCategory.Aead2022;

	internal Func<ReadOnlySpan<byte>, AeadCipher> CreateCipher { get; }

	/// <summary>
	/// Tries to find the method with a name, which is case-sensitive; <c>plain</c> is another name of <see cref="None" />.
	/// </summary>
	/// <param name="name">The name.</param>
	/// <param name="method">The method, or <see langword="null" />.</param>
	/// <returns><see langword="true" /> if the method is supported; otherwise, <see langword="false" />.</returns>
	public static bool TryParse([NotNullWhen(true)] string? name, [NotNullWhen(true)] out ShadowsocksMethod? method)
	{
		method = name is "plain" ? None : Array.Find(Methods, candidate => candidate.Name == name);
		return method is not null;
	}

	/// <summary>
	/// Returns <see cref="Name" />.
	/// </summary>
	/// <returns>The name.</returns>
	public override string ToString()
	{
		return Name;
	}
}
