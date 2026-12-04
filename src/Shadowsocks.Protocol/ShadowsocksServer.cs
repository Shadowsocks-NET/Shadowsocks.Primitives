using Shadowsocks.Crypto;
using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;
using System.IO.Pipelines;

namespace Shadowsocks.Protocol;

/// <summary>
/// Accepts the connections and UDP sessions of one key, or of the users behind one identity key (SIP023). An instance is thread-safe, and does not own the keys.
/// </summary>
/// <remarks>
/// <para>
/// Use one instance for every listener of the key, and for as long as the key is served: it remembers the requests of the 2022 edition, so that none is accepted twice. Only a restart, or a clock that is set back later, can make an old one valid once more.
/// </para>
/// <para>
/// For the 2022 edition, the first read from a transport must return the whole header of the request, as that from a TCP connection does.
/// </para>
/// <para>
/// A failed accept neither writes to the transport nor closes it. After a <see cref="ShadowsocksException" /> the peer may be a probe, which must not find out how much was read, so the caller reacts to every failure in the same way:
/// it reads on and discards everything until the peer closes or a timeout; or, for the 2022 edition only, it resets the connection at once (<c>socket.Close(0)</c>). A probe of the older methods could tell from a reset where the first chunk ends.
/// </para>
/// </remarks>
public sealed class ShadowsocksServer
{
	// By the hashes of their keys; null for a server without users.
	private volatile Dictionary<UInt128, KeyValuePair<string, ShadowsocksKey>>? _users;

	/// <summary>
	/// Initializes a server whose clients use its key.
	/// </summary>
	/// <param name="key">The key.</param>
	/// <param name="timeProvider">The clock; <see cref="TimeProvider.System" /> by default.</param>
	/// <exception cref="ArgumentException"><paramref name="key" /> has identity keys.</exception>
	public ShadowsocksServer(ShadowsocksKey key, TimeProvider? timeProvider = null)
	{
		ArgumentNullException.ThrowIfNull(key);

		if (key.IdentityKeys.Count is not 0)
		{
			throw new ArgumentException("The key of a server has no identity keys.", nameof(key));
		}

		Key = key;
		TimeProvider = timeProvider ?? TimeProvider.System;
		Salts = new SaltFilter(TimeProvider);
	}

	/// <summary>
	/// Initializes a server whose clients use their own keys behind its identity key.
	/// </summary>
	/// <param name="identityKey">The identity key, of an AES method of the 2022 edition.</param>
	/// <param name="users">The keys of the users, by name.</param>
	/// <param name="timeProvider">The clock; <see cref="TimeProvider.System" /> by default.</param>
	/// <exception cref="ArgumentException"><paramref name="identityKey" /> has identity keys or another method, or <see cref="UpdateUsers" /> would refuse <paramref name="users" />.</exception>
	public ShadowsocksServer(ShadowsocksKey identityKey, IReadOnlyDictionary<string, ShadowsocksKey> users, TimeProvider? timeProvider = null) : this(CheckIdentityKey(identityKey), timeProvider)
	{
		_users = CreateUserTable(users);
	}

	internal ShadowsocksKey Key { get; }

	internal TimeProvider TimeProvider { get; }

	internal SaltFilter Salts { get; }

	internal bool HasUsers => _users is not null;

	/// <summary>
	/// Replaces the users. Requests and packets that arrive later are accepted only from the new ones, also those of UDP sessions that exist; TCP connections that exist go on.
	/// </summary>
	/// <remarks>Users are known by the values of their keys, so a user whose key was read again goes on. Dispose the former instances only after the connections and UDP sessions that use them.</remarks>
	/// <param name="users">The keys of the users, by name. No two users may share a key.</param>
	/// <exception cref="ArgumentException">A key is null, has identity keys or another method than the server, or is the identity key or the key of another user.</exception>
	/// <exception cref="InvalidOperationException">The server has no users.</exception>
	public void UpdateUsers(IReadOnlyDictionary<string, ShadowsocksKey> users)
	{
		if (!HasUsers)
		{
			throw new InvalidOperationException("The clients of this server use its key.");
		}

		_users = CreateUserTable(users);
	}

	/// <summary>
	/// Reads the request of a client from a stream.
	/// </summary>
	/// <param name="transport">The stream, which the result disposes.</param>
	/// <param name="cancellationToken">A token to cancel the wait, such as that of a timeout.</param>
	/// <returns>The connection.</returns>
	/// <exception cref="ShadowsocksException">The request is not valid: see the remarks of the class.</exception>
	public async ValueTask<ShadowsocksStream> AcceptAsync(Stream transport, CancellationToken cancellationToken = default)
	{
		ArgumentNullException.ThrowIfNull(transport);
		return new ShadowsocksStream(await AcceptAsync(new StreamTransport(transport), cancellationToken).ConfigureAwait(false), transport);
	}

	/// <summary>
	/// Reads the request of a client from a pipe.
	/// </summary>
	/// <param name="transport">The pipe, whose ends the result completes.</param>
	/// <param name="cancellationToken">A token to cancel the wait, such as that of a timeout.</param>
	/// <returns>The connection.</returns>
	/// <exception cref="ShadowsocksException">The request is not valid: see the remarks of the class.</exception>
	public async ValueTask<ShadowsocksPipe> AcceptAsync(IDuplexPipe transport, CancellationToken cancellationToken = default)
	{
		ArgumentNullException.ThrowIfNull(transport);
		return new ShadowsocksPipe(await AcceptAsync(new PipeTransport(transport), cancellationToken).ConfigureAwait(false));
	}

	/// <summary>
	/// Tries to read the session of a packet of the 2022 edition, by which the caller finds its decoder. The packet is not changed, and nothing is authenticated.
	/// </summary>
	/// <param name="packet">The packet.</param>
	/// <param name="sessionId">The session ID, of which every value is valid. On a server with users its upper half comes from the identity header, so that no user can take the session of another one.</param>
	/// <returns><see langword="true" /> on success; <see langword="false" /> if the packet is too short, or the method is not of the 2022 edition and has no sessions, so that a client is known by its address.</returns>
	public bool TryReadSessionId(ReadOnlySpan<byte> packet, out UInt128 sessionId)
	{
		if (!ShadowsocksUdpDecoder.TryReadSeparateHeader(Key, packet, out UInt128 header))
		{
			sessionId = default;
			return false;
		}

		// At least a tag follows the separate header, which is as long as an identity header.
		UInt128 identityHash = HasUsers ? Key.DecryptBlock(BinaryPrimitives.ReadUInt128BigEndian(packet.Slice(ShadowsocksUdpEncoder.BlockSize))) ^ header : 0;
		sessionId = new UInt128((ulong)(identityHash >> 64), (ulong)(header >> 64));
		return true;
	}

	internal bool TryGetUser(UInt128 identityHash, [NotNullWhen(true)] out string? name, [NotNullWhen(true)] out ShadowsocksKey? key)
	{
		(name, key) = _users?.GetValueOrDefault(identityHash) ?? default;
		return key is not null;
	}

	// Checked before the other constructor runs, so that an exception names this parameter.
	private static ShadowsocksKey CheckIdentityKey(ShadowsocksKey identityKey)
	{
		ArgumentNullException.ThrowIfNull(identityKey);

		if (identityKey.IdentityKeys.Count is not 0 || !identityKey.Method.IsAead2022 || identityKey.Method == ShadowsocksMethod.Aead2022ChaCha20Poly1305)
		{
			throw new ArgumentException("An identity key is a single key of an AES method of the 2022 edition.", nameof(identityKey));
		}

		return identityKey;
	}

	private async ValueTask<Connection> AcceptAsync<TTransport>(TTransport transport, CancellationToken cancellationToken) where TTransport : struct, ITransport
	{
		Connection<TTransport> connection = new(transport, new ShadowsocksTcpDecoder(this));
		await connection.AcceptAsync(cancellationToken).ConfigureAwait(false);
		return connection;
	}

	private Dictionary<UInt128, KeyValuePair<string, ShadowsocksKey>> CreateUserTable(IReadOnlyDictionary<string, ShadowsocksKey> users)
	{
		ArgumentNullException.ThrowIfNull(users);

		Dictionary<UInt128, KeyValuePair<string, ShadowsocksKey>> table = new(users.Count);

		foreach (KeyValuePair<string, ShadowsocksKey> user in users)
		{
			// Everybody knows the identity key, so it cannot be that of a user as well.
			if (user.Value is null || user.Value.Method != Key.Method || user.Value.IdentityKeys.Count is not 0 || user.Value.IdentityHash == Key.IdentityHash || !table.TryAdd(user.Value.IdentityHash, user))
			{
				throw new ArgumentException($"The key of the user {user.Key} is null, has identity keys or another method, or is not a key of its own.", nameof(users));
			}
		}

		return table;
	}
}
