// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Tum.Siem.Application.Contracts.Identity;
using Tum.Siem.Application.Ports.Identity;
using Tum.Siem.Application.Ports.Persistence;
using Tum.Siem.Domain.Authorization;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Application.Contracts.Persistence;
using Tum.Siem.Infrastructure.Serialization;

using Tum.Trust.Security.Infrastructure.Logging;
namespace Tum.Siem.Infrastructure.Identity;

/// <summary>
/// Bootstrap user configuration entry used when seeding accounts from configuration or tests.
/// </summary>
public sealed record AuthBootstrapUser
{
    public string Username { get; set; } = string.Empty;
    public string Password { get; set; } = string.Empty;
    public string FullName { get; set; } = string.Empty;
    public string Role { get; set; } = string.Empty;
    public string Department { get; set; } = string.Empty;
    public IReadOnlyList<string>? Permissions { get; init; }
}

/// <summary>
/// Enterprise authentication and RBAC user management service with HMAC-SHA256 token signing,
/// per-user PBKDF2-SHA256 password hashing, token expiration/revocation enforcement,
/// and durable atomic JSON registry persistence.
/// </summary>
public sealed class AuthService : IAuthService, IDisposable
{
    private const int Pbkdf2Iterations = 120_000;
    private const int SaltSizeBytes = 16;
    private const int HashSizeBytes = 32;
    private const int DefaultTokenLifetimeSeconds = 3600;
    private const long ClockSkewToleranceSeconds = 60;
    private const int MinPasswordLength = 8;
    private const string RegistryFileName = "users_registry.json";
    private const string GroupsFileName = "permission_groups.json";
    private const string RevokedTokensFileName = "revoked_tokens.json";
    private const string GroupsSettingKey = "rbac_permission_groups";

    private static readonly Regex ValidUsernameRegex = new(
        @"^[a-zA-Z0-9._-]{3,64}$",
        RegexOptions.Compiled,
        TimeSpan.FromMilliseconds(100));

    /// <summary>':' never appears in a local username (the API validator rejects it); it marks federated actors.</summary>
    private static bool IsReservedUsername(string username) => username.Contains(':');

    private static readonly Regex ValidGroupIdRegex = new(
        @"^[a-z0-9][a-z0-9_-]{1,47}$",
        RegexOptions.Compiled,
        TimeSpan.FromMilliseconds(100));

    private static readonly JsonSerializerOptions RegistryJsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    private readonly ILogger<AuthService> _logger;
    private readonly byte[] _tokenSigningSecret;
    private readonly TimeProvider _timeProvider;
    private readonly int _tokenLifetimeSeconds;
    private readonly string? _registryFilePath;
    private readonly string? _groupsFilePath;
    private readonly string? _revokedTokensFilePath;
    private readonly IControlPlaneStore? _controlPlaneStore;
    private bool _revokedTokensLoadFailed;

    /// <summary>Control-plane setting recording that role templates were upgraded to <see cref="SiemPermissions.TemplateVersion"/>.</summary>
    internal const string TemplateVersionSettingKey = "rbac.templates.version";
    private readonly List<AuthBootstrapUser> _pendingBootstrapUsers = new();
    private readonly object _usersLock = new();
    private bool _storeLoaded;

    private sealed record UserRecord(
        string Username,
        byte[] Salt,
        byte[] PasswordHash,
        string FullName,
        string Role,
        string Department,
        bool IsActive,
        IReadOnlyList<string> Permissions,
        DateTimeOffset CreatedAtUtc,
        DateTimeOffset UpdatedAtUtc,
        string TenantId = TenantIds.Default);

    internal sealed record PersistedUserRecord
    {
        public int SchemaVersion { get; init; }
        public string Username { get; set; } = string.Empty;
        public string SaltBase64 { get; set; } = string.Empty;
        public string PasswordHashBase64 { get; set; } = string.Empty;
        public string FullName { get; set; } = string.Empty;
        public string Role { get; set; } = string.Empty;
        public string Department { get; set; } = string.Empty;
        public string? TenantId { get; set; }
        public bool IsActive { get; set; } = true;
        public List<string>? Permissions { get; init; }
        public DateTimeOffset CreatedAtUtc { get; init; }
        public DateTimeOffset UpdatedAtUtc { get; init; }
    }

    internal sealed record PersistedRevokedTokenRecord
    {
        public string Jti { get; set; } = string.Empty;
        public DateTimeOffset ExpiresAtUtc { get; set; }
    }

    internal sealed record TokenPayload(
        string Username,
        string FullName,
        string Role,
        string Department,
        string Jti,
        long Iat,
        long Exp,
        string? Aid = null);

    /// <summary>
    /// Account incarnation id: the creation instant in microseconds. Immutable for an account, new for a recreated
    /// username, and stable through the JSON registry and Postgres (timestamptz keeps microseconds).
    /// ponytail: derived, not stored; a delete + recreate inside the same microsecond would collide.
    /// </summary>
    private static string AccountIdOf(UserRecord user)
        => "acct-" + (user.CreatedAtUtc.UtcTicks / 10).ToString(System.Globalization.CultureInfo.InvariantCulture);

    private sealed record PermissionGroupRecord(
        string GroupId,
        string Name,
        string Description,
        IReadOnlyList<string> Permissions,
        List<string> MemberUsernames,
        DateTimeOffset CreatedAtUtc,
        DateTimeOffset UpdatedAtUtc);

    internal sealed record PersistedGroupRecord
    {
        public string GroupId { get; set; } = string.Empty;
        public string Name { get; set; } = string.Empty;
        public string Description { get; set; } = string.Empty;
        public List<string>? Permissions { get; init; }
        public List<string>? MemberUsernames { get; init; }
        public DateTimeOffset CreatedAtUtc { get; init; }
        public DateTimeOffset UpdatedAtUtc { get; init; }
    }

    // Registry contents as of the last load or write (fingerprint per username): the base of the three-way merge
    // that keeps one replica's write from dropping changes another replica made since.
    private readonly Dictionary<string, string> _syncedUsers = new(StringComparer.OrdinalIgnoreCase);
    private bool _registryLockHeld;
    private readonly Dictionary<string, UserRecord> _users = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, PermissionGroupRecord> _groups = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, DateTimeOffset> _revokedTokens = new(StringComparer.Ordinal);

    /// <summary>
    /// Siem:Tenancy:Enabled. Off by default: only the WORM ledger is per-tenant so far, so accounts in other tenants
    /// are refused until the remaining stores (Postgres, ClickHouse, agents) are tenant-scoped too.
    /// </summary>
    private readonly bool _tenancyEnabled;

    public AuthService(
        ILogger<AuthService>? logger = null,
        IConfiguration? configuration = null,
        IControlPlaneStore? controlPlaneStore = null)
    {
        _logger = logger ?? NullLogger<AuthService>.Instance;
        configuration ??= new ConfigurationBuilder().Build();

        _controlPlaneStore = controlPlaneStore;
        _timeProvider = TimeProvider.System;
        _tokenLifetimeSeconds = ResolveTokenLifetime(configuration);
        _tokenSigningSecret = ResolveSigningKey(configuration);
        _tenancyEnabled = bool.TryParse(configuration["Siem:Tenancy:Enabled"], out bool tenancy) && tenancy;
        _registryFilePath = _controlPlaneStore != null
            ? null
            : ResolveRegistryFilePath(configuration["Siem:StorageDirectory"]);
        _groupsFilePath = _controlPlaneStore != null
            ? null
            : ResolveGroupsFilePath(configuration["Siem:StorageDirectory"]);
        _revokedTokensFilePath = _controlPlaneStore != null
            ? null
            : ResolveRevokedTokensFilePath(configuration["Siem:StorageDirectory"]);

        CollectConfiguredBootstrapUsers(configuration);
        if (_controlPlaneStore == null)
        {
            InitializeLocalAccountsLocked();
        }
    }

    private AuthService(
        ILogger<AuthService> logger,
        IEnumerable<AuthBootstrapUser> bootstrapUsers,
        byte[]? signingKey,
        TimeProvider? timeProvider,
        int tokenLifetimeSeconds,
        string? storageDirectory,
        IControlPlaneStore? controlPlaneStore = null)
    {
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        ArgumentNullException.ThrowIfNull(bootstrapUsers);

        _controlPlaneStore = controlPlaneStore;
        _timeProvider = timeProvider ?? TimeProvider.System;
        _tokenLifetimeSeconds = tokenLifetimeSeconds > 0 ? tokenLifetimeSeconds : DefaultTokenLifetimeSeconds;
        _tokenSigningSecret = signingKey is { Length: >= 32 }
            ? signingKey.ToArray()
            : RandomNumberGenerator.GetBytes(32);

        _registryFilePath = _controlPlaneStore != null || string.IsNullOrWhiteSpace(storageDirectory)
            ? null
            : Path.Combine(storageDirectory.Trim(), RegistryFileName);
        _groupsFilePath = _controlPlaneStore != null || string.IsNullOrWhiteSpace(storageDirectory)
            ? null
            : Path.Combine(storageDirectory.Trim(), GroupsFileName);
        _revokedTokensFilePath = _controlPlaneStore != null || string.IsNullOrWhiteSpace(storageDirectory)
            ? null
            : Path.Combine(storageDirectory.Trim(), RevokedTokensFileName);

        foreach (var user in bootstrapUsers)
        {
            if (!string.IsNullOrWhiteSpace(user.Username) && !string.IsNullOrWhiteSpace(user.Password))
            {
                _pendingBootstrapUsers.Add(user);
            }
        }

        if (_controlPlaneStore == null)
        {
            InitializeLocalAccountsLocked();
        }
    }

    /// <summary>
    /// Creates an isolated <see cref="AuthService"/> instance for unit tests with deterministic bootstrap credentials,
    /// signing key, time provider, and optional persistence storage directory or control-plane store.
    /// </summary>
    public static AuthService CreateWithUsers(
        ILogger<AuthService> logger,
        IEnumerable<AuthBootstrapUser> bootstrapUsers,
        byte[]? signingKey = null,
        TimeProvider? timeProvider = null,
        int tokenLifetimeSeconds = DefaultTokenLifetimeSeconds,
        string? storageDirectory = null,
        IControlPlaneStore? controlPlaneStore = null)
        => new(logger, bootstrapUsers, signingKey, timeProvider, tokenLifetimeSeconds, storageDirectory, controlPlaneStore);

    private static string ResolveRegistryFilePath(string? configuredStorageDirectory)
    {
        string rawDir = string.IsNullOrWhiteSpace(configuredStorageDirectory)
            ? "tum_logs"
            : configuredStorageDirectory.Trim();

        string storageDir = Path.IsPathRooted(rawDir)
            ? rawDir
            : Path.Combine(AppContext.BaseDirectory, rawDir);

        return Path.Combine(storageDir, RegistryFileName);
    }

    private static string ResolveGroupsFilePath(string? configuredStorageDirectory)
    {
        string rawDir = string.IsNullOrWhiteSpace(configuredStorageDirectory)
            ? "tum_logs"
            : configuredStorageDirectory.Trim();

        string storageDir = Path.IsPathRooted(rawDir)
            ? rawDir
            : Path.Combine(AppContext.BaseDirectory, rawDir);

        return Path.Combine(storageDir, GroupsFileName);
    }

    private static string ResolveRevokedTokensFilePath(string? configuredStorageDirectory)
    {
        string rawDir = string.IsNullOrWhiteSpace(configuredStorageDirectory)
            ? "tum_logs"
            : configuredStorageDirectory.Trim();

        string storageDir = Path.IsPathRooted(rawDir)
            ? rawDir
            : Path.Combine(AppContext.BaseDirectory, rawDir);

        return Path.Combine(storageDir, RevokedTokensFileName);
    }

    private static int ResolveTokenLifetime(IConfiguration configuration)
    {
        if (int.TryParse(configuration["Auth:TokenLifetimeSeconds"], out int configured) && configured > 0)
        {
            return configured;
        }

        return DefaultTokenLifetimeSeconds;
    }

    private byte[] ResolveSigningKey(IConfiguration configuration)
    {
        string? configuredSecret = configuration["Auth:SigningKey"];
        if (string.IsNullOrWhiteSpace(configuredSecret))
        {
            configuredSecret = Environment.GetEnvironmentVariable("TUM_AUTH_SECRET");
        }

        if (!string.IsNullOrWhiteSpace(configuredSecret))
        {
            byte[] secretBytes = Encoding.UTF8.GetBytes(configuredSecret);
            if (secretBytes.Length < 32)
            {
                _logger.LogWarning("Configured Auth signing key is shorter than 32 bytes; deriving 256-bit HMAC key via SHA-256.");
            }
            return SHA256.HashData(secretBytes);
        }

        _logger.LogWarning("No Auth:SigningKey or TUM_AUTH_SECRET configured. Generating ephemeral per-process CSPRNG 256-bit HMAC key.");
        return RandomNumberGenerator.GetBytes(32);
    }

    private void CollectConfiguredBootstrapUsers(IConfiguration configuration)
    {
        var configuredUsers = configuration.GetSection("Auth:Users").Get<List<AuthBootstrapUser>>();
        if (configuredUsers != null)
        {
            foreach (var u in configuredUsers)
            {
                if (!string.IsNullOrWhiteSpace(u.Username) && !string.IsNullOrWhiteSpace(u.Password))
                {
                    _pendingBootstrapUsers.Add(u);
                }
            }
        }

        AddEnvBootstrapCandidate(
            "admin",
            configuration["Auth:AdminPassword"] ?? Environment.GetEnvironmentVariable("TUM_ADMIN_PASSWORD"),
            "Lead SecOps Director",
            AdminUserRoles.Administrator,
            "Global Security Operations");

        AddEnvBootstrapCandidate(
            "analyst",
            configuration["Auth:AnalystPassword"] ?? Environment.GetEnvironmentVariable("TUM_ANALYST_PASSWORD"),
            "Senior Incident Responder",
            AdminUserRoles.SocAnalyst,
            "Threat Hunting Team");

        AddEnvBootstrapCandidate(
            "auditor",
            configuration["Auth:AuditorPassword"] ?? Environment.GetEnvironmentVariable("TUM_AUDITOR_PASSWORD"),
            "Regulatory Compliance Auditor",
            AdminUserRoles.ComplianceAuditor,
            "Legal & Section 26 Office");
    }

    private void AddEnvBootstrapCandidate(string username, string? password, string fullName, string role, string department)
    {
        if (string.IsNullOrWhiteSpace(password))
        {
            return;
        }

        _pendingBootstrapUsers.Add(new AuthBootstrapUser
        {
            Username = username,
            Password = password,
            FullName = fullName,
            Role = role,
            Department = department
        });
    }

    private void InitializeLocalAccountsLocked()
    {
        lock (_usersLock)
        {
            // Replicas sharing the registry seed under one cross-process lock: the second one reads what the first
            // wrote and adopts its account identities instead of minting its own.
            using FileStream? registryLock = AcquireRegistryLock();
            _registryLockHeld = registryLock != null;
            try
            {
                InitializeLocalAccountsUnderRegistryLock();
            }
            finally
            {
                _registryLockHeld = false;
            }
        }
    }

    private void InitializeLocalAccountsUnderRegistryLock()
    {
        {
            // Load persisted users BEFORE bootstrap seeding so persisted updates survive restarts.
            bool registryNeedsWrite = LoadPersistedUsersLocked(out bool registryLoadFailed);
            _registryLoadFailed = registryLoadFailed;
            LoadPersistedRevokedTokensLocked();

            foreach (var u in _pendingBootstrapUsers)
            {
                if (string.IsNullOrWhiteSpace(u.Username) || string.IsNullOrWhiteSpace(u.Password))
                {
                    continue;
                }

                string username = u.Username.Trim();
                if (IsReservedUsername(username))
                {
                    _logger.LogWarning("Skipping account '{Username}': ':' is reserved for non-local (federated) identities.", username);
                    continue;
                }

                if (_users.ContainsKey(username))
                {
                    continue;
                }

                string role = AdminUserRoles.TryNormalize(u.Role, out var normalizedRole)
                    ? normalizedRole
                    : AdminUserRoles.SocAnalyst;

                AddAccountLocked(
                    username,
                    u.Password,
                    string.IsNullOrWhiteSpace(u.FullName) ? username : u.FullName.Trim(),
                    role,
                    (u.Department ?? string.Empty).Trim(),
                    isActive: true,
                    permissions: SiemPermissions.ResolveEffectivePermissions(role, u.Permissions));
                registryNeedsWrite = true;
            }

            // Persist seeded (or back-filled) accounts now: their creation instant is their identity, and an
            // in-memory-only seed would get a new one at the next start, signing every session out.
            // Never replace a registry that exists but failed to load with a bootstrap-only snapshot.
            if (registryNeedsWrite && !registryLoadFailed && !string.IsNullOrWhiteSpace(_registryFilePath))
            {
                try
                {
                    PersistUsersAtomicallyLocked();
                }
                catch (Exception ex)
                {
                    _logger.LogWarning(ex, "Failed to persist seeded accounts to {Path}; sessions will not survive a restart until a user write succeeds.", _registryFilePath);
                }
            }

            LoadPersistedGroupsLocked();
            if (_users.Count == 0)
            {
                _logger.LogWarning("No authentication accounts configured via persisted registry, Auth:Users, or TUM_*_PASSWORD environment variables. Login will fail closed.");
            }
        }
    }

    private string? _lastGroupsFileSnapshotHash;
    private FileSystemWatcher? _groupsWatcher;
    private int _groupsSnapshotDirty;

    private void EnsureGroupsWatcherLocked()
    {
        if (_groupsWatcher != null || _controlPlaneStore != null || string.IsNullOrWhiteSpace(_groupsFilePath))
        {
            return;
        }

        string? dir = Path.GetDirectoryName(_groupsFilePath);
        string? fileName = Path.GetFileName(_groupsFilePath);
        if (string.IsNullOrEmpty(dir) || string.IsNullOrEmpty(fileName) || !Directory.Exists(dir))
        {
            return;
        }

        try
        {
            var watcher = new FileSystemWatcher(dir, fileName)
            {
                NotifyFilter = NotifyFilters.LastWrite | NotifyFilters.FileName | NotifyFilters.Size | NotifyFilters.CreationTime,
                IncludeSubdirectories = false
            };

            FileSystemEventHandler markDirty = (_, _) => Interlocked.Exchange(ref _groupsSnapshotDirty, 1);
            RenamedEventHandler markRenamed = (_, _) => Interlocked.Exchange(ref _groupsSnapshotDirty, 1);
            ErrorEventHandler markError = (_, _) => Interlocked.Exchange(ref _groupsSnapshotDirty, 1);

            watcher.Changed += markDirty;
            watcher.Created += markDirty;
            watcher.Deleted += markDirty;
            watcher.Renamed += markRenamed;
            watcher.Error += markError;
            watcher.EnableRaisingEvents = true;
            _groupsWatcher = watcher;
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "Unable to attach FileSystemWatcher for '{Path}'; falling back to snapshot polling.", _groupsFilePath);
        }
    }

    private static bool TryReadGroupsFileSnapshot(string path, out byte[] bytes, out string sha256Hex)
    {
        for (int attempt = 0; attempt < 3; attempt++)
        {
            var infoBefore = new FileInfo(path);
            if (!infoBefore.Exists)
            {
                break;
            }

            DateTime writeBefore = infoBefore.LastWriteTimeUtc;
            long lengthBefore = infoBefore.Length;
            byte[] readBytes = File.ReadAllBytes(path);

            var infoAfter = new FileInfo(path);
            if (infoAfter.Exists &&
                infoAfter.LastWriteTimeUtc == writeBefore &&
                infoAfter.Length == lengthBefore &&
                readBytes.Length == lengthBefore)
            {
                bytes = readBytes;
                sha256Hex = Convert.ToHexString(SHA256.HashData(readBytes)).ToLowerInvariant();
                return true;
            }
        }

        bytes = Array.Empty<byte>();
        sha256Hex = string.Empty;
        return false;
    }

    private void RefreshGroupsIfModifiedLocked()
    {
        try
        {
            if (_controlPlaneStore != null || string.IsNullOrWhiteSpace(_groupsFilePath))
            {
                return;
            }

            bool attachedNow = _groupsWatcher == null;
            EnsureGroupsWatcherLocked();
            if (!attachedNow && _groupsWatcher != null && Interlocked.Exchange(ref _groupsSnapshotDirty, 0) == 0)
            {
                return;
            }

            if (!File.Exists(_groupsFilePath))
            {
                if (_groups.Count > 0 || _lastGroupsFileSnapshotHash != null)
                {
                    _groups.Clear();
                    _lastGroupsFileSnapshotHash = null;
                }
                return;
            }

            if (!TryReadGroupsFileSnapshot(_groupsFilePath, out byte[] rawBytes, out string snapshotHash))
            {
                Interlocked.Exchange(ref _groupsSnapshotDirty, 1);
                return;
            }

            if (!string.Equals(snapshotHash, _lastGroupsFileSnapshotHash, StringComparison.Ordinal))
            {
                ApplyPersistedGroupsBytesLocked(rawBytes, snapshotHash);
            }
        }
        catch
        {
            // Retry on the next request if a transient lock prevented reading the updated groups snapshot.
            Interlocked.Exchange(ref _groupsSnapshotDirty, 1);
        }
    }

    private void EnsureStoreLoadedLocked()
    {
        if (_controlPlaneStore == null || _storeLoaded)
        {
            RefreshGroupsIfModifiedLocked();
            return;
        }

        var persistedUsers = _controlPlaneStore.LoadUsers();
        var persistedRevoked = _controlPlaneStore.LoadRevokedTokens(_timeProvider.GetUtcNow());

        // Rows carry no schema version, so the template upgrade runs once per database, marked by a setting; after it,
        // a revocation an administrator saves is never undone by a reload.
        string templateVersion = SiemPermissions.TemplateVersion.ToString(System.Globalization.CultureInfo.InvariantCulture);
        string? savedMarker = _controlPlaneStore.LoadSettingJson(TemplateVersionSettingKey)?.SettingValueJson?.Trim();
        bool promoteTemplates = savedMarker != templateVersion;
        // No marker: the database predates the upgrades (release 2.0 templates).
        int savedTemplateVersion = int.TryParse(savedMarker, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out int marker) ? marker : 2;
        var upgraded = new List<(UserRecord User, IReadOnlyList<string> Loaded)>();

        _users.Clear();
        foreach (var entry in persistedUsers)
        {
            if (string.IsNullOrWhiteSpace(entry.Username) ||
                entry.Salt.Length == 0 ||
                entry.PasswordHash.Length == 0)
            {
                continue;
            }

            string username = entry.Username.Trim();
            if (IsReservedUsername(username))
            {
                _logger.LogWarning("Skipping account '{Username}': ':' is reserved for non-local (federated) identities.", username);
                continue;
            }

            string role = AdminUserRoles.TryNormalize(entry.Role, out var normalizedRole)
                ? normalizedRole
                : AdminUserRoles.SocAnalyst;

            _users[username] = new UserRecord(
                Username: username,
                Salt: entry.Salt.ToArray(),
                PasswordHash: entry.PasswordHash.ToArray(),
                FullName: string.IsNullOrWhiteSpace(entry.FullName) ? username : entry.FullName.Trim(),
                Role: role,
                Department: (entry.Department ?? string.Empty).Trim(),
                IsActive: entry.IsActive,
                Permissions: SiemPermissions.ResolveEffectivePermissions(role, entry.Permissions, promotePreviousTemplate: promoteTemplates, savedTemplateVersion: savedTemplateVersion),
                CreatedAtUtc: entry.CreatedAtUtc,
                UpdatedAtUtc: entry.UpdatedAtUtc,
                TenantId: TenantIds.Normalize(entry.TenantId));
            if (promoteTemplates && !_users[username].Permissions.OrderBy(c => c, StringComparer.Ordinal).SequenceEqual(entry.Permissions.OrderBy(c => c, StringComparer.Ordinal)))
            {
                upgraded.Add((_users[username], entry.Permissions));
            }
        }

        if (promoteTemplates)
        {
            foreach (var (user, _loaded) in upgraded)
            {
                // Permissions only, and only if nobody changed them since this load: another instance's newer change
                // (a revocation, a password reset, a deactivation) is never overwritten.
                if (_controlPlaneStore.TryUpdatePermissions(user.Username, _loaded, user.Permissions, _timeProvider.GetUtcNow()))
                {
                    continue;
                }

                // The row changed meanwhile: this process must authorize from what the database says now, not from the
                // list it loaded before that change (a revocation must take effect here too). Gone means not cached.
                // Read again for every conflict: a snapshot taken for an earlier conflict can predate this account's change.
                var fresh = _controlPlaneStore.LoadUsers().FirstOrDefault(u => string.Equals(u.Username?.Trim(), user.Username, StringComparison.OrdinalIgnoreCase));
                if (fresh == null || fresh.Salt.Length == 0 || fresh.PasswordHash.Length == 0)
                {
                    _users.Remove(user.Username);
                    continue;
                }

                string freshRole = AdminUserRoles.TryNormalize(fresh.Role, out var normalizedFreshRole) ? normalizedFreshRole : AdminUserRoles.SocAnalyst;
                // The whole record comes from the row, identity included: if the name was deleted and recreated, the
                // account id (derived from CreatedAtUtc) changes, so the deleted account's tokens stop validating.
                _users[user.Username] = new UserRecord(
                    Username: user.Username,
                    Salt: fresh.Salt.ToArray(),
                    PasswordHash: fresh.PasswordHash.ToArray(),
                    FullName: string.IsNullOrWhiteSpace(fresh.FullName) ? user.Username : fresh.FullName.Trim(),
                    Role: freshRole,
                    Department: (fresh.Department ?? string.Empty).Trim(),
                    IsActive: fresh.IsActive,
                    Permissions: SiemPermissions.ResolveEffectivePermissions(freshRole, fresh.Permissions),
                    CreatedAtUtc: fresh.CreatedAtUtc,
                    UpdatedAtUtc: fresh.UpdatedAtUtc,
                    TenantId: TenantIds.Normalize(fresh.TenantId));
            }

            _controlPlaneStore.UpsertSettingJson(TemplateVersionSettingKey, templateVersion, "rbac-template-upgrade", _timeProvider.GetUtcNow());
        }

        _revokedTokens.Clear();
        foreach (var revoked in persistedRevoked)
        {
            if (!string.IsNullOrWhiteSpace(revoked.Jti))
            {
                _revokedTokens[revoked.Jti] = revoked.ExpiresAtUtc;
            }
        }

        foreach (var u in _pendingBootstrapUsers)
        {
            if (string.IsNullOrWhiteSpace(u.Username) || string.IsNullOrWhiteSpace(u.Password))
            {
                continue;
            }

            string username = u.Username.Trim();
            if (IsReservedUsername(username))
            {
                _logger.LogWarning("Skipping account '{Username}': ':' is reserved for non-local (federated) identities.", username);
                continue;
            }

            if (_users.ContainsKey(username))
            {
                continue;
            }

            string role = AdminUserRoles.TryNormalize(u.Role, out var normalizedRole)
                ? normalizedRole
                : AdminUserRoles.SocAnalyst;

            var record = BuildNewUserRecord(
                username,
                u.Password,
                string.IsNullOrWhiteSpace(u.FullName) ? username : u.FullName.Trim(),
                role,
                (u.Department ?? string.Empty).Trim(),
                isActive: true,
                permissions: SiemPermissions.ResolveEffectivePermissions(role, u.Permissions));

            _controlPlaneStore.UpsertUser(ToControlPlaneUserRecord(record));
            _users[username] = record;
        }

        if (_users.Count == 0)
        {
            _logger.LogWarning("No authentication accounts configured in control-plane store or bootstrap configuration. Login will fail closed.");
        }

        LoadPersistedGroupsLocked();
        _storeLoaded = true;
    }

    private static ControlPlaneUserRecord ToControlPlaneUserRecord(UserRecord user) => new()
    {
        Username = user.Username,
        Salt = user.Salt.ToArray(),
        PasswordHash = user.PasswordHash.ToArray(),
        FullName = user.FullName,
        Role = user.Role,
        Department = user.Department,
        TenantId = user.TenantId,
        IsActive = user.IsActive,
        Permissions = user.Permissions.ToArray(),
        CreatedAtUtc = user.CreatedAtUtc,
        UpdatedAtUtc = user.UpdatedAtUtc
    };

    /// <returns><c>true</c> if a loaded record had to be back-filled (no creation time) and should be written back.</returns>
    /// <summary>The registry file exists but could not be loaded: every write to it is refused (it holds accounts this
    /// process does not know about), until the file is fixed or restored and the service restarts.</summary>
    private bool _registryLoadFailed;

    private void EnsureRegistryWritableLocked()
    {
        if (_registryLoadFailed)
        {
            throw new InvalidOperationException(
                $"The users registry at {_registryFilePath} failed to load; refusing to overwrite it. Fix or restore the file and restart the service.");
        }
    }

    private bool LoadPersistedUsersLocked(out bool loadFailed)
    {
        var records = ReadRegistryLocked(out loadFailed, out bool backfilled);
        if (records == null)
        {
            return false;
        }

        foreach (var record in records)
        {
            _users[record.Username] = record;
        }

        RememberSyncedUsersLocked(records);
        return backfilled;
    }

    /// <summary>The registry file's users, <c>null</c> if there is no file (or it failed to load: see <paramref name="loadFailed"/>).</summary>
    private List<UserRecord>? ReadRegistryLocked(out bool loadFailed, out bool backfilled)
    {
        loadFailed = false;
        backfilled = false;
        var records = new List<UserRecord>();
        if (string.IsNullOrWhiteSpace(_registryFilePath) || !File.Exists(_registryFilePath))
        {
            return null;
        }

        try
        {
            string json = File.ReadAllText(_registryFilePath, Encoding.UTF8);
            var persisted = AotJson.Deserialize<List<PersistedUserRecord>>(json, RegistryJsonOptions);
            if (persisted == null)
            {
                loadFailed = true;
                return null;
            }

            foreach (var entry in persisted)
            {
                if (string.IsNullOrWhiteSpace(entry.Username) ||
                    string.IsNullOrWhiteSpace(entry.SaltBase64) ||
                    string.IsNullOrWhiteSpace(entry.PasswordHashBase64))
                {
                    continue;
                }

                byte[] salt;
                byte[] hash;
                try
                {
                    salt = Convert.FromBase64String(entry.SaltBase64);
                    hash = Convert.FromBase64String(entry.PasswordHashBase64);
                }
                catch (FormatException)
                {
                    continue;
                }

                if (salt.Length == 0 || hash.Length == 0)
                {
                    continue;
                }

                string username = entry.Username.Trim();
                if (IsReservedUsername(username))
                {
                    _logger.LogWarning("Skipping account '{Username}': ':' is reserved for non-local (federated) identities.", username);
                    continue;
                }

                string role = AdminUserRoles.TryNormalize(entry.Role, out var normalizedRole)
                    ? normalizedRole
                    : AdminUserRoles.SocAnalyst;

                DateTimeOffset now = _timeProvider.GetUtcNow();
                DateTimeOffset created = entry.CreatedAtUtc == default ? now : entry.CreatedAtUtc;
                backfilled |= entry.CreatedAtUtc == default;
                DateTimeOffset updated = entry.UpdatedAtUtc == default ? created : entry.UpdatedAtUtc;

                records.Add(new UserRecord(
                    Username: username,
                    Salt: salt,
                    PasswordHash: hash,
                    FullName: string.IsNullOrWhiteSpace(entry.FullName) ? username : entry.FullName.Trim(),
                    Role: role,
                    Department: (entry.Department ?? string.Empty).Trim(),
                    IsActive: entry.IsActive,
                    Permissions: SiemPermissions.ResolveEffectivePermissions(role, entry.Permissions, allowLegacyMigration: entry.SchemaVersion < 2,
                        promotePreviousTemplate: entry.SchemaVersion < SiemPermissions.TemplateVersion,
                        savedTemplateVersion: Math.Max(2, entry.SchemaVersion)),
                    CreatedAtUtc: created,
                    UpdatedAtUtc: updated,
                    TenantId: TenantIds.Normalize(entry.TenantId)));
            }
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed to load persisted users registry from {Path}.", _registryFilePath);
            loadFailed = true;
            return null;
        }

        return records;
    }

    private static string Fingerprint(UserRecord user) => AotJson.Serialize(ToPersisted(user), RegistryJsonOptions);

    private void RememberSyncedUsersLocked(IEnumerable<UserRecord> users)
    {
        _syncedUsers.Clear();
        foreach (var user in users)
        {
            _syncedUsers[user.Username] = Fingerprint(user);
        }
    }

    /// <summary>
    /// Three-way merge against the registry on disk, under the registry lock: a user this process changed (added,
    /// updated or deleted) since its last sync keeps its in-memory state; every other user takes what is on disk, so
    /// accounts another replica created, changed or removed meanwhile survive this write.
    /// </summary>
    private void MergeRegistryChangesLocked()
    {
        var disk = ReadRegistryLocked(out bool loadFailed, out _);
        if (loadFailed)
        {
            throw new InvalidOperationException(
                $"The users registry at {_registryFilePath} cannot be read; refusing to overwrite it with this process's snapshot.");
        }

        var onDisk = (disk ?? new List<UserRecord>()).ToDictionary(u => u.Username, StringComparer.OrdinalIgnoreCase);
        var names = new HashSet<string>(onDisk.Keys, StringComparer.OrdinalIgnoreCase);
        names.UnionWith(_syncedUsers.Keys);
        names.UnionWith(_users.Keys);
        foreach (string name in names)
        {
            string? ours = _users.TryGetValue(name, out var mine) ? Fingerprint(mine) : null;
            string? synced = _syncedUsers.TryGetValue(name, out var s) ? s : null;
            if (!string.Equals(ours, synced, StringComparison.Ordinal))
            {
                continue;   // changed here: this write carries it
            }

            // Adopted from disk: that is now the synced state, whether or not this process's own write then succeeds.
            if (onDisk.TryGetValue(name, out var theirs))
            {
                _users[name] = theirs;
                _syncedUsers[name] = Fingerprint(theirs);
            }
            else
            {
                _users.Remove(name);
                _syncedUsers.Remove(name);
            }
        }
    }

    /// <summary>
    /// For an authority-checked write: takes the cross-process registry lock for the rest of the operation, adopts
    /// what other replicas wrote (users first, then groups, so memberships of users imported just now resolve), and
    /// only then lets the caller check the actor. Dispose to release. A no-op without a file registry or when this
    /// process already holds the lock.
    /// </summary>
    private RegistryWriteScope? EnterRegistryWriteLocked()
    {
        if (_registryLockHeld || _controlPlaneStore != null || string.IsNullOrWhiteSpace(_registryFilePath))
        {
            return null;
        }

        FileStream? fileLock = AcquireRegistryLock();
        if (fileLock == null)
        {
            return null;
        }

        _registryLockHeld = true;
        var scope = new RegistryWriteScope(this, fileLock);
        try
        {
            if (!_registryLoadFailed)
            {
                MergeRegistryChangesLocked();
            }

            _lastGroupsFileSnapshotHash = null;
            Interlocked.Exchange(ref _groupsSnapshotDirty, 1);
            RefreshGroupsIfModifiedLocked();
            return scope;
        }
        catch
        {
            scope.Dispose();
            throw;
        }
    }

    private sealed class RegistryWriteScope(AuthService owner, FileStream fileLock) : IDisposable
    {
        public void Dispose()
        {
            owner._registryLockHeld = false;
            fileLock.Dispose();
        }
    }

    /// <summary>
    /// Exclusive lock shared by every process using this registry (FileShare.None maps to flock on Unix), or
    /// <c>null</c> without a file registry. Failing to get it fails start-up: seeding without it would let replicas
    /// mint different identities for the same bootstrap account. ponytail: advisory lock file, 60 s bounded wait;
    /// needs a shared filesystem with working locks. Every user write takes it too and merges the latest file first.
    /// </summary>
    private FileStream? AcquireRegistryLock()
    {
        if (string.IsNullOrWhiteSpace(_registryFilePath))
        {
            return null;
        }

        string? dir = Path.GetDirectoryName(_registryFilePath);
        if (!string.IsNullOrEmpty(dir))
        {
            Directory.CreateDirectory(dir);
        }

        for (int attempt = 0; ; attempt++)
        {
            try
            {
                return new FileStream(_registryFilePath + ".lock", FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
            }
            catch (IOException ex) when (attempt >= 3000)
            {
                throw new InvalidOperationException(
                    $"Timed out waiting for the users registry lock at {_registryFilePath}.lock; another instance is initializing it.", ex);
            }
            catch (IOException)
            {
                Thread.Sleep(20);
            }
        }
    }

    private List<PersistedUserRecord> BuildUsersSnapshotLocked() => _users.Values
        .OrderBy(u => u.Username, StringComparer.OrdinalIgnoreCase)
        .Select(ToPersisted)
        .ToList();

    private static PersistedUserRecord ToPersisted(UserRecord u) => new()
        {
            SchemaVersion = SiemPermissions.TemplateVersion,
            Username = u.Username,
            SaltBase64 = Convert.ToBase64String(u.Salt),
            PasswordHashBase64 = Convert.ToBase64String(u.PasswordHash),
            FullName = u.FullName,
            Role = u.Role,
            Department = u.Department,
            TenantId = u.TenantId,
            IsActive = u.IsActive,
            Permissions = u.Permissions.ToList(),
            CreatedAtUtc = u.CreatedAtUtc,
            UpdatedAtUtc = u.UpdatedAtUtc
        };

    private void PersistUsersAtomicallyLocked()
    {
        if (string.IsNullOrWhiteSpace(_registryFilePath))
        {
            return;
        }

        EnsureRegistryWritableLocked();

        string? dir = Path.GetDirectoryName(_registryFilePath);
        if (!string.IsNullOrEmpty(dir))
        {
            Directory.CreateDirectory(dir);
        }

        // Same cross-process lock as start-up seeding, and the latest file merged in: the lock alone would still let
        // a stale snapshot replace users another replica wrote.
        using FileStream? registryLock = _registryLockHeld ? null : AcquireRegistryLock();
        MergeRegistryChangesLocked();

        var snapshot = BuildUsersSnapshotLocked();
        string tempPath = $"{_registryFilePath}.{Guid.NewGuid():N}.tmp";
        try
        {
            byte[] bytes = Encoding.UTF8.GetBytes(AotJson.Serialize(snapshot, RegistryJsonOptions));
            WriteTempFileDurably(tempPath, bytes);
            File.Move(tempPath, _registryFilePath, overwrite: true);
            RememberSyncedUsersLocked(_users.Values);
        }
        finally
        {
            TryDeleteTempFile(tempPath);
        }
    }

    private void PersistUsersAndGroupsAtomicallyLocked()
    {
        if (!string.IsNullOrWhiteSpace(_registryFilePath))
        {
            EnsureRegistryWritableLocked();
        }

        if (string.IsNullOrWhiteSpace(_registryFilePath) && string.IsNullOrWhiteSpace(_groupsFilePath))
        {
            return;
        }

        if (string.IsNullOrWhiteSpace(_groupsFilePath))
        {
            PersistUsersAtomicallyLocked();
            return;
        }

        if (string.IsNullOrWhiteSpace(_registryFilePath))
        {
            PersistGroupsLocked(null);
            return;
        }

        EnsureParentDirectory(_registryFilePath);
        EnsureParentDirectory(_groupsFilePath);

        using FileStream? registryLock = _registryLockHeld ? null : AcquireRegistryLock();
        MergeRegistryChangesLocked();
        byte[] usersBytes = Encoding.UTF8.GetBytes(AotJson.Serialize(BuildUsersSnapshotLocked(), RegistryJsonOptions));
        byte[] groupsBytes = Encoding.UTF8.GetBytes(AotJson.Serialize(BuildGroupsSnapshotLocked(), RegistryJsonOptions));
        string writtenGroupsHash = Convert.ToHexString(SHA256.HashData(groupsBytes)).ToLowerInvariant();

        string usersTemp = $"{_registryFilePath}.{Guid.NewGuid():N}.tmp";
        string groupsTemp = $"{_groupsFilePath}.{Guid.NewGuid():N}.tmp";
        byte[]? priorUsersBytes = File.Exists(_registryFilePath) ? File.ReadAllBytes(_registryFilePath) : null;
        bool movedUsers = false;

        try
        {
            // Flush both temp files before replacing either target so a pre-move I/O failure leaves both intact.
            WriteTempFileDurably(usersTemp, usersBytes);
            WriteTempFileDurably(groupsTemp, groupsBytes);

            Interlocked.Exchange(ref _groupsSnapshotDirty, 0);
            File.Move(usersTemp, _registryFilePath, overwrite: true);
            movedUsers = true;
            File.Move(groupsTemp, _groupsFilePath, overwrite: true);
            RememberSyncedUsersLocked(_users.Values);

            _lastGroupsFileSnapshotHash = writtenGroupsHash;
            EnsureGroupsWatcherLocked();
        }
        catch
        {
            if (movedUsers)
            {
                try
                {
                    if (priorUsersBytes != null)
                    {
                        string restoreTemp = $"{_registryFilePath}.{Guid.NewGuid():N}.restore.tmp";
                        try
                        {
                            WriteTempFileDurably(restoreTemp, priorUsersBytes);
                            File.Move(restoreTemp, _registryFilePath, overwrite: true);
                        }
                        finally
                        {
                            TryDeleteTempFile(restoreTemp);
                        }
                    }
                    else if (File.Exists(_registryFilePath))
                    {
                        File.Delete(_registryFilePath);
                    }
                }
                catch (Exception restoreEx)
                {
                    _logger.LogCritical(restoreEx, "Failed restoring users registry '{Path}' after atomic dual-file commit abort.", _registryFilePath);
                }
            }
            throw;
        }
        finally
        {
            TryDeleteTempFile(usersTemp);
            TryDeleteTempFile(groupsTemp);
        }
    }

    private static void EnsureParentDirectory(string filePath)
    {
        string? dir = Path.GetDirectoryName(filePath);
        if (!string.IsNullOrEmpty(dir))
        {
            Directory.CreateDirectory(dir);
        }
    }

    private static void WriteTempFileDurably(string tempPath, byte[] bytes)
    {
        using var fs = new FileStream(
            tempPath,
            FileMode.CreateNew,
            FileAccess.Write,
            FileShare.None,
            bufferSize: 4096,
            options: FileOptions.WriteThrough);
        fs.Write(bytes, 0, bytes.Length);
        fs.Flush(flushToDisk: true);
    }

    private static void TryDeleteTempFile(string tempPath)
    {
        if (File.Exists(tempPath))
        {
            try { File.Delete(tempPath); } catch { }
        }
    }

    private UserRecord BuildNewUserRecord(
        string username,
        string password,
        string fullName,
        string role,
        string department,
        bool isActive,
        IReadOnlyList<string>? permissions = null)
    {
        DateTimeOffset now = _timeProvider.GetUtcNow();
        byte[] salt = RandomNumberGenerator.GetBytes(SaltSizeBytes);
        byte[] hash = HashPassword(password, salt);
        return new UserRecord(
            Username: username,
            Salt: salt,
            PasswordHash: hash,
            FullName: fullName,
            Role: role,
            Department: department,
            IsActive: isActive,
            Permissions: SiemPermissions.ResolveEffectivePermissions(role, permissions, allowLegacyMigration: false),
            CreatedAtUtc: now,
            UpdatedAtUtc: now);
    }

    private void AddAccountLocked(
        string username,
        string password,
        string fullName,
        string role,
        string department,
        bool isActive,
        IReadOnlyList<string>? permissions = null)
    {
        _users[username] = BuildNewUserRecord(username, password, fullName, role, department, isActive, permissions);
    }

    public LoginResponse? Authenticate(LoginRequest request)
    {
        if (request == null || string.IsNullOrWhiteSpace(request.Username) || string.IsNullOrWhiteSpace(request.Password))
        {
            return null;
        }

        UserRecord? user;
        IReadOnlyList<string> effectivePermissions;
        lock (_usersLock)
        {
            EnsureStoreLoadedLocked();
            _users.TryGetValue(request.Username.Trim(), out user);
            effectivePermissions = user != null ? ResolveEffectivePermissionsForUserLocked(user) : Array.Empty<string>();
        }

        if (user == null)
        {
            _logger.LogWarning("Authentication failed for non-existent user: {Username}", LogText.Sanitize(request.Username));
            return null;
        }

        if (!user.IsActive)
        {
            _logger.LogWarning("Authentication rejected for inactive user: {Username}", user.Username);
            return null;
        }

        if (user.TenantId != TenantIds.Default && !_tenancyEnabled)
        {
            // With tenancy off its tenant would route nowhere and the account would see platform data.
            _logger.LogWarning("Authentication rejected for {Username}: tenant accounts need Siem:Tenancy:Enabled.", user.Username);
            return null;
        }

        byte[] incomingHash = HashPassword(request.Password, user.Salt);
        bool matched = CryptographicOperations.FixedTimeEquals(incomingHash, user.PasswordHash);

        if (!matched)
        {
            _logger.LogWarning("Invalid password attempt for user: {Username}", LogText.Sanitize(request.Username));
            return null;
        }

        var profile = new UserProfileDto
        {
            Username = user.Username,
            FullName = user.FullName,
            Role = user.Role,
            Department = user.Department,
            TenantId = user.TenantId,
            Permissions = effectivePermissions,
            AccountId = AccountIdOf(user)
        };

        string token = IssueSignedToken(profile);
        _logger.LogInformation("User '{Username}' authenticated successfully with role '{Role}'", user.Username, user.Role);

        return new LoginResponse
        {
            Token = token,
            TokenType = "Bearer",
            ExpiresInSeconds = _tokenLifetimeSeconds,
            User = profile
        };
    }

    public UserProfileDto? ValidateToken(string? token)
    {
        var payload = ParseAndVerifyToken(token);
        if (payload == null)
        {
            return null;
        }

        long nowUnix = _timeProvider.GetUtcNow().ToUnixTimeSeconds();
        if (payload.Exp <= nowUnix || payload.Iat > nowUnix + ClockSkewToleranceSeconds)
        {
            return null;
        }

        UserRecord? currentUser;
        IReadOnlyList<string> effectivePermissions;
        lock (_usersLock)
        {
            EnsureStoreLoadedLocked();
            if (_revokedTokensLoadFailed)
            {
                return null;
            }

            if (_revokedTokens.ContainsKey(payload.Jti))
            {
                return null;
            }

            _users.TryGetValue(payload.Username, out currentUser);
            effectivePermissions = currentUser != null ? ResolveEffectivePermissionsForUserLocked(currentUser) : Array.Empty<string>();
        }

        // Bound to the account incarnation that logged in: a token of a deleted account (or one minted before account
        // binding existed) never authenticates a recreated account with the same username.
        if (currentUser == null || !currentUser.IsActive || !string.Equals(payload.Aid, AccountIdOf(currentUser), StringComparison.Ordinal)
            || (currentUser.TenantId != TenantIds.Default && !_tenancyEnabled))
        {
            return null;
        }

        return new UserProfileDto
        {
            Username = currentUser.Username,
            FullName = currentUser.FullName,
            Role = currentUser.Role,
            Department = currentUser.Department,
            TenantId = currentUser.TenantId,
            Permissions = effectivePermissions,
            AccountId = AccountIdOf(currentUser)
        };
    }

    public bool RevokeToken(string? token)
    {
        var payload = ParseAndVerifyToken(token);
        if (payload == null)
        {
            return false;
        }

        DateTimeOffset now = _timeProvider.GetUtcNow();
        DateTimeOffset expiresAtUtc = DateTimeOffset.FromUnixTimeSeconds(payload.Exp);

        lock (_usersLock)
        {
            EnsureStoreLoadedLocked();
            PruneExpiredRevocations();

            if (_controlPlaneStore != null)
            {
                _controlPlaneStore.PurgeExpiredRevokedTokens(now);
                _controlPlaneStore.UpsertRevokedToken(new ControlPlaneRevokedTokenRecord
                {
                    Jti = payload.Jti,
                    Username = payload.Username,
                    RevokedAtUtc = now,
                    ExpiresAtUtc = expiresAtUtc
                });
            }
            else if (!string.IsNullOrWhiteSpace(_revokedTokensFilePath))
            {
                LoadPersistedRevokedTokensLocked();
                _revokedTokens[payload.Jti] = expiresAtUtc;
                PersistRevokedTokensLocked(now);
            }

            _revokedTokens[payload.Jti] = expiresAtUtc;
        }

        _logger.LogInformation("Revoked token jti '{Jti}' for user '{Username}'", payload.Jti, payload.Username);
        return true;
    }

    public IReadOnlyList<ManagedUserDto> GetUsers()
    {
        lock (_usersLock)
        {
            EnsureStoreLoadedLocked();
            return _users.Values
                .OrderBy(u => u.Username, StringComparer.OrdinalIgnoreCase)
                .Select(ToManagedUserDtoLocked)
                .ToList();
        }
    }

    public (ManagedUserDto? User, string? Error) CreateUser(CreateUserRequest request, string? actorUsername = null, string? actorAccountId = null)
    {
        lock (_usersLock)
        {
            EnsureStoreLoadedLocked();
            using var registryWrite = EnterRegistryWriteLocked();
            if (!TryResolveActorAuthorityLocked(actorUsername, actorAccountId, SiemPermissions.UsersManage, out var actorUser, out string? actorError))
            {
                return (null, actorError);
            }

            if (request == null)
            {
                return (null, "User creation payload is required.");
            }

            string username = (request.Username ?? string.Empty).Trim();
            if (!ValidUsernameRegex.IsMatch(username))
            {
                return (null, "Username must be 3 to 64 characters and contain only letters, digits, '.', '_', or '-'.");
            }

            if (string.IsNullOrWhiteSpace(request.Password) || request.Password.Length < MinPasswordLength)
            {
                return (null, $"Password must be at least {MinPasswordLength} characters long.");
            }

            if (!AdminUserRoles.TryNormalize(request.Role, out string canonicalRole))
            {
                return (null, "Invalid role. Allowed roles: Administrator, SOCAnalyst, ComplianceAuditor.");
            }

            string fullName = string.IsNullOrWhiteSpace(request.FullName) ? username : request.FullName.Trim();
            if (fullName.Length > 128)
            {
                return (null, "FullName cannot exceed 128 characters.");
            }

            string department = (request.Department ?? string.Empty).Trim();
            if (department.Length > 128)
            {
                return (null, "Department cannot exceed 128 characters.");
            }

            // A tenant admin creates in its own tenant; only default-tenant (platform) admins pick another one.
            string tenantId = request.TenantId == null && actorUser != null ? actorUser.TenantId : TenantIds.Normalize(request.TenantId);
            if (!TenantIds.IsValid(tenantId))
            {
                return (null, "TenantId must be 1-32 lowercase letters, digits or '-'.");
            }

            if (tenantId != TenantIds.Default && !_tenancyEnabled)
            {
                return (null, "Multi-tenancy is not enabled (Siem:Tenancy:Enabled).");
            }

            if (CrossTenantErrorLocked(actorUser, tenantId) is { } tenantError)
            {
                return (null, tenantError);
            }

            IReadOnlyList<string> resolvedPermissions;
            if (request.Permissions == null)
            {
                resolvedPermissions = SiemPermissions.GetDefaultPermissionsForRole(canonicalRole);
            }
            else
            {
                if (!SiemPermissions.TryNormalizePermissions(request.Permissions, out var normalizedPerms, out var invalidCodes))
                {
                    return (null, $"Invalid permission code(s): {string.Join(", ", invalidCodes)}.");
                }

                if (normalizedPerms.Count == 0)
                {
                    return (null, "At least one valid permission must be assigned, or omit permissions to inherit the role template.");
                }

                resolvedPermissions = normalizedPerms;
            }

            if (_users.ContainsKey(username))
            {
                return (null, $"Username '{username}' already exists.");
            }

            // Privilege escalation defense: non-admin callers cannot create Admin accounts or assign permissions they do not possess
            if (actorUser != null && !IsAdministrator(actorUser.Role))
            {
                if (string.Equals(canonicalRole, AdminUserRoles.Administrator, StringComparison.OrdinalIgnoreCase))
                {
                    return (null, "Privilege escalation blocked: Non-administrators cannot create Administrator accounts.");
                }

                string? permEscalationError = GetUnheldDelegatedPermissionsErrorLocked(actorUser, resolvedPermissions, "assign");
                if (permEscalationError != null)
                {
                    return (null, permEscalationError);
                }
            }

            if (request.GroupIds != null)
            {
                if (!ValidateGroupIdsExistLocked(request.GroupIds, out string? missingGroup))
                {
                    return (null, $"Permission group '{missingGroup}' does not exist.");
                }

                string? groupEscalationError = ValidateNonAdminGroupDelegationLocked(actorUsername, request.GroupIds);
                if (groupEscalationError != null)
                {
                    return (null, groupEscalationError);
                }
            }

            var created = BuildNewUserRecord(username, request.Password, fullName, canonicalRole, department, request.IsActive, resolvedPermissions) with { TenantId = tenantId };
            if (_controlPlaneStore != null)
            {
                if (!_controlPlaneStore.TryInsertUser(ToControlPlaneUserRecord(created)))
                {
                    return (null, $"Username '{username}' already exists.");
                }

                _users[username] = created;
                if (request.GroupIds != null)
                {
                    try
                    {
                        SyncUserGroupMembershipsLocked(created.Username, request.GroupIds, actorUsername ?? username);
                    }
                    catch
                    {
                        _users.Remove(username);
                        try
                        {
                            _controlPlaneStore.DeleteUser(username);
                        }
                        catch (Exception rollbackEx)
                        {
                            _logger.LogCritical(rollbackEx, "Failed rolling back user '{Username}' after group sync failure.", SanitizeForLog(created.Username));
                        }
                        throw;
                    }
                }
            }
            else if (request.GroupIds != null)
            {
                var groupBackups = StageUserGroupMembershipsInMemoryLocked(created.Username, request.GroupIds);
                _users[username] = created;
                try
                {
                    if (groupBackups.Count > 0)
                    {
                        PersistUsersAndGroupsAtomicallyLocked();
                    }
                    else
                    {
                        PersistUsersAtomicallyLocked();
                    }
                }
                catch
                {
                    _users.Remove(username);
                    RestoreGroupBackupsLocked(groupBackups);
                    throw;
                }
            }
            else
            {
                _users[username] = created;
                try
                {
                    PersistUsersAtomicallyLocked();
                }
                catch
                {
                    _users.Remove(username);
                    throw;
                }
            }

            _logger.LogInformation("Created user account '{Username}' with role '{Role}' ({PermissionCount} permissions, active={IsActive})", LogText.Sanitize(created.Username), LogText.Sanitize(created.Role), created.Permissions.Count, created.IsActive);
            return (ToManagedUserDtoLocked(created), null);
        }
    }

    public (ManagedUserDto? User, string? Error) UpdateUser(string username, UpdateUserRequest request, string? actorUsername, string? actorAccountId = null)
    {
        lock (_usersLock)
        {
            EnsureStoreLoadedLocked();
            using var registryWrite = EnterRegistryWriteLocked();
            if (!TryResolveActorAuthorityLocked(actorUsername, actorAccountId, SiemPermissions.UsersManage, out var actorUser, out string? actorError))
            {
                return (null, actorError);
            }

            if (string.IsNullOrWhiteSpace(username))
            {
                return (null, "Username is required.");
            }

            if (request == null)
            {
                return (null, "User update payload is required.");
            }

            string trimmedUsername = username.Trim();

            string? nextRole = null;
            if (request.Role != null)
            {
                if (!AdminUserRoles.TryNormalize(request.Role, out string normalizedRole))
                {
                    return (null, "Invalid role. Allowed roles: Administrator, SOCAnalyst, ComplianceAuditor.");
                }

                nextRole = normalizedRole;
            }

            IReadOnlyList<string>? explicitPermissions = null;
            if (request.Permissions != null)
            {
                if (!SiemPermissions.TryNormalizePermissions(request.Permissions, out var normalizedPerms, out var invalidCodes))
                {
                    return (null, $"Invalid permission code(s): {string.Join(", ", invalidCodes)}.");
                }

                if (normalizedPerms.Count == 0)
                {
                    return (null, "At least one valid permission must be assigned to a user account.");
                }

                explicitPermissions = normalizedPerms;
            }

            string? passwordToReset = !string.IsNullOrEmpty(request.NewPassword)
                ? request.NewPassword
                : (!string.IsNullOrEmpty(request.Password) ? request.Password : null);

            if (passwordToReset != null && (string.IsNullOrWhiteSpace(passwordToReset) || passwordToReset.Length < MinPasswordLength))
            {
                return (null, $"Password must be at least {MinPasswordLength} characters long.");
            }

            if (request.FullName != null && request.FullName.Trim().Length > 128)
            {
                return (null, "FullName cannot exceed 128 characters.");
            }

            if (request.Department != null && request.Department.Trim().Length > 128)
            {
                return (null, "Department cannot exceed 128 characters.");
            }

            if (!_users.TryGetValue(trimmedUsername, out var existing))
            {
                return (null, $"User '{trimmedUsername}' not found.");
            }

            if (CrossTenantErrorLocked(actorUser, existing.TenantId) is { } tenantError)
            {
                return (null, tenantError);
            }

            string resolvedRole = nextRole ?? existing.Role;
            bool resolvedIsActive = request.IsActive ?? existing.IsActive;
            IReadOnlyList<string> resolvedPermissions = explicitPermissions
                ?? (nextRole != null && !string.Equals(nextRole, existing.Role, StringComparison.OrdinalIgnoreCase)
                    ? SiemPermissions.GetDefaultPermissionsForRole(resolvedRole)
                    : existing.Permissions);

            // Privilege escalation defense: non-admin callers cannot modify Admin accounts, promote to Admin, or grant unheld permissions
            if (actorUser != null && !IsAdministrator(actorUser.Role))
            {
                if (IsAdministrator(existing.Role))
                {
                    return (null, "Privilege escalation blocked: Non-administrators cannot modify Administrator accounts.");
                }

                if (IsAdministrator(resolvedRole))
                {
                    return (null, "Privilege escalation blocked: Non-administrators cannot promote accounts to Administrator.");
                }

                // A delegated password reset is an account takeover, so it is only allowed for accounts entirely within
                // the caller's own authority (CWE-863): resetting someone holding permissions the caller lacks escalates.
                if (passwordToReset != null)
                {
                    string? resetEscalationError = GetUnheldDelegatedPermissionsErrorLocked(
                        actorUser, ResolveEffectivePermissionsForUserLocked(existing), "take over (by password reset) an account holding");
                    if (resetEscalationError != null)
                    {
                        return (null, resetEscalationError);
                    }
                }

                if (explicitPermissions != null || nextRole != null)
                {
                    var existingSet = new HashSet<string>(existing.Permissions, StringComparer.OrdinalIgnoreCase);
                    var addedPermissions = resolvedPermissions.Where(p => !existingSet.Contains(p)).ToList();
                    if (addedPermissions.Count > 0)
                    {
                        string? permEscalationError = GetUnheldDelegatedPermissionsErrorLocked(actorUser, addedPermissions, "assign");
                        if (permEscalationError != null)
                        {
                            return (null, permEscalationError);
                        }
                    }
                }
            }

            if (request.GroupIds != null)
            {
                if (!ValidateGroupIdsExistLocked(request.GroupIds, out string? missingGroup))
                {
                    return (null, $"Permission group '{missingGroup}' does not exist.");
                }

                var currentGroups = new HashSet<string>(
                    _groups.Values
                        .Where(g => g.MemberUsernames.Contains(existing.Username, StringComparer.OrdinalIgnoreCase))
                        .Select(g => g.GroupId),
                    StringComparer.OrdinalIgnoreCase);
                var targetGroups = new HashSet<string>(
                    request.GroupIds.Where(g => !string.IsNullOrWhiteSpace(g)).Select(g => g.Trim()),
                    StringComparer.OrdinalIgnoreCase);
                var changedGroups = currentGroups
                    .Union(targetGroups)
                    .Where(gid => currentGroups.Contains(gid) != targetGroups.Contains(gid))
                    .ToList();

                string? groupEscalationError = ValidateNonAdminGroupDelegationLocked(actorUsername, changedGroups);
                if (groupEscalationError != null)
                {
                    return (null, groupEscalationError);
                }
            }

            bool currentlyActiveAdmin = existing.IsActive && IsAdministrator(existing.Role);
            bool remainsActiveAdmin = resolvedIsActive && IsAdministrator(resolvedRole);

            if (currentlyActiveAdmin && !remainsActiveAdmin && CountActiveAdministratorsLocked() <= 1)
            {
                return (null, "Cannot deactivate or demote the last active Administrator.");
            }

            bool currentlyHasUsersManage = existing.IsActive &&
                HasPermission(ResolveEffectivePermissionsForUserLocked(existing), SiemPermissions.UsersManage);

            bool targetGroupsGrantUsersManage;
            if (request.GroupIds != null)
            {
                var desiredGroups = new HashSet<string>(
                    request.GroupIds.Where(g => !string.IsNullOrWhiteSpace(g)).Select(g => g.Trim()),
                    StringComparer.OrdinalIgnoreCase);
                targetGroupsGrantUsersManage = _groups.Values.Any(g =>
                    desiredGroups.Contains(g.GroupId) &&
                    HasPermission(g.Permissions, SiemPermissions.UsersManage));
            }
            else
            {
                targetGroupsGrantUsersManage = _groups.Values.Any(g =>
                    g.MemberUsernames.Contains(existing.Username, StringComparer.OrdinalIgnoreCase) &&
                    HasPermission(g.Permissions, SiemPermissions.UsersManage));
            }

            bool remainsHasUsersManage = resolvedIsActive &&
                (HasPermission(resolvedPermissions, SiemPermissions.UsersManage) || targetGroupsGrantUsersManage);

            if (currentlyHasUsersManage && !remainsHasUsersManage && CountActiveUsersWithPermissionLocked(SiemPermissions.UsersManage) <= 1)
            {
                return (null, "Cannot remove 'users:manage' permission from the last active Administrator.");
            }

            string resolvedFullName = request.FullName != null
                ? (string.IsNullOrWhiteSpace(request.FullName) ? existing.Username : request.FullName.Trim())
                : existing.FullName;

            string resolvedDepartment = request.Department != null
                ? request.Department.Trim()
                : existing.Department;

            byte[] salt = existing.Salt;
            byte[] hash = existing.PasswordHash;
            if (passwordToReset != null)
            {
                salt = RandomNumberGenerator.GetBytes(SaltSizeBytes);
                hash = HashPassword(passwordToReset, salt);
            }

            var updated = existing with
            {
                Salt = salt,
                PasswordHash = hash,
                FullName = resolvedFullName,
                Role = resolvedRole,
                Department = resolvedDepartment,
                IsActive = resolvedIsActive,
                Permissions = resolvedPermissions,
                UpdatedAtUtc = _timeProvider.GetUtcNow()
            };

            if (_controlPlaneStore != null)
            {
                _controlPlaneStore.UpsertUser(ToControlPlaneUserRecord(updated));
                _users[existing.Username] = updated;
                if (request.GroupIds != null)
                {
                    try
                    {
                        SyncUserGroupMembershipsLocked(updated.Username, request.GroupIds, actorUsername);
                    }
                    catch
                    {
                        _users[existing.Username] = existing;
                        try
                        {
                            _controlPlaneStore.UpsertUser(ToControlPlaneUserRecord(existing));
                        }
                        catch (Exception rollbackEx)
                        {
                            _logger.LogCritical(rollbackEx, "Failed rolling back user '{Username}' after group sync failure.", existing.Username);
                        }
                        throw;
                    }
                }
            }
            else if (request.GroupIds != null)
            {
                var groupBackups = StageUserGroupMembershipsInMemoryLocked(updated.Username, request.GroupIds);
                _users[existing.Username] = updated;
                try
                {
                    if (groupBackups.Count > 0)
                    {
                        PersistUsersAndGroupsAtomicallyLocked();
                    }
                    else
                    {
                        PersistUsersAtomicallyLocked();
                    }
                }
                catch
                {
                    _users[existing.Username] = existing;
                    RestoreGroupBackupsLocked(groupBackups);
                    throw;
                }
            }
            else
            {
                _users[existing.Username] = updated;
                try
                {
                    PersistUsersAtomicallyLocked();
                }
                catch
                {
                    _users[existing.Username] = existing;
                    throw;
                }
            }

            _logger.LogInformation(
                "Updated user account '{Username}' (role={Role}, permissions={PermissionCount}, active={IsActive}) by actor '{Actor}'",
                updated.Username,
                updated.Role,
                updated.Permissions.Count,
                updated.IsActive,
                string.IsNullOrWhiteSpace(actorUsername) ? "system" : actorUsername);

            return (ToManagedUserDtoLocked(updated), null);
        }
    }

    public (bool Deleted, string? Error) DeleteUser(string username, string? actorUsername, string? actorAccountId = null)
    {
        if (string.IsNullOrWhiteSpace(username))
        {
            return (false, "Username is required.");
        }

        string trimmedUsername = username.Trim();
        if (!string.IsNullOrWhiteSpace(actorUsername) &&
            string.Equals(trimmedUsername, actorUsername.Trim(), StringComparison.OrdinalIgnoreCase))
        {
            return (false, "Cannot delete the currently authenticated user account.");
        }

        lock (_usersLock)
        {
            EnsureStoreLoadedLocked();
            using var registryWrite = EnterRegistryWriteLocked();
            if (!_users.TryGetValue(trimmedUsername, out var existing))
            {
                return (false, $"User '{trimmedUsername}' not found.");
            }

            if (CrossTenantErrorLocked(LocalActorLocked(actorUsername), existing.TenantId) is { } tenantError)
            {
                return (false, tenantError);
            }

            if (existing.IsActive && IsAdministrator(existing.Role) && CountActiveAdministratorsLocked() <= 1)
            {
                return (false, "Cannot delete the last active Administrator.");
            }

            if (existing.IsActive &&
                HasPermission(ResolveEffectivePermissionsForUserLocked(existing), SiemPermissions.UsersManage) &&
                CountActiveUsersWithPermissionLocked(SiemPermissions.UsersManage) <= 1)
            {
                return (false, "Cannot delete the last active account with 'users:manage' permission.");
            }

            if (!TryResolveActorAuthorityLocked(actorUsername, actorAccountId, SiemPermissions.UsersDelete, out var actorUser, out string? actorError))
            {
                return (false, actorError);
            }

            if (actorUser != null && !IsAdministrator(actorUser.Role) && IsAdministrator(existing.Role))
            {
                return (false, "Privilege escalation blocked: Non-administrators cannot delete Administrator accounts.");
            }

            if (_controlPlaneStore != null)
            {
                var groupBackups = StageUserRemovalFromAllGroupsInMemoryLocked(existing.Username);
                if (groupBackups.Count > 0)
                {
                    try
                    {
                        PersistGroupsLocked(actorUsername);
                    }
                    catch
                    {
                        RestoreGroupBackupsLocked(groupBackups);
                        throw;
                    }
                }

                try
                {
                    _controlPlaneStore.DeleteUser(existing.Username);
                    _users.Remove(existing.Username);
                }
                catch
                {
                    if (groupBackups.Count > 0)
                    {
                        RestoreGroupBackupsLocked(groupBackups);
                        try
                        {
                            PersistGroupsLocked(actorUsername);
                        }
                        catch (Exception rollbackEx)
                        {
                            _logger.LogCritical(rollbackEx, "Failed restoring group memberships after user deletion failure for '{Username}'.", existing.Username);
                        }
                    }
                    throw;
                }
            }
            else
            {
                var groupBackups = StageUserRemovalFromAllGroupsInMemoryLocked(existing.Username);
                _users.Remove(existing.Username);
                try
                {
                    if (groupBackups.Count > 0)
                    {
                        PersistUsersAndGroupsAtomicallyLocked();
                    }
                    else
                    {
                        PersistUsersAtomicallyLocked();
                    }
                }
                catch
                {
                    _users[existing.Username] = existing;
                    RestoreGroupBackupsLocked(groupBackups);
                    throw;
                }
            }

            _logger.LogInformation(
                "Deleted user account '{Username}' by actor '{Actor}'",
                existing.Username,
                string.IsNullOrWhiteSpace(actorUsername) ? "system" : actorUsername);

            return (true, null);
        }
    }

    private int CountActiveAdministratorsLocked()
    {
        int count = 0;
        foreach (var user in _users.Values)
        {
            if (user.IsActive && IsAdministrator(user.Role))
            {
                count++;
            }
        }

        return count;
    }

    private int CountActiveUsersWithPermissionLocked(string permission)
    {
        int count = 0;
        foreach (var user in _users.Values)
        {
            if (user.IsActive && HasPermission(ResolveEffectivePermissionsForUserLocked(user), permission))
            {
                count++;
            }
        }

        return count;
    }

    private static bool HasPermission(IReadOnlyList<string> permissions, string permission)
    {
        for (int i = 0; i < permissions.Count; i++)
        {
            if (string.Equals(permissions[i], permission, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>A local actor's record, or null for system calls and federated actors (platform-level).</summary>
    private UserRecord? LocalActorLocked(string? actorUsername)
        => !string.IsNullOrWhiteSpace(actorUsername) && _users.TryGetValue(actorUsername.Trim(), out var actor) ? actor : null;

    /// <summary>Tenant admins manage only their own tenant's accounts; default-tenant (platform) admins manage all.</summary>
    private static string? CrossTenantErrorLocked(UserRecord? actor, string targetTenantId)
        => actor == null || actor.TenantId == TenantIds.Default || actor.TenantId == targetTenantId
            ? null
            : "Cross-tenant user management is not allowed.";

    private static bool IsAdministrator(string role)
        => string.Equals(role, AdminUserRoles.Administrator, StringComparison.OrdinalIgnoreCase);

    private ManagedUserDto ToManagedUserDtoLocked(UserRecord user) => new()
    {
        Username = user.Username,
        FullName = user.FullName,
        Role = user.Role,
        Department = user.Department,
        TenantId = user.TenantId,
        IsActive = user.IsActive,
        Permissions = ResolveEffectivePermissionsForUserLocked(user),
        DirectPermissions = user.Permissions,
        Groups = _groups.Values
            .Where(g => g.MemberUsernames.Contains(user.Username, StringComparer.OrdinalIgnoreCase))
            .OrderBy(g => g.Name, StringComparer.OrdinalIgnoreCase)
            .Select(g => new UserGroupRefDto { GroupId = g.GroupId, Name = g.Name })
            .ToArray(),
        CreatedAtUtc = user.CreatedAtUtc,
        UpdatedAtUtc = user.UpdatedAtUtc,
        AccountId = AccountIdOf(user)
    };

    private IReadOnlyList<string> ResolveEffectivePermissionsForUserLocked(UserRecord user)
    {
        var union = new HashSet<string>(user.Permissions, StringComparer.Ordinal);
        foreach (var group in _groups.Values)
        {
            if (group.MemberUsernames.Contains(user.Username, StringComparer.OrdinalIgnoreCase))
            {
                foreach (string perm in group.Permissions)
                {
                    union.Add(perm);
                }
            }
        }

        if (union.Count == user.Permissions.Count)
        {
            return user.Permissions;
        }

        return SiemPermissions.TryNormalizePermissions(union, out var normalized, out _)
            ? normalized
            : user.Permissions;
    }

    public IReadOnlyList<PermissionGroupDto> GetPermissionGroups()
    {
        lock (_usersLock)
        {
            EnsureStoreLoadedLocked();
            return _groups.Values
                .OrderBy(g => g.Name, StringComparer.OrdinalIgnoreCase)
                .Select(ToPermissionGroupDto)
                .ToList();
        }
    }

    public (PermissionGroupDto? Group, string? Error) CreatePermissionGroup(UpsertPermissionGroupRequest request, string? actorUsername, string? actorAccountId = null)
    {
        lock (_usersLock)
        {
            EnsureStoreLoadedLocked();
            using var registryWrite = EnterRegistryWriteLocked();
            if (!TryResolveActorAuthorityLocked(actorUsername, actorAccountId, SiemPermissions.GroupsManage, out var actorUser, out string? actorError))
            {
                return (null, actorError);
            }

            if (request == null || string.IsNullOrWhiteSpace(request.Name))
            {
                return (null, "Group name is required.");
            }

            string name = request.Name.Trim();
            if (name.Length < 2 || name.Length > 80)
            {
                return (null, "Group name must be 2 to 80 characters.");
            }

            string description = (request.Description ?? string.Empty).Trim();
            if (description.Length > 256)
            {
                return (null, "Description cannot exceed 256 characters.");
            }

            string groupId = string.IsNullOrWhiteSpace(request.GroupId)
                ? GenerateGroupId(name)
                : request.GroupId.Trim().ToLowerInvariant();
            if (!ValidGroupIdRegex.IsMatch(groupId))
            {
                return (null, "GroupId must start with a-z/0-9 and use 2 to 48 lowercase alphanumeric, '-' or '_' characters.");
            }

            if (!SiemPermissions.TryNormalizePermissions(request.Permissions, out var normalizedPerms, out var invalidCodes))
            {
                return (null, $"Invalid permission code(s): {string.Join(", ", invalidCodes)}.");
            }

            if (_groups.ContainsKey(groupId) || _groups.Values.Any(g => string.Equals(g.Name, name, StringComparison.OrdinalIgnoreCase)))
            {
                return (null, $"Permission group '{name}' ({groupId}) already exists.");
            }

            if (!TryNormalizeMembersLocked(request.MemberUsernames, out var members, out string? missingUser))
            {
                return (null, $"Member user '{missingUser}' not found.");
            }

            // Privilege escalation defense: non-admin callers cannot delegate permissions they do not hold (Sourcery CR-08)
            if (actorUser != null && !IsAdministrator(actorUser.Role))
            {
                string? permEscalationError = GetUnheldDelegatedPermissionsErrorLocked(actorUser, normalizedPerms, "delegate");
                if (permEscalationError != null)
                {
                    return (null, permEscalationError);
                }

                if (ContainsAdministratorLocked(members))
                {
                    return (null, "Privilege escalation blocked: Non-administrators cannot add Administrator accounts to permission groups.");
                }
            }

            DateTimeOffset now = _timeProvider.GetUtcNow();
            var created = new PermissionGroupRecord(groupId, name, description, normalizedPerms, members, now, now);
            try
            {
                _groups[groupId] = created;
                PersistGroupsLocked(actorUsername);
            }
            catch
            {
                _groups.Remove(groupId);
                throw;
            }

            _logger.LogInformation("Created RBAC group '{GroupId}' ({PermCount} perms, {MemberCount} members) by '{Actor}'",
                LogText.Sanitize(groupId), created.Permissions.Count, created.MemberUsernames.Count, LogText.Sanitize(actorUsername ?? "system"));

            return (ToPermissionGroupDto(created), null);
        }
    }

    public (PermissionGroupDto? Group, string? Error) UpdatePermissionGroup(string groupId, UpsertPermissionGroupRequest request, string? actorUsername, string? actorAccountId = null)
    {
        lock (_usersLock)
        {
            EnsureStoreLoadedLocked();
            using var registryWrite = EnterRegistryWriteLocked();
            if (!TryResolveActorAuthorityLocked(actorUsername, actorAccountId, SiemPermissions.GroupsManage, out var actorUser, out string? actorError))
            {
                return (null, actorError);
            }

            if (string.IsNullOrWhiteSpace(groupId) || request == null)
            {
                return (null, "GroupId and request payload are required.");
            }

            string key = groupId.Trim().ToLowerInvariant();
            string name = (request.Name ?? string.Empty).Trim();
            if (name.Length < 2 || name.Length > 80)
            {
                return (null, "Group name must be 2 to 80 characters.");
            }

            string description = (request.Description ?? string.Empty).Trim();
            if (description.Length > 256)
            {
                return (null, "Description cannot exceed 256 characters.");
            }

            if (!SiemPermissions.TryNormalizePermissions(request.Permissions, out var normalizedPerms, out var invalidCodes))
            {
                return (null, $"Invalid permission code(s): {string.Join(", ", invalidCodes)}.");
            }

            if (!_groups.TryGetValue(key, out var existing))
            {
                return (null, $"Permission group '{key}' not found.");
            }

            if (_groups.Values.Any(g => !string.Equals(g.GroupId, existing.GroupId, StringComparison.OrdinalIgnoreCase)
                                     && string.Equals(g.Name, name, StringComparison.OrdinalIgnoreCase)))
            {
                return (null, $"Another permission group named '{name}' already exists.");
            }

            List<string> members = existing.MemberUsernames;
            if (request.MemberUsernames != null &&
                !TryNormalizeMembersLocked(request.MemberUsernames, out members, out string? missingUser))
            {
                return (null, $"Member user '{missingUser}' not found.");
            }

            // Privilege escalation defense: non-admin callers cannot delegate or mutate permissions they do not hold
            if (actorUser != null && !IsAdministrator(actorUser.Role))
            {
                string? targetPermError = GetUnheldDelegatedPermissionsErrorLocked(actorUser, existing.Permissions.Concat(normalizedPerms), "delegate");
                if (targetPermError != null)
                {
                    return (null, targetPermError);
                }

                if (ContainsAdministratorLocked(existing.MemberUsernames) || ContainsAdministratorLocked(members))
                {
                    return (null, "Privilege escalation blocked: Non-administrators cannot modify groups containing Administrator accounts.");
                }
            }

            // Check if updating permissions or members removes the last active manager
            if (existing.Permissions.Contains(SiemPermissions.UsersManage))
            {
                var temp = existing with { Permissions = normalizedPerms, MemberUsernames = members };
                _groups[existing.GroupId] = temp;
                int remaining = CountActiveUsersWithPermissionLocked(SiemPermissions.UsersManage);
                _groups[existing.GroupId] = existing;
                if (remaining < 1)
                {
                    return (null, "Cannot update group: this would leave no active users with 'users:manage' permission.");
                }
            }

            var updated = existing with
            {
                Name = name,
                Description = description,
                Permissions = normalizedPerms,
                MemberUsernames = members,
                UpdatedAtUtc = _timeProvider.GetUtcNow()
            };

            try
            {
                _groups[existing.GroupId] = updated;
                PersistGroupsLocked(actorUsername);
            }
            catch
            {
                _groups[existing.GroupId] = existing;
                throw;
            }

            _logger.LogInformation("Updated RBAC group '{GroupId}' ({PermCount} perms, {MemberCount} members) by '{Actor}'",
                updated.GroupId, updated.Permissions.Count, updated.MemberUsernames.Count, actorUsername ?? "system");

            return (ToPermissionGroupDto(updated), null);
        }
    }

    public (PermissionGroupDto? Group, string? Error) AddUserToGroup(string groupId, string username, string? actorUsername, string? actorAccountId = null)
    {
        if (string.IsNullOrWhiteSpace(groupId) || string.IsNullOrWhiteSpace(username))
        {
            return (null, "GroupId and username are required.");
        }

        lock (_usersLock)
        {
            EnsureStoreLoadedLocked();
            using var registryWrite = EnterRegistryWriteLocked();
            if (!_groups.TryGetValue(groupId.Trim(), out var group))
            {
                return (null, $"Permission group '{groupId}' not found.");
            }

            if (!_users.TryGetValue(username.Trim(), out var user))
            {
                return (null, $"User '{username}' not found.");
            }

            if (!TryResolveActorAuthorityLocked(actorUsername, actorAccountId, SiemPermissions.GroupsManage, out var actorUser, out string? actorError))
            {
                return (null, actorError);
            }

            string? groupEscalationError = ValidateNonAdminGroupDelegationLocked(actorUsername, new[] { group.GroupId });
            if (groupEscalationError != null)
            {
                return (null, groupEscalationError);
            }

            if (actorUser != null && !IsAdministrator(actorUser.Role) &&
                IsAdministrator(user.Role))
            {
                return (null, "Privilege escalation blocked: Non-administrators cannot modify Administrator group memberships.");
            }

            if (!group.MemberUsernames.Contains(user.Username, StringComparer.OrdinalIgnoreCase))
            {
                var nextMembers = new List<string>(group.MemberUsernames) { user.Username };
                nextMembers.Sort(StringComparer.OrdinalIgnoreCase);
                var updated = group with
                {
                    MemberUsernames = nextMembers,
                    UpdatedAtUtc = _timeProvider.GetUtcNow()
                };
                try
                {
                    _groups[group.GroupId] = updated;
                    PersistGroupsLocked(actorUsername);
                    group = updated;
                }
                catch
                {
                    _groups[group.GroupId] = group;
                    throw;
                }
            }

            return (ToPermissionGroupDto(group), null);
        }
    }

    public (PermissionGroupDto? Group, string? Error) RemoveUserFromGroup(string groupId, string username, string? actorUsername, string? actorAccountId = null)
    {
        if (string.IsNullOrWhiteSpace(groupId) || string.IsNullOrWhiteSpace(username))
        {
            return (null, "GroupId and username are required.");
        }

        lock (_usersLock)
        {
            EnsureStoreLoadedLocked();
            using var registryWrite = EnterRegistryWriteLocked();
            if (!_groups.TryGetValue(groupId.Trim(), out var group))
            {
                return (null, $"Permission group '{groupId}' not found.");
            }

            if (!TryResolveActorAuthorityLocked(actorUsername, actorAccountId, SiemPermissions.GroupsManage, out var actorUser, out string? actorError))
            {
                return (null, actorError);
            }

            string targetUser = username.Trim();
            if (actorUser != null && !IsAdministrator(actorUser.Role))
            {
                string? permEscalationError = GetUnheldDelegatedPermissionsErrorLocked(actorUser, group.Permissions, "modify membership of");
                if (permEscalationError != null)
                {
                    return (null, permEscalationError);
                }

                if (_users.TryGetValue(targetUser, out var memberUser) && IsAdministrator(memberUser.Role))
                {
                    return (null, "Privilege escalation blocked: Non-administrators cannot modify Administrator group memberships.");
                }
            }
            var nextMembers = group.MemberUsernames
                .Where(m => !string.Equals(m, targetUser, StringComparison.OrdinalIgnoreCase))
                .ToList();

            if (nextMembers.Count < group.MemberUsernames.Count)
            {
                var updated = group with
                {
                    MemberUsernames = nextMembers,
                    UpdatedAtUtc = _timeProvider.GetUtcNow()
                };

                if (group.Permissions.Contains(SiemPermissions.UsersManage))
                {
                    _groups[group.GroupId] = updated;
                    int remaining = CountActiveUsersWithPermissionLocked(SiemPermissions.UsersManage);
                    _groups[group.GroupId] = group;
                    if (remaining < 1)
                    {
                        return (null, "Cannot remove user from group: this would leave no active users with 'users:manage' permission.");
                    }
                }

                try
                {
                    _groups[group.GroupId] = updated;
                    PersistGroupsLocked(actorUsername);
                    group = updated;
                }
                catch
                {
                    _groups[group.GroupId] = group;
                    throw;
                }
            }

            return (ToPermissionGroupDto(group), null);
        }
    }

    public (bool Deleted, string? Error) DeletePermissionGroup(string groupId, string? actorUsername, string? actorAccountId = null)
    {
        if (string.IsNullOrWhiteSpace(groupId))
        {
            return (false, "GroupId is required.");
        }

        lock (_usersLock)
        {
            EnsureStoreLoadedLocked();
            using var registryWrite = EnterRegistryWriteLocked();
            string key = groupId.Trim();
            if (!_groups.TryGetValue(key, out var existing))
            {
                return (false, $"Permission group '{key}' not found.");
            }

            if (!TryResolveActorAuthorityLocked(actorUsername, actorAccountId, SiemPermissions.GroupsManage, out var actorUser, out string? actorError))
            {
                return (false, actorError);
            }

            if (actorUser != null && !IsAdministrator(actorUser.Role))
            {
                string? permEscalationError = GetUnheldDelegatedPermissionsErrorLocked(actorUser, existing.Permissions, "delete");
                if (permEscalationError != null)
                {
                    return (false, permEscalationError);
                }

                if (ContainsAdministratorLocked(existing.MemberUsernames))
                {
                    return (false, "Privilege escalation blocked: Non-administrators cannot delete groups containing Administrator accounts.");
                }
            }

            if (existing.Permissions.Contains(SiemPermissions.UsersManage))
            {
                _groups.Remove(key);
                int remaining = CountActiveUsersWithPermissionLocked(SiemPermissions.UsersManage);
                if (remaining < 1)
                {
                    _groups[key] = existing;
                    return (false, "Cannot delete group: this would leave no active users with 'users:manage' permission.");
                }
                _groups[key] = existing;
            }

            _groups.Remove(key);
            try
            {
                PersistGroupsLocked(actorUsername);
            }
            catch
            {
                _groups[key] = existing;
                throw;
            }

            _logger.LogInformation("Deleted RBAC group '{GroupId}' by '{Actor}'", LogText.Sanitize(key), LogText.Sanitize(actorUsername ?? "system"));
            return (true, null);
        }
    }

    private bool ValidateGroupIdsExistLocked(IReadOnlyList<string> groupIds, out string? missingGroupId)
    {
        foreach (string rawId in groupIds)
        {
            if (string.IsNullOrWhiteSpace(rawId) || !_groups.ContainsKey(rawId.Trim()))
            {
                missingGroupId = rawId;
                return false;
            }
        }

        missingGroupId = null;
        return true;
    }

    private bool ContainsAdministratorLocked(IEnumerable<string> usernames)
    {
        foreach (string rawUsername in usernames)
        {
            if (!string.IsNullOrWhiteSpace(rawUsername) &&
                _users.TryGetValue(rawUsername.Trim(), out var memberUser) &&
                IsAdministrator(memberUser.Role))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Resolves the calling local actor and, when <paramref name="requiredPermission"/> is given, checks that the actor
    /// holds it <em>now</em> (current grants, Administrators included), under the same lock as the write. A bearer token's permission
    /// claims are a snapshot from issue time; a delegate who lost the permission since must not keep using it.
    /// </summary>
    private bool TryResolveActorAuthorityLocked(string? actorUsername, string? actorAccountId, string? requiredPermission, out UserRecord? actorUser, out string? error)
    {
        actorUser = null;
        error = null;

        if (string.IsNullOrWhiteSpace(actorUsername))
        {
            return true;
        }

        // Federated actors arrive as "federated:<name>": never local authority, whatever the registry holds. Checked
        // before the lookup so even an account smuggled in with a ':' name (loaders skip those) cannot be borrowed.
        if (IsReservedUsername(actorUsername.Trim()) ||
            !_users.TryGetValue(actorUsername.Trim(), out var resolved) || !resolved.IsActive)
        {
            error = $"Privilege escalation blocked: Calling actor '{actorUsername.Trim()}' is not an active local user.";
            return false;
        }

        // Same lock as the permission check: an account deleted and recreated under this name after the request
        // authenticated must not lend the request its replacement's role and grants.
        if (actorAccountId != null && !string.Equals(AccountIdOf(resolved), actorAccountId, StringComparison.Ordinal))
        {
            error = $"Privilege escalation blocked: Calling actor '{actorUsername.Trim()}' was replaced by a different account after this request authenticated.";
            return false;
        }

        if (requiredPermission != null &&
            !ResolveEffectivePermissionsForUserLocked(resolved).Contains(requiredPermission, StringComparer.OrdinalIgnoreCase))
        {
            error = $"Privilege escalation blocked: Calling actor '{actorUsername.Trim()}' no longer holds '{requiredPermission}'.";
            return false;
        }

        actorUser = resolved;
        return true;
    }

    private string? GetUnheldDelegatedPermissionsErrorLocked(
        UserRecord actorUser,
        IEnumerable<string> permissions,
        string actionVerb)
    {
        var actorEffective = new HashSet<string>(ResolveEffectivePermissionsForUserLocked(actorUser), StringComparer.OrdinalIgnoreCase);
        var unheld = permissions
            .Where(p => !string.IsNullOrWhiteSpace(p) && !actorEffective.Contains(p))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderBy(p => p, StringComparer.Ordinal)
            .ToList();

        return unheld.Count > 0
            ? $"Privilege escalation blocked: Caller cannot {actionVerb} permission(s) they do not hold: {string.Join(", ", unheld)}."
            : null;
    }

    private string? ValidateNonAdminGroupDelegationLocked(string? actorUsername, IEnumerable<string> groupIds)
    {
        if (!TryResolveActorAuthorityLocked(actorUsername, actorAccountId: null, null, out var actorUser, out string? actorError))
        {
            return actorError;
        }

        if (actorUser == null || IsAdministrator(actorUser.Role))
        {
            return null;
        }

        var actorEffective = new HashSet<string>(ResolveEffectivePermissionsForUserLocked(actorUser), StringComparer.OrdinalIgnoreCase);
        var unheld = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (string rawId in groupIds)
        {
            if (string.IsNullOrWhiteSpace(rawId))
            {
                continue;
            }

            if (_groups.TryGetValue(rawId.Trim(), out var group))
            {
                foreach (string perm in group.Permissions)
                {
                    if (!actorEffective.Contains(perm))
                    {
                        unheld.Add(perm);
                    }
                }
            }
        }

        return unheld.Count > 0
            ? $"Privilege escalation blocked: Caller cannot delegate group permission(s) they do not hold: {string.Join(", ", unheld.OrderBy(p => p, StringComparer.Ordinal))}."
            : null;
    }

    private Dictionary<string, PermissionGroupRecord> StageUserGroupMembershipsInMemoryLocked(
        string canonicalUsername,
        IReadOnlyList<string> targetGroupIds)
    {
        var desired = new HashSet<string>(
            targetGroupIds.Where(g => !string.IsNullOrWhiteSpace(g)).Select(g => g.Trim()),
            StringComparer.OrdinalIgnoreCase);
        var backups = new Dictionary<string, PermissionGroupRecord>(StringComparer.OrdinalIgnoreCase);
        DateTimeOffset now = _timeProvider.GetUtcNow();

        foreach (string gid in _groups.Keys.ToList())
        {
            var group = _groups[gid];
            bool shouldBeMember = desired.Contains(gid);
            bool isMember = group.MemberUsernames.Contains(canonicalUsername, StringComparer.OrdinalIgnoreCase);
            if (shouldBeMember && !isMember)
            {
                backups[gid] = group;
                var nextMembers = new List<string>(group.MemberUsernames) { canonicalUsername };
                nextMembers.Sort(StringComparer.OrdinalIgnoreCase);
                _groups[gid] = group with { MemberUsernames = nextMembers, UpdatedAtUtc = now };
            }
            else if (!shouldBeMember && isMember)
            {
                backups[gid] = group;
                var nextMembers = group.MemberUsernames
                    .Where(m => !string.Equals(m, canonicalUsername, StringComparison.OrdinalIgnoreCase))
                    .ToList();
                _groups[gid] = group with { MemberUsernames = nextMembers, UpdatedAtUtc = now };
            }
        }

        return backups;
    }

    private Dictionary<string, PermissionGroupRecord> StageUserRemovalFromAllGroupsInMemoryLocked(string username)
    {
        var backups = new Dictionary<string, PermissionGroupRecord>(StringComparer.OrdinalIgnoreCase);
        DateTimeOffset now = _timeProvider.GetUtcNow();
        foreach (string gid in _groups.Keys.ToList())
        {
            var group = _groups[gid];
            var nextMembers = group.MemberUsernames
                .Where(m => !string.Equals(m, username, StringComparison.OrdinalIgnoreCase))
                .ToList();
            if (nextMembers.Count < group.MemberUsernames.Count)
            {
                backups[gid] = group;
                _groups[gid] = group with { MemberUsernames = nextMembers, UpdatedAtUtc = now };
            }
        }

        return backups;
    }

    private void RestoreGroupBackupsLocked(Dictionary<string, PermissionGroupRecord> backups)
    {
        foreach (var kvp in backups)
        {
            _groups[kvp.Key] = kvp.Value;
        }
    }

    private void SyncUserGroupMembershipsLocked(string canonicalUsername, IReadOnlyList<string> targetGroupIds, string? actorUsername)
    {
        var backups = StageUserGroupMembershipsInMemoryLocked(canonicalUsername, targetGroupIds);
        if (backups.Count > 0)
        {
            try
            {
                PersistGroupsLocked(actorUsername);
            }
            catch
            {
                RestoreGroupBackupsLocked(backups);
                throw;
            }
        }
    }

    private bool TryNormalizeMembersLocked(IReadOnlyList<string>? requestedMembers, out List<string> normalized, out string? missingUser)
    {
        normalized = new List<string>();
        if (requestedMembers == null)
        {
            missingUser = null;
            return true;
        }

        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (string raw in requestedMembers)
        {
            if (string.IsNullOrWhiteSpace(raw)) continue;
            string trimmed = raw.Trim();
            if (!_users.TryGetValue(trimmed, out var user))
            {
                missingUser = trimmed;
                return false;
            }

            if (seen.Add(user.Username))
            {
                normalized.Add(user.Username);
            }
        }

        normalized.Sort(StringComparer.OrdinalIgnoreCase);
        missingUser = null;
        return true;
    }

    private static string GenerateGroupId(string name)
    {
        var sb = new StringBuilder();
        bool prevDash = false;
        foreach (char c in name.ToLowerInvariant())
        {
            if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'))
            {
                sb.Append(c);
                prevDash = false;
            }
            else if (!prevDash && sb.Length > 0)
            {
                sb.Append('-');
                prevDash = true;
            }
        }

        string slug = sb.ToString().Trim('-');
        if (slug.Length < 2)
        {
            slug = $"grp-{Guid.NewGuid().ToString("N")[..8]}";
        }
        return slug.Length > 48 ? slug[..48] : slug;
    }

    private static PermissionGroupDto ToPermissionGroupDto(PermissionGroupRecord g) => new()
    {
        GroupId = g.GroupId,
        Name = g.Name,
        Description = g.Description,
        Permissions = g.Permissions,
        MemberUsernames = g.MemberUsernames.ToArray(),
        CreatedAtUtc = g.CreatedAtUtc,
        UpdatedAtUtc = g.UpdatedAtUtc
    };

    private static string DecodeUtf8WithBom(byte[] rawBytes)
    {
        using var ms = new MemoryStream(rawBytes, writable: false);
        using var reader = new StreamReader(ms, Encoding.UTF8, detectEncodingFromByteOrderMarks: true);
        return reader.ReadToEnd();
    }

    private void LoadPersistedGroupsLocked()
    {
        try
        {
            if (_controlPlaneStore != null)
            {
                string? json = _controlPlaneStore.LoadSettingJson(GroupsSettingKey)?.SettingValueJson;
                ApplyPersistedGroupsJsonLocked(json, snapshotHash: null);
                return;
            }

            if (!string.IsNullOrWhiteSpace(_groupsFilePath) && File.Exists(_groupsFilePath))
            {
                if (!TryReadGroupsFileSnapshot(_groupsFilePath, out byte[] rawBytes, out string readHash))
                {
                    _logger.LogWarning("Groups file '{Path}' changed concurrently during reload; deferring snapshot update.", _groupsFilePath);
                    return;
                }

                ApplyPersistedGroupsBytesLocked(rawBytes, readHash);
                EnsureGroupsWatcherLocked();
            }
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed loading persisted RBAC permission groups; retaining previous group snapshot.");
        }
    }

    private void ApplyPersistedGroupsBytesLocked(byte[] rawBytes, string snapshotHash)
    {
        try
        {
            string json = DecodeUtf8WithBom(rawBytes);
            ApplyPersistedGroupsJsonLocked(json, snapshotHash);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed loading persisted RBAC permission groups; retaining previous group snapshot.");
        }
    }

    private void ApplyPersistedGroupsJsonLocked(string? json, string? snapshotHash)
    {
        if (string.IsNullOrWhiteSpace(json))
        {
            if (snapshotHash == null)
            {
                _groups.Clear();
            }
            else
            {
                _logger.LogWarning("Groups file '{Path}' was blank; retaining previous group snapshot.", _groupsFilePath);
            }
            return;
        }

        var persisted = AotJson.Deserialize<List<PersistedGroupRecord>>(json, RegistryJsonOptions);
        if (persisted == null)
        {
            return;
        }

        var stagedGroups = new Dictionary<string, PermissionGroupRecord>(StringComparer.OrdinalIgnoreCase);
        foreach (var entry in persisted)
        {
            if (string.IsNullOrWhiteSpace(entry.GroupId) || string.IsNullOrWhiteSpace(entry.Name))
            {
                continue;
            }

            string gid = entry.GroupId.Trim().ToLowerInvariant();
            if (!SiemPermissions.TryNormalizePermissions(entry.Permissions, out var perms, out _))
            {
                perms = Array.Empty<string>();
            }

            var members = (entry.MemberUsernames ?? new List<string>())
                .Where(m => !string.IsNullOrWhiteSpace(m) && _users.ContainsKey(m.Trim()))
                .Select(m => _users[m.Trim()].Username)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .OrderBy(m => m, StringComparer.OrdinalIgnoreCase)
                .ToList();

            stagedGroups[gid] = new PermissionGroupRecord(
                gid,
                entry.Name.Trim(),
                (entry.Description ?? string.Empty).Trim(),
                perms,
                members,
                entry.CreatedAtUtc == default ? _timeProvider.GetUtcNow() : entry.CreatedAtUtc,
                entry.UpdatedAtUtc == default ? _timeProvider.GetUtcNow() : entry.UpdatedAtUtc);
        }

        _groups.Clear();
        foreach (var kvp in stagedGroups)
        {
            _groups[kvp.Key] = kvp.Value;
        }

        if (snapshotHash != null)
        {
            _lastGroupsFileSnapshotHash = snapshotHash;
        }
    }

    private List<PersistedGroupRecord> BuildGroupsSnapshotLocked() => _groups.Values
        .OrderBy(g => g.GroupId, StringComparer.OrdinalIgnoreCase)
        .Select(g => new PersistedGroupRecord
        {
            GroupId = g.GroupId,
            Name = g.Name,
            Description = g.Description,
            Permissions = g.Permissions.ToList(),
            MemberUsernames = g.MemberUsernames.ToList(),
            CreatedAtUtc = g.CreatedAtUtc,
            UpdatedAtUtc = g.UpdatedAtUtc
        })
        .ToList();

    private void PersistGroupsLocked(string? actorUsername)
    {
        string json = AotJson.Serialize(BuildGroupsSnapshotLocked(), RegistryJsonOptions);

        if (_controlPlaneStore != null)
        {
            _controlPlaneStore.UpsertSettingJson(GroupsSettingKey, json, actorUsername, _timeProvider.GetUtcNow());
            return;
        }

        if (string.IsNullOrWhiteSpace(_groupsFilePath))
        {
            return;
        }

        EnsureParentDirectory(_groupsFilePath);

        string tempPath = $"{_groupsFilePath}.{Guid.NewGuid():N}.tmp";
        try
        {
            byte[] bytes = Encoding.UTF8.GetBytes(json);
            string writtenHash = Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();
            WriteTempFileDurably(tempPath, bytes);
            Interlocked.Exchange(ref _groupsSnapshotDirty, 0);
            File.Move(tempPath, _groupsFilePath, overwrite: true);
            _lastGroupsFileSnapshotHash = writtenHash;
            EnsureGroupsWatcherLocked();
        }
        finally
        {
            TryDeleteTempFile(tempPath);
        }
    }

    private TokenPayload? ParseAndVerifyToken(string? token)
    {
        if (string.IsNullOrWhiteSpace(token)) return null;

        if (token.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
        {
            token = token.Substring(7).Trim();
        }

        var parts = token.Split('.');
        if (parts.Length != 2) return null;

        try
        {
            byte[] payloadBytes = Convert.FromBase64String(parts[0]);
            byte[] signatureBytes = Convert.FromBase64String(parts[1]);

            using var hmac = new HMACSHA256(_tokenSigningSecret);
            byte[] expectedSig = hmac.ComputeHash(payloadBytes);

            if (!CryptographicOperations.FixedTimeEquals(signatureBytes, expectedSig))
            {
                return null;
            }

            var payload = AotJson.Deserialize<TokenPayload>(payloadBytes);
            if (payload == null ||
                string.IsNullOrWhiteSpace(payload.Username) ||
                string.IsNullOrWhiteSpace(payload.Jti) ||
                payload.Exp <= 0 ||
                payload.Iat <= 0)
            {
                return null;
            }

            return payload;
        }
        catch
        {
            return null;
        }
    }

    private string IssueSignedToken(UserProfileDto profile)
    {
        long nowUnix = _timeProvider.GetUtcNow().ToUnixTimeSeconds();
        var payload = new TokenPayload(
            Username: profile.Username,
            FullName: profile.FullName,
            Role: profile.Role,
            Department: profile.Department,
            Jti: Guid.NewGuid().ToString("N"),
            Iat: nowUnix,
            Exp: nowUnix + _tokenLifetimeSeconds,
            Aid: profile.AccountId);

        byte[] payloadBytes = AotJson.SerializeToUtf8Bytes(payload);
        using var hmac = new HMACSHA256(_tokenSigningSecret);
        byte[] signatureBytes = hmac.ComputeHash(payloadBytes);

        return $"{Convert.ToBase64String(payloadBytes)}.{Convert.ToBase64String(signatureBytes)}";
    }

    private void PruneExpiredRevocations()
    {
        var now = _timeProvider.GetUtcNow();
        foreach (var kvp in _revokedTokens)
        {
            if (kvp.Value <= now)
            {
                _revokedTokens.TryRemove(kvp.Key, out _);
            }
        }
    }

    private void LoadPersistedRevokedTokensLocked()
    {
        if (string.IsNullOrWhiteSpace(_revokedTokensFilePath) || !File.Exists(_revokedTokensFilePath))
        {
            _revokedTokensLoadFailed = false;
            return;
        }

        try
        {
            string json = File.ReadAllText(_revokedTokensFilePath, Encoding.UTF8);
            var persisted = AotJson.Deserialize<List<PersistedRevokedTokenRecord>>(json, RegistryJsonOptions);
            if (persisted == null)
            {
                _revokedTokensLoadFailed = true;
                return;
            }

            DateTimeOffset now = _timeProvider.GetUtcNow();
            foreach (var item in persisted)
            {
                if (!string.IsNullOrWhiteSpace(item.Jti) && item.ExpiresAtUtc > now)
                {
                    _revokedTokens[item.Jti] = item.ExpiresAtUtc;
                }
            }

            _revokedTokensLoadFailed = false;
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed to load persisted revoked tokens from {Path}; failing closed on token validation.", _revokedTokensFilePath);
            _revokedTokensLoadFailed = true;
        }
    }

    private void PersistRevokedTokensLocked(DateTimeOffset now)
    {
        if (string.IsNullOrWhiteSpace(_revokedTokensFilePath))
        {
            return;
        }

        if (_revokedTokensLoadFailed)
        {
            throw new InvalidOperationException("Revoked tokens store could not be loaded; refusing to overwrite it.");
        }

        EnsureParentDirectory(_revokedTokensFilePath);
        var records = _revokedTokens
            .Where(kvp => kvp.Value > now)
            .Select(kvp => new PersistedRevokedTokenRecord { Jti = kvp.Key, ExpiresAtUtc = kvp.Value })
            .ToList();

        string tempPath = $"{_revokedTokensFilePath}.{Guid.NewGuid():N}.tmp";
        try
        {
            File.WriteAllText(tempPath, AotJson.Serialize(records, RegistryJsonOptions), Encoding.UTF8);
            File.Move(tempPath, _revokedTokensFilePath, overwrite: true);
        }
        finally
        {
            if (File.Exists(tempPath))
            {
                try { File.Delete(tempPath); } catch { /* best-effort cleanup */ }
            }
        }
    }

    private static byte[] HashPassword(string password, byte[] salt)
    {
        return Rfc2898DeriveBytes.Pbkdf2(
            password,
            salt,
            iterations: Pbkdf2Iterations,
            hashAlgorithm: HashAlgorithmName.SHA256,
            outputLength: HashSizeBytes);
    }

    private static string SanitizeForLog(string? value) => LogText.Sanitize(value);

    public void Dispose()
    {
        _groupsWatcher?.Dispose();
        _groupsWatcher = null;
    }
}
