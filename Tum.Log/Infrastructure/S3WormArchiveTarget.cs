// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using System.Xml;
using System.Xml.Linq;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Serialization;

namespace Tum.Trust.Security.Infrastructure.Logging
{
    /// <summary>
    /// S3-compatible WORM cold archive target (<see cref="IWormArchiveTarget"/>) implemented with pure
    /// <see cref="HttpClient"/> and AWS SigV4 signing (zero-reflection, Native AOT compatible).
    /// Supports AWS S3 with Object Lock (Compliance/Governance) as well as on-premises LAN S3-compatible
    /// servers such as MinIO and Garage via <see cref="S3WormArchiveOptions.Endpoint"/> and
    /// <see cref="S3WormArchiveOptions.UsePathStyle"/>.
    /// </summary>
    public sealed class S3WormArchiveTarget : IWormArchiveTarget, IDisposable
    {
        private const string EmptyPayloadSha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        private const string Sha256MetadataHeader = "x-amz-meta-sha256";
        internal const int MaxManifestBytes = 16 * 1024 * 1024;
        internal const int MaxListXmlBytes = 8 * 1024 * 1024;
        internal const int MaxListKeysPerSweep = 50_000;

        private readonly S3WormArchiveOptions _options;
        private readonly HttpClient _httpClient;
        private readonly bool _ownsHttpClient;
        private readonly IReadOnlyList<byte[]> _trustedPublicKeysSpki;
        private readonly bool _requireTrustedManifestSignature;
        private readonly string? _expectedTenantId;
        private readonly TimeProvider _time;
        private readonly string _basePrefix;
        private readonly string _effectivePrefix;
        private readonly Uri _baseEndpointUri;

        public S3WormArchiveTarget(
            S3WormArchiveOptions options,
            HttpClient? httpClient = null,
            IReadOnlyCollection<byte[]>? trustedPublicKeysSpki = null,
            bool requireTrustedManifestSignature = false,
            string? tenantId = null,
            TimeProvider? timeProvider = null)
        {
            _options = options ?? throw new ArgumentNullException(nameof(options));
            _options.Validate();

            _ownsHttpClient = httpClient == null;
            _httpClient = httpClient ?? new HttpClient
            {
                Timeout = TimeSpan.FromSeconds(_options.RequestTimeoutSeconds)
            };

            _trustedPublicKeysSpki = trustedPublicKeysSpki != null
                ? trustedPublicKeysSpki.Where(static k => k is { Length: > 0 }).Select(static k => (byte[])k.Clone()).ToList()
                : new List<byte[]>();
            _requireTrustedManifestSignature = requireTrustedManifestSignature;
            _expectedTenantId = tenantId == null ? null : (string.IsNullOrWhiteSpace(tenantId) ? "default" : tenantId.Trim());
            _time = timeProvider ?? TimeProvider.System;

            _basePrefix = NormalizePrefix(_options.Prefix);
            if (!string.IsNullOrEmpty(_expectedTenantId) &&
                !string.Equals(_expectedTenantId, "default", StringComparison.Ordinal))
            {
                _effectivePrefix = string.IsNullOrEmpty(_basePrefix)
                    ? $"tenants/{_expectedTenantId}"
                    : $"{_basePrefix}/tenants/{_expectedTenantId}";
            }
            else
            {
                _effectivePrefix = _basePrefix;
            }

            string rawEndpoint = !string.IsNullOrWhiteSpace(_options.Endpoint)
                ? _options.Endpoint.Trim().TrimEnd('/')
                : $"https://s3.{_options.Region.Trim()}.amazonaws.com";
            _baseEndpointUri = new Uri(rawEndpoint, UriKind.Absolute);
        }

        public string TargetKind => "s3";

        public string TargetLocation => string.IsNullOrEmpty(_effectivePrefix)
            ? $"s3://{_options.BucketName}"
            : $"s3://{_options.BucketName}/{_effectivePrefix}";

        /// <summary>
        /// Durability and immutability classification of this S3 target per EI-VS Rule 1.
        /// </summary>
        public WormArchiveStorageClassification StorageClassification
            => _options.ObjectLockMode == S3ObjectLockMode.Compliance && _options.ObjectLockRetentionDays > 0
                ? WormArchiveStorageClassification.ImmutableObjectLock
                : WormArchiveStorageClassification.MutableBackup;

        /// <summary>Human-readable classification label.</summary>
        public string StorageClassificationLabel
            => StorageClassification == WormArchiveStorageClassification.ImmutableObjectLock
                ? "Immutable Object Lock"
                : DirectoryWormArchiveTarget.MutableBackupLabel;

        public async Task<string> WriteArchiveBundleAsync(
            string archiveId,
            IReadOnlyList<(string SourcePath, string FileName, string ExpectedSha256)> segments,
            WormArchiveManifest manifest,
            CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(segments);
            ArgumentNullException.ThrowIfNull(manifest);

            if (!DirectoryWormArchiveTarget.IsValidArchiveId(archiveId))
            {
                throw new ArgumentException($"Invalid archive identifier '{archiveId}'.", nameof(archiveId));
            }

            string bundlePrefix = BuildBundlePrefix(archiveId);
            string manifestKey = $"{bundlePrefix}/{WormArchiveManifest.ManifestFileName}";

            if (await ObjectExistsAsync(manifestKey, cancellationToken).ConfigureAwait(false))
            {
                throw new InvalidOperationException($"Archive bundle '{archiveId}' already exists.");
            }

            DateTimeOffset? retainUntilUtc = _options.ObjectLockMode != S3ObjectLockMode.None && _options.ObjectLockRetentionDays > 0
                ? _time.GetUtcNow().AddDays(_options.ObjectLockRetentionDays)
                : null;

            // Upload all segments first; archive-manifest.json is uploaded last as the atomic publication barrier.
            foreach (var (sourcePath, fileName, expectedSha256) in segments)
            {
                if (!LedgerFileOrder.IsSafeSegmentFileName(fileName))
                {
                    throw new ArgumentException($"Unsafe segment file name '{fileName}'.");
                }

                var (actualSha256, sha256Base64, length) = await ComputeFileDigestsAsync(sourcePath, cancellationToken).ConfigureAwait(false);
                if (!string.Equals(actualSha256, expectedSha256, StringComparison.OrdinalIgnoreCase))
                {
                    throw new IOException(
                        $"Segment '{fileName}' changed while copying to cold archive (expected SHA-256 {expectedSha256}, computed {actualSha256}).");
                }

                string segmentKey = $"{bundlePrefix}/{fileName}";
                await PutFileObjectAsync(segmentKey, sourcePath, length, actualSha256, sha256Base64, retainUntilUtc, cancellationToken).ConfigureAwait(false);
            }

            byte[] manifestBytes = JsonSerializer.SerializeToUtf8Bytes(
                manifest,
                TumLogIndentedJsonSerializerContext.Default.WormArchiveManifest);
            byte[] manifestSha256Bytes = SHA256.HashData(manifestBytes);
            string manifestSha256 = Convert.ToHexString(manifestSha256Bytes).ToLowerInvariant();
            string manifestSha256Base64 = Convert.ToBase64String(manifestSha256Bytes);

            await PutBytesObjectAsync(
                manifestKey,
                manifestBytes,
                "application/json",
                manifestSha256,
                manifestSha256Base64,
                retainUntilUtc,
                cancellationToken).ConfigureAwait(false);

            return $"s3://{_options.BucketName}/{manifestKey}";
        }

        /// <summary>
        /// Uploads one standalone object below this target's (tenant) prefix, with the same Object Lock retention as an
        /// archive bundle, and returns its <c>s3://</c> location.
        /// </summary>
        public async Task<string> PutObjectAsync(string relativeKey, byte[] payload, string contentType, CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(payload);
            if (string.IsNullOrWhiteSpace(relativeKey) || relativeKey.Contains('\\', StringComparison.Ordinal) ||
                relativeKey.Split('/').Any(static part => part.Length == 0 || part is "." or ".."))
            {
                throw new ArgumentException($"Unsafe object key '{relativeKey}'.", nameof(relativeKey));
            }

            string objectKey = BuildBundlePrefix(relativeKey);
            byte[] sha256 = SHA256.HashData(payload);
            DateTimeOffset? retainUntilUtc = _options.ObjectLockMode != S3ObjectLockMode.None && _options.ObjectLockRetentionDays > 0
                ? _time.GetUtcNow().AddDays(_options.ObjectLockRetentionDays)
                : null;
            await PutBytesObjectAsync(
                objectKey,
                payload,
                contentType,
                Convert.ToHexString(sha256).ToLowerInvariant(),
                Convert.ToBase64String(sha256),
                retainUntilUtc,
                cancellationToken).ConfigureAwait(false);
            return $"s3://{_options.BucketName}/{objectKey}";
        }

        public async Task<IReadOnlyList<WormArchiveManifest>> ListManifestsAsync(CancellationToken cancellationToken = default)
        {
            string listPrefix = string.IsNullOrEmpty(_effectivePrefix) ? string.Empty : _effectivePrefix + "/";
            string tenantsSubPrefix = string.IsNullOrEmpty(_basePrefix) ? "tenants/" : $"{_basePrefix}/tenants/";
            bool isDefaultScope = string.IsNullOrEmpty(_expectedTenantId) ||
                                  string.Equals(_expectedTenantId, "default", StringComparison.Ordinal);

            var manifests = new List<WormArchiveManifest>();
            string? continuationToken = null;
            int totalKeysListed = 0;

            do
            {
                cancellationToken.ThrowIfCancellationRequested();
                var query = new List<KeyValuePair<string, string>>
                {
                    new("list-type", "2")
                };
                if (!string.IsNullOrEmpty(listPrefix))
                {
                    query.Add(new("prefix", listPrefix));
                }

                if (!string.IsNullOrEmpty(continuationToken))
                {
                    query.Add(new("continuation-token", continuationToken));
                }

                using var request = CreateSignedRequest(HttpMethod.Get, objectKey: null, query, EmptyPayloadSha256);
                using var response = await _httpClient.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
                if (response.StatusCode == HttpStatusCode.NotFound)
                {
                    return Array.Empty<WormArchiveManifest>();
                }

                response.EnsureSuccessStatusCode();
                byte[] xmlBytes = await ReadBoundedBytesAsync(response.Content, MaxListXmlBytes, cancellationToken).ConfigureAwait(false);
                var (keys, nextToken) = ParseListObjectsV2Xml(xmlBytes);
                totalKeysListed += keys.Count;
                if (totalKeysListed > MaxListKeysPerSweep)
                {
                    throw new IOException($"S3 ListObjectsV2 exceeded maximum key budget ({MaxListKeysPerSweep}).");
                }

                continuationToken = nextToken;

                foreach (string key in keys)
                {
                    if (!key.EndsWith("/" + WormArchiveManifest.ManifestFileName, StringComparison.Ordinal))
                    {
                        continue;
                    }

                    if (isDefaultScope && key.StartsWith(tenantsSubPrefix, StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    if (!TryExtractArchiveIdFromManifestKey(key, listPrefix, out string archiveId) ||
                        !DirectoryWormArchiveTarget.IsValidArchiveId(archiveId))
                    {
                        continue;
                    }

                    var manifest = await TryGetAndValidateManifestAsync(key, archiveId, cancellationToken).ConfigureAwait(false);
                    if (manifest != null)
                    {
                        manifests.Add(manifest);
                    }
                }
            }
            while (!string.IsNullOrEmpty(continuationToken));

            manifests.Sort((a, b) => b.CreatedAtUtc.CompareTo(a.CreatedAtUtc));
            return manifests;
        }

        internal readonly record struct ArchivedSegmentCandidate(string ArchiveId, WormArchiveSegmentManifest Segment);

        /// <summary>
        /// Sweep-scoped S3 manifest inventory mirroring <see cref="DirectoryWormArchiveTarget.DirectoryArchiveInventory"/>
        /// so <see cref="WormColdArchiver"/> and <see cref="WormRetentionPurger"/> do not re-list and re-fetch
        /// all manifests for every evaluated segment.
        /// </summary>
        internal sealed class S3ArchiveInventory
        {
            private readonly S3WormArchiveTarget _target;
            private readonly Dictionary<(string FileName, long SizeBytes, string Sha256), List<ArchivedSegmentCandidate>> _index;
            private readonly Dictionary<string, WormArchiveManifest> _bundles;
            private readonly Dictionary<string, bool> _sweepBundleVerdicts = new(StringComparer.Ordinal);

            public S3ArchiveInventory(
                S3WormArchiveTarget target,
                Dictionary<(string FileName, long SizeBytes, string Sha256), List<ArchivedSegmentCandidate>> index,
                Dictionary<string, WormArchiveManifest> bundles)
            {
                _target = target;
                _index = index;
                _bundles = bundles;
            }

            public Task<bool> IsSegmentArchivedAsync(
                string fileName,
                long sizeBytes,
                string sha256,
                CancellationToken cancellationToken)
                => IsSegmentArchivedCoreAsync(fileName, sizeBytes, sha256, reuseSweepVerdicts: false, cancellationToken);

            public Task<bool> IsSegmentAlreadyArchivedForSweepAsync(
                string fileName,
                long sizeBytes,
                string sha256,
                CancellationToken cancellationToken)
                => IsSegmentArchivedCoreAsync(fileName, sizeBytes, sha256, reuseSweepVerdicts: true, cancellationToken);

            private async Task<bool> IsSegmentArchivedCoreAsync(
                string fileName,
                long sizeBytes,
                string sha256,
                bool reuseSweepVerdicts,
                CancellationToken cancellationToken)
            {
                if (!LedgerFileOrder.IsSafeSegmentFileName(fileName) ||
                    sizeBytes < 0 ||
                    string.IsNullOrWhiteSpace(sha256))
                {
                    return false;
                }

                string normalizedSha256 = sha256.Trim().ToLowerInvariant();
                if (!_index.TryGetValue((fileName, sizeBytes, normalizedSha256), out var candidates))
                {
                    return false;
                }

                foreach (var candidate in candidates)
                {
                    if (!await VerifyBundleManifestAsync(candidate.ArchiveId, reuseSweepVerdicts, cancellationToken).ConfigureAwait(false))
                    {
                        continue;
                    }

                    string segmentKey = $"{_target.BuildBundlePrefix(candidate.ArchiveId)}/{candidate.Segment.FileName}";
                    if (await _target.VerifyRemoteSegmentObjectAsync(segmentKey, sizeBytes, normalizedSha256, cancellationToken).ConfigureAwait(false))
                    {
                        return true;
                    }
                }

                return false;
            }

            private async Task<bool> VerifyBundleManifestAsync(
                string archiveId,
                bool reuseSweepVerdicts,
                CancellationToken cancellationToken)
            {
                if (reuseSweepVerdicts && _sweepBundleVerdicts.TryGetValue(archiveId, out bool known))
                {
                    return known;
                }

                bool valid = false;
                if (_bundles.TryGetValue(archiveId, out var indexed))
                {
                    string manifestKey = $"{_target.BuildBundlePrefix(archiveId)}/{WormArchiveManifest.ManifestFileName}";
                    var live = await _target.TryGetAndValidateManifestAsync(manifestKey, archiveId, cancellationToken).ConfigureAwait(false);
                    valid = live != null &&
                            live.TailSealed &&
                            live.HasValidStructure() &&
                            string.Equals(live.ManifestSha256, indexed.ManifestSha256, StringComparison.OrdinalIgnoreCase) &&
                            _target.ManifestSatisfiesTrustPolicy(live);
                }

                if (reuseSweepVerdicts)
                {
                    _sweepBundleVerdicts[archiveId] = valid;
                }

                return valid;
            }
        }

        internal async Task<S3ArchiveInventory> LoadInventoryAsync(CancellationToken cancellationToken = default)
        {
            var manifests = await ListManifestsAsync(cancellationToken).ConfigureAwait(false);
            var index = new Dictionary<(string FileName, long SizeBytes, string Sha256), List<ArchivedSegmentCandidate>>();
            var bundles = new Dictionary<string, WormArchiveManifest>(StringComparer.Ordinal);

            foreach (var manifest in manifests)
            {
                if (!manifest.TailSealed ||
                    !manifest.HasValidStructure() ||
                    !ManifestSatisfiesTrustPolicy(manifest) ||
                    (_expectedTenantId != null &&
                     !string.Equals(
                         string.IsNullOrWhiteSpace(manifest.TenantId) ? "default" : manifest.TenantId,
                         _expectedTenantId,
                         StringComparison.Ordinal)))
                {
                    continue;
                }

                foreach (var seg in manifest.Segments)
                {
                    if (string.IsNullOrWhiteSpace(seg.Sha256))
                    {
                        continue;
                    }

                    var key = (seg.FileName, seg.SizeBytes, seg.Sha256.ToLowerInvariant());
                    if (!index.TryGetValue(key, out var candidates))
                    {
                        candidates = new List<ArchivedSegmentCandidate>(1);
                        index[key] = candidates;
                    }

                    candidates.Add(new ArchivedSegmentCandidate(manifest.ArchiveId, seg));
                }

                bundles[manifest.ArchiveId] = manifest;
            }

            return new S3ArchiveInventory(this, index, bundles);
        }

        public async Task<bool> IsSegmentArchivedAsync(
            string fileName,
            long sizeBytes,
            string sha256,
            CancellationToken cancellationToken = default)
        {
            var inventory = await LoadInventoryAsync(cancellationToken).ConfigureAwait(false);
            return await inventory.IsSegmentArchivedAsync(fileName, sizeBytes, sha256, cancellationToken).ConfigureAwait(false);
        }

        public async Task<string> ResolveArchiveBundleDirectoryAsync(string archiveId, CancellationToken cancellationToken = default)
        {
            if (!DirectoryWormArchiveTarget.IsValidArchiveId(archiveId))
            {
                throw new ArgumentException($"Invalid archive identifier '{archiveId}'.", nameof(archiveId));
            }

            string bundlePrefix = BuildBundlePrefix(archiveId);
            string manifestKey = $"{bundlePrefix}/{WormArchiveManifest.ManifestFileName}";
            if (!await ObjectExistsAsync(manifestKey, cancellationToken).ConfigureAwait(false))
            {
                throw new DirectoryNotFoundException($"Archive bundle '{archiveId}' was not found.");
            }

            return $"s3://{_options.BucketName}/{bundlePrefix}";
        }

        public void Dispose()
        {
            if (_ownsHttpClient)
            {
                _httpClient.Dispose();
            }
        }

        private bool ManifestSatisfiesTrustPolicy(WormArchiveManifest manifest)
            => WormDrDrillRunner.ManifestSatisfiesTrustPolicy(manifest, _trustedPublicKeysSpki, _requireTrustedManifestSignature);

        private string BuildBundlePrefix(string archiveId)
            => string.IsNullOrEmpty(_effectivePrefix) ? archiveId : $"{_effectivePrefix}/{archiveId}";

        private async Task<bool> ObjectExistsAsync(string objectKey, CancellationToken cancellationToken)
        {
            using var request = CreateSignedRequest(HttpMethod.Head, objectKey, query: null, EmptyPayloadSha256);
            using var response = await _httpClient.SendAsync(request, cancellationToken).ConfigureAwait(false);
            if (response.StatusCode == HttpStatusCode.NotFound)
            {
                return false;
            }

            response.EnsureSuccessStatusCode();
            return true;
        }

        private async Task<bool> VerifyRemoteSegmentObjectAsync(
            string objectKey,
            long expectedSizeBytes,
            string expectedSha256,
            CancellationToken cancellationToken)
        {
            using var headRequest = CreateSignedRequest(HttpMethod.Head, objectKey, query: null, EmptyPayloadSha256);
            using var headResponse = await _httpClient.SendAsync(headRequest, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
            if (!headResponse.IsSuccessStatusCode)
            {
                return false;
            }

            if (headResponse.Content.Headers.ContentLength is not long headLength ||
                headLength != expectedSizeBytes)
            {
                return false;
            }

            if (!TryGetHeaderValue(headResponse, Sha256MetadataHeader, out string? remoteSha256) ||
                !string.Equals(remoteSha256.Trim(), expectedSha256, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            // Stream and SHA-256 hash the archived object body without buffering huge segments in memory.
            using var getRequest = CreateSignedRequest(HttpMethod.Get, objectKey, query: null, EmptyPayloadSha256);
            using var getResponse = await _httpClient.SendAsync(getRequest, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
            if (!getResponse.IsSuccessStatusCode)
            {
                return false;
            }

            if (getResponse.Content.Headers.ContentLength is long getLength && getLength != expectedSizeBytes)
            {
                return false;
            }

            await using var stream = await getResponse.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
            using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            byte[] buffer = new byte[64 * 1024];
            long totalRead = 0;
            int read;
            while ((read = await stream.ReadAsync(buffer.AsMemory(), cancellationToken).ConfigureAwait(false)) > 0)
            {
                totalRead += read;
                if (totalRead > expectedSizeBytes)
                {
                    return false;
                }

                hasher.AppendData(buffer, 0, read);
            }

            if (totalRead != expectedSizeBytes)
            {
                return false;
            }

            string actualSha256 = Convert.ToHexString(hasher.GetHashAndReset()).ToLowerInvariant();
            return string.Equals(actualSha256, expectedSha256, StringComparison.OrdinalIgnoreCase);
        }

        private async Task<WormArchiveManifest?> TryGetAndValidateManifestAsync(
            string manifestKey,
            string expectedArchiveId,
            CancellationToken cancellationToken)
        {
            try
            {
                using var request = CreateSignedRequest(HttpMethod.Get, manifestKey, query: null, EmptyPayloadSha256);
                using var response = await _httpClient.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
                if (!response.IsSuccessStatusCode)
                {
                    return null;
                }

                byte[] bytes = await ReadBoundedBytesAsync(response.Content, MaxManifestBytes, cancellationToken).ConfigureAwait(false);
                var manifest = JsonSerializer.Deserialize(bytes, TumLogJsonSerializerContext.Default.WormArchiveManifest);
                if (manifest != null &&
                    manifest.SchemaVersion == WormArchiveManifest.CurrentSchemaVersion &&
                    manifest.HasNonNullSegments() &&
                    DirectoryWormArchiveTarget.IsValidArchiveId(manifest.ArchiveId) &&
                    string.Equals(manifest.ArchiveId, expectedArchiveId, StringComparison.Ordinal) &&
                    manifest.VerifyManifestSha256())
                {
                    return manifest;
                }
            }
            catch (Exception ex) when (ex is JsonException or HttpRequestException or IOException)
            {
                // Fail closed: skip unreadable or corrupt manifest entries.
            }

            return null;
        }

        private async Task PutFileObjectAsync(
            string objectKey,
            string sourcePath,
            long contentLength,
            string sha256Hex,
            string sha256Base64,
            DateTimeOffset? retainUntilUtc,
            CancellationToken cancellationToken)
        {
            await using var fs = new FileStream(
                sourcePath,
                FileMode.Open,
                FileAccess.Read,
                FileShare.ReadWrite,
                64 * 1024,
                FileOptions.Asynchronous | FileOptions.SequentialScan);

            using var content = new StreamContent(fs, 64 * 1024);
            content.Headers.ContentType = new MediaTypeHeaderValue("application/x-ndjson");
            content.Headers.ContentLength = contentLength;

            var extraHeaders = BuildPutHeaders(sha256Hex, sha256Base64, retainUntilUtc);
            using var request = CreateSignedRequest(HttpMethod.Put, objectKey, query: null, sha256Hex, extraHeaders);
            request.Content = content;

            using var response = await _httpClient.SendAsync(request, cancellationToken).ConfigureAwait(false);
            response.EnsureSuccessStatusCode();
        }

        private async Task PutBytesObjectAsync(
            string objectKey,
            byte[] payload,
            string contentType,
            string sha256Hex,
            string sha256Base64,
            DateTimeOffset? retainUntilUtc,
            CancellationToken cancellationToken)
        {
            using var content = new ByteArrayContent(payload);
            content.Headers.ContentType = new MediaTypeHeaderValue(contentType);
            content.Headers.ContentLength = payload.Length;

            var extraHeaders = BuildPutHeaders(sha256Hex, sha256Base64, retainUntilUtc);
            using var request = CreateSignedRequest(HttpMethod.Put, objectKey, query: null, sha256Hex, extraHeaders);
            request.Content = content;

            using var response = await _httpClient.SendAsync(request, cancellationToken).ConfigureAwait(false);
            response.EnsureSuccessStatusCode();
        }

        private Dictionary<string, string> BuildPutHeaders(
            string sha256Hex,
            string sha256Base64,
            DateTimeOffset? retainUntilUtc)
        {
            var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                [Sha256MetadataHeader] = sha256Hex,
                ["x-amz-checksum-sha256"] = sha256Base64,
                ["x-amz-sdk-checksum-algorithm"] = "SHA256"
            };

            if (retainUntilUtc.HasValue && _options.ObjectLockMode != S3ObjectLockMode.None)
            {
                headers["x-amz-object-lock-mode"] = _options.ObjectLockMode == S3ObjectLockMode.Compliance
                    ? "COMPLIANCE"
                    : "GOVERNANCE";
                headers["x-amz-object-lock-retain-until-date"] =
                    retainUntilUtc.Value.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture);
            }

            return headers;
        }

        internal HttpRequestMessage CreateSignedRequest(
            HttpMethod method,
            string? objectKey,
            IReadOnlyList<KeyValuePair<string, string>>? query,
            string payloadSha256Hex,
            IReadOnlyDictionary<string, string>? extraSignedHeaders = null)
        {
            DateTimeOffset now = _time.GetUtcNow();
            string amzDate = now.UtcDateTime.ToString("yyyyMMddTHHmmssZ", CultureInfo.InvariantCulture);
            string dateScope = now.UtcDateTime.ToString("yyyyMMdd", CultureInfo.InvariantCulture);

            string canonicalUri = BuildCanonicalUri(objectKey);
            string canonicalQuery = BuildCanonicalQueryString(query);
            Uri targetUri = BuildRequestUri(canonicalUri, canonicalQuery);
            string hostHeader = targetUri.IsDefaultPort ? targetUri.Host : $"{targetUri.Host}:{targetUri.Port}";

            var headersToSign = new SortedDictionary<string, string>(StringComparer.Ordinal)
            {
                ["host"] = hostHeader,
                ["x-amz-content-sha256"] = payloadSha256Hex,
                ["x-amz-date"] = amzDate
            };

            if (!string.IsNullOrWhiteSpace(_options.SessionToken))
            {
                headersToSign["x-amz-security-token"] = _options.SessionToken.Trim();
            }

            if (extraSignedHeaders != null)
            {
                foreach (var kv in extraSignedHeaders)
                {
                    headersToSign[kv.Key.ToLowerInvariant()] = kv.Value.Trim();
                }
            }

            var canonicalHeadersBuilder = new StringBuilder();
            var signedHeadersBuilder = new StringBuilder();
            bool firstHeader = true;
            foreach (var kv in headersToSign)
            {
                canonicalHeadersBuilder.Append(kv.Key).Append(':').Append(kv.Value).Append('\n');
                if (!firstHeader)
                {
                    signedHeadersBuilder.Append(';');
                }

                signedHeadersBuilder.Append(kv.Key);
                firstHeader = false;
            }

            string signedHeaders = signedHeadersBuilder.ToString();
            string canonicalRequest = string.Concat(
                method.Method, "\n",
                canonicalUri, "\n",
                canonicalQuery, "\n",
                canonicalHeadersBuilder.ToString(), "\n",
                signedHeaders, "\n",
                payloadSha256Hex);

            string region = _options.Region.Trim();
            string credentialScope = $"{dateScope}/{region}/s3/aws4_request";
            string canonicalRequestHash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(canonicalRequest))).ToLowerInvariant();
            string stringToSign = $"AWS4-HMAC-SHA256\n{amzDate}\n{credentialScope}\n{canonicalRequestHash}";

            byte[] kDate = HmacSha256(Encoding.UTF8.GetBytes("AWS4" + _options.SecretAccessKey), dateScope);
            byte[] kRegion = HmacSha256(kDate, region);
            byte[] kService = HmacSha256(kRegion, "s3");
            byte[] kSigning = HmacSha256(kService, "aws4_request");
            string signature = Convert.ToHexString(HmacSha256(kSigning, stringToSign)).ToLowerInvariant();

            var request = new HttpRequestMessage(method, targetUri);
            request.Headers.Host = hostHeader;
            request.Headers.TryAddWithoutValidation("x-amz-date", amzDate);
            request.Headers.TryAddWithoutValidation("x-amz-content-sha256", payloadSha256Hex);
            if (!string.IsNullOrWhiteSpace(_options.SessionToken))
            {
                request.Headers.TryAddWithoutValidation("x-amz-security-token", _options.SessionToken.Trim());
            }

            if (extraSignedHeaders != null)
            {
                foreach (var kv in extraSignedHeaders)
                {
                    request.Headers.TryAddWithoutValidation(kv.Key, kv.Value);
                }
            }

            string authHeader = $"AWS4-HMAC-SHA256 Credential={_options.AccessKeyId}/{credentialScope}, SignedHeaders={signedHeaders}, Signature={signature}";
            request.Headers.TryAddWithoutValidation("Authorization", authHeader);
            return request;
        }

        private string BuildCanonicalUri(string? objectKey)
        {
            string basePath = _baseEndpointUri.AbsolutePath.TrimEnd('/');
            var segments = new List<string>();
            if (!string.IsNullOrEmpty(basePath))
            {
                foreach (string seg in basePath.Split('/', StringSplitOptions.RemoveEmptyEntries))
                {
                    segments.Add(AwsUriEncode(seg));
                }
            }

            if (_options.UsePathStyle)
            {
                segments.Add(AwsUriEncode(_options.BucketName));
            }

            if (!string.IsNullOrEmpty(objectKey))
            {
                foreach (string seg in objectKey.Split('/', StringSplitOptions.RemoveEmptyEntries))
                {
                    segments.Add(AwsUriEncode(seg));
                }
            }

            return "/" + string.Join('/', segments);
        }

        private Uri BuildRequestUri(string canonicalUri, string canonicalQuery)
        {
            bool usePathStyle = _options.UsePathStyle;
            string scheme = _baseEndpointUri.Scheme;
            string host = usePathStyle
                ? _baseEndpointUri.Host
                : $"{_options.BucketName}.{_baseEndpointUri.Host}";
            string portPart = _baseEndpointUri.IsDefaultPort ? string.Empty : $":{_baseEndpointUri.Port}";
            string queryPart = string.IsNullOrEmpty(canonicalQuery) ? string.Empty : $"?{canonicalQuery}";
            return new Uri($"{scheme}://{host}{portPart}{canonicalUri}{queryPart}", UriKind.Absolute);
        }

        private static string BuildCanonicalQueryString(IReadOnlyList<KeyValuePair<string, string>>? query)
        {
            if (query == null || query.Count == 0)
            {
                return string.Empty;
            }

            return string.Join("&", query
                .Select(kv => (Key: AwsUriEncode(kv.Key), Value: AwsUriEncode(kv.Value)))
                .OrderBy(p => p.Key, StringComparer.Ordinal)
                .ThenBy(p => p.Value, StringComparer.Ordinal)
                .Select(p => $"{p.Key}={p.Value}"));
        }

        private static string AwsUriEncode(string value)
        {
            var sb = new StringBuilder(value.Length);
            foreach (byte b in Encoding.UTF8.GetBytes(value))
            {
                if ((b >= (byte)'A' && b <= (byte)'Z') ||
                    (b >= (byte)'a' && b <= (byte)'z') ||
                    (b >= (byte)'0' && b <= (byte)'9') ||
                    b is (byte)'-' or (byte)'_' or (byte)'.' or (byte)'~')
                {
                    sb.Append((char)b);
                }
                else
                {
                    sb.Append('%').Append(b.ToString("X2", CultureInfo.InvariantCulture));
                }
            }

            return sb.ToString();
        }

        private static byte[] HmacSha256(byte[] key, string data)
        {
            using var hmac = new HMACSHA256(key);
            return hmac.ComputeHash(Encoding.UTF8.GetBytes(data));
        }

        private static async Task<byte[]> ReadBoundedBytesAsync(
            HttpContent content,
            int maxBytes,
            CancellationToken cancellationToken)
        {
            if (content.Headers.ContentLength is long declaredLength && declaredLength > maxBytes)
            {
                throw new IOException($"S3 response payload ({declaredLength} bytes) exceeds maximum allowed size ({maxBytes} bytes).");
            }

            await using var stream = await content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
            using var ms = new MemoryStream();
            byte[] buffer = new byte[16 * 1024];
            int total = 0;
            int read;
            while ((read = await stream.ReadAsync(buffer.AsMemory(), cancellationToken).ConfigureAwait(false)) > 0)
            {
                total += read;
                if (total > maxBytes)
                {
                    throw new IOException($"S3 response payload exceeded maximum allowed size ({maxBytes} bytes).");
                }

                await ms.WriteAsync(buffer.AsMemory(0, read), cancellationToken).ConfigureAwait(false);
            }

            return ms.ToArray();
        }

        private static (List<string> Keys, string? NextContinuationToken) ParseListObjectsV2Xml(byte[] xmlBytes)
        {
            var keys = new List<string>();
            if (xmlBytes.Length == 0)
            {
                return (keys, null);
            }

            var settings = new XmlReaderSettings
            {
                DtdProcessing = DtdProcessing.Prohibit,
                XmlResolver = null
            };
            using var ms = new MemoryStream(xmlBytes, writable: false);
            using var reader = XmlReader.Create(ms, settings);
            var doc = XDocument.Load(reader);
            var root = doc.Root;
            if (root == null)
            {
                return (keys, null);
            }

            XNamespace ns = root.Name.Namespace;
            foreach (var contents in root.Elements(ns + "Contents"))
            {
                string? key = contents.Element(ns + "Key")?.Value;
                if (!string.IsNullOrWhiteSpace(key))
                {
                    keys.Add(key);
                }
            }

            bool isTruncated = string.Equals(root.Element(ns + "IsTruncated")?.Value, "true", StringComparison.OrdinalIgnoreCase);
            string? nextToken = isTruncated ? root.Element(ns + "NextContinuationToken")?.Value : null;
            return (keys, nextToken);
        }

        private static bool TryExtractArchiveIdFromManifestKey(string key, string listPrefix, out string archiveId)
        {
            archiveId = string.Empty;
            string relative = !string.IsNullOrEmpty(listPrefix) && key.StartsWith(listPrefix, StringComparison.Ordinal)
                ? key[listPrefix.Length..]
                : key;

            string suffix = "/" + WormArchiveManifest.ManifestFileName;
            if (!relative.EndsWith(suffix, StringComparison.Ordinal))
            {
                return false;
            }

            string candidate = relative[..^suffix.Length];
            if (candidate.Contains('/', StringComparison.Ordinal))
            {
                return false;
            }

            archiveId = candidate;
            return true;
        }

        private static bool TryGetHeaderValue(HttpResponseMessage response, string headerName, out string value)
        {
            if (response.Headers.TryGetValues(headerName, out var values) ||
                response.Content.Headers.TryGetValues(headerName, out values))
            {
                value = values.FirstOrDefault() ?? string.Empty;
                return !string.IsNullOrEmpty(value);
            }

            value = string.Empty;
            return false;
        }

        private static string NormalizePrefix(string? prefix)
        {
            if (string.IsNullOrWhiteSpace(prefix))
            {
                return string.Empty;
            }

            return string.Join('/', prefix.Split('/', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
        }

        private static async Task<(string Sha256Hex, string Sha256Base64, long Length)> ComputeFileDigestsAsync(
            string filePath,
            CancellationToken cancellationToken)
        {
            using var sha256 = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            byte[] buffer = new byte[64 * 1024];
            long total = 0;

            await using var fs = new FileStream(
                filePath,
                FileMode.Open,
                FileAccess.Read,
                FileShare.ReadWrite,
                buffer.Length,
                FileOptions.Asynchronous | FileOptions.SequentialScan);

            int read;
            while ((read = await fs.ReadAsync(buffer.AsMemory(), cancellationToken).ConfigureAwait(false)) > 0)
            {
                sha256.AppendData(buffer, 0, read);
                total += read;
            }

            byte[] hashBytes = sha256.GetHashAndReset();
            return (
                Convert.ToHexString(hashBytes).ToLowerInvariant(),
                Convert.ToBase64String(hashBytes),
                total);
        }
    }
}
