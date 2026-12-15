// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;

namespace Tum.Trust.Security.Infrastructure.Logging
{
    /// <summary>
    /// S3 Object Lock retention mode applied to uploaded WORM archive objects.
    /// </summary>
    public enum S3ObjectLockMode
    {
        /// <summary>No Object Lock headers are sent (bucket default or mutable backup).</summary>
        None = 0,

        /// <summary>Governance mode (allows deletion/override only with special IAM bypass permissions).</summary>
        Governance = 1,

        /// <summary>Compliance mode (strictly immutable until retention date; recommended for Thai CCA Sec 26).</summary>
        Compliance = 2
    }

    /// <summary>
    /// Configuration options for <see cref="S3WormArchiveTarget"/> supporting both AWS S3 (with Object Lock)
    /// and on-premises S3-compatible LAN storage (MinIO, Garage).
    /// </summary>
    public sealed class S3WormArchiveOptions
    {
        /// <summary>Target S3 bucket name.</summary>
        public string BucketName { get; set; } = string.Empty;

        /// <summary>AWS region or S3-compatible region name (default <c>us-east-1</c>).</summary>
        public string Region { get; set; } = "us-east-1";

        /// <summary>
        /// Optional custom S3 endpoint URL for on-premises LAN storage such as MinIO
        /// (e.g. <c>http://192.168.1.50:9000</c>) or Garage (e.g. <c>http://192.168.1.51:3900</c>).
        /// When omitted, defaults to <c>https://s3.{Region}.amazonaws.com</c>.
        /// </summary>
        public string? Endpoint { get; set; }

        /// <summary>
        /// Uses path-style addressing (<c>{endpoint}/{bucket}/{key}</c>) instead of virtual-hosted style
        /// (<c>{bucket}.{endpoint}/{key}</c>). Set <c>true</c> for MinIO, Garage, and most LAN S3 gateways.
        /// </summary>
        public bool UsePathStyle { get; set; }

        /// <summary>Base object key prefix inside the bucket (default <c>tum-worm-archive</c>).</summary>
        public string Prefix { get; set; } = "tum-worm-archive";

        /// <summary>S3 access key ID.</summary>
        public string AccessKeyId { get; set; } = string.Empty;

        /// <summary>S3 secret access key.</summary>
        public string SecretAccessKey { get; set; } = string.Empty;

        /// <summary>Optional AWS STS temporary session token (<c>x-amz-security-token</c>).</summary>
        public string? SessionToken { get; set; }

        /// <summary>Object Lock mode applied on <c>PutObject</c> (default <see cref="S3ObjectLockMode.Compliance"/>).</summary>
        public S3ObjectLockMode ObjectLockMode { get; set; } = S3ObjectLockMode.Compliance;

        /// <summary>
        /// Object Lock retention period in days from upload time (default 90 days, aligned with Thai CCA Sec 26).
        /// Ignored when <see cref="ObjectLockMode"/> is <see cref="S3ObjectLockMode.None"/>.
        /// </summary>
        public int ObjectLockRetentionDays { get; set; } = 90;

        /// <summary>HTTP request timeout in seconds (1..3600, default 120).</summary>
        public int RequestTimeoutSeconds { get; set; } = 120;

        /// <summary>True when bucket and credentials are populated.</summary>
        public bool IsConfigured
            => !string.IsNullOrWhiteSpace(BucketName) &&
               !string.IsNullOrWhiteSpace(AccessKeyId) &&
               !string.IsNullOrWhiteSpace(SecretAccessKey);

        /// <summary>Validates all S3 target options and fails closed on invalid configuration.</summary>
        public void Validate()
        {
            if (string.IsNullOrWhiteSpace(BucketName) ||
                BucketName.Contains('/', StringComparison.Ordinal) ||
                BucketName.Contains('\\', StringComparison.Ordinal) ||
                BucketName.Contains("..", StringComparison.Ordinal) ||
                BucketName.IndexOfAny([' ', '\t', '\r', '\n']) >= 0)
            {
                throw new ArgumentException("A valid S3 BucketName is required.", nameof(BucketName));
            }

            if (string.IsNullOrWhiteSpace(Region))
            {
                throw new ArgumentException("S3 Region is required.", nameof(Region));
            }

            if (string.IsNullOrWhiteSpace(AccessKeyId))
            {
                throw new ArgumentException("S3 AccessKeyId is required.", nameof(AccessKeyId));
            }

            if (string.IsNullOrWhiteSpace(SecretAccessKey))
            {
                throw new ArgumentException("S3 SecretAccessKey is required.", nameof(SecretAccessKey));
            }

            if (!string.IsNullOrWhiteSpace(Endpoint))
            {
                if (!Uri.TryCreate(Endpoint.Trim(), UriKind.Absolute, out var uri) ||
                    (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps))
                {
                    throw new ArgumentException("S3 Endpoint must be a valid absolute http:// or https:// URI.", nameof(Endpoint));
                }
            }

            if (ObjectLockRetentionDays < 0 || ObjectLockRetentionDays > 36500)
            {
                throw new ArgumentOutOfRangeException(nameof(ObjectLockRetentionDays), ObjectLockRetentionDays,
                    "ObjectLockRetentionDays must be between 0 and 36500.");
            }

            if (RequestTimeoutSeconds < 1 || RequestTimeoutSeconds > 3600)
            {
                throw new ArgumentOutOfRangeException(nameof(RequestTimeoutSeconds), RequestTimeoutSeconds,
                    "RequestTimeoutSeconds must be between 1 and 3600.");
            }
        }
    }
}
