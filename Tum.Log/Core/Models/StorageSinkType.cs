// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

namespace Tum.Trust.Security.Core.Models.Logging
{
    /// <summary>
    /// Storage destination sink types supported by TUMLog for sovereign compliance and SIEM ingestion.
    /// </summary>
    public enum StorageSinkType
    {
        /// <summary>
        /// Local immutable WORM file storage with SHA-256 Merkle chain chaining.
        /// </summary>
        LocalWormFile = 1,

        /// <summary>
        /// Enterprise Syslog server over TLS or UDP/TCP conforming to RFC 5424.
        /// </summary>
        SyslogRfc5424 = 2,

        /// <summary>
        /// Elasticsearch or OpenSearch cluster REST ingestion.
        /// </summary>
        ElasticsearchOpenSearch = 3,

        /// <summary>
        /// Cloud Object Storage with Object Lock (AWS S3, MinIO, Cloudflare R2) for per-entry real-time dispatch.
        /// For sealed daily WORM cold archive bundles, use <c>S3WormArchiveTarget</c> (<c>IWormArchiveTarget</c>).
        /// </summary>
        AwsS3ObjectLock = 4,

        /// <summary>
        /// Azure Immutable Blob Storage or Event Hubs.
        /// </summary>
        AzureBlobStorage = 5,

        /// <summary>
        /// Apache Kafka or Redpanda distributed streaming topic.
        /// </summary>
        KafkaStreaming = 6,

        /// <summary>
        /// High-speed gRPC or HTTP/2 TUMLog Collector node.
        /// </summary>
        GrpcCollector = 7,

        /// <summary>
        /// Enterprise ClickHouse Columnar OLAP database for large-scale SIEM telemetry.
        /// </summary>
        ClickHouseColumnar = 8,

        /// <summary>
        /// Embedded DuckDB Columnar database for edge nodes, local analytics, or single-instance SIEM.
        /// </summary>
        DuckDbEmbedded = 9
    }
}
