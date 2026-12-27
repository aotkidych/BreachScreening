using System.IO.Compression;

namespace BreachScreening.Password.Hibp.Cache;

/// <summary>
/// Options for optional HIBP range caching.
/// </summary>
public sealed class HibpRangeCacheOptions
{
    /// <summary>
    /// Default configuration section name.
    /// </summary>
    public const string SectionName = "Hibp:RangeCache";

    /// <summary>
    /// Name of the dedicated FusionCache instance used for HIBP range caching.
    /// </summary>
    public const string CacheName = "BreachScreening.Password.Hibp.RangeCache";

    /// <summary>
    /// Default prefix applied to every FusionCache key.
    /// </summary>
    public const string DefaultKeyPrefix = "BreachScreening.Password.Hibp:range:";

    /// <summary>
    /// Maximum supported value for <see cref="MaxEntries"/>.
    /// </summary>
    public const int MaxAllowedEntries = 1_000_000;

    /// <summary>
    /// Maximum supported value for <see cref="Duration"/>.
    /// </summary>
    public static readonly TimeSpan MaxAllowedDuration = TimeSpan.FromDays(365);

    /// <summary>
    /// Prefix applied to every FusionCache key to avoid collisions in shared caches.
    /// </summary>
    public string KeyPrefix { get; set; } = DefaultKeyPrefix;

    /// <summary>
    /// Target retained entries after compaction. Defaults to 1024; internal cache adds ~5% headroom.
    /// </summary>
    public int MaxEntries { get; set; } = 1024;

    /// <summary>
    /// Freshness window; fresh entries are served without an outbound request. Defaults to 72 hours.
    /// </summary>
    public TimeSpan Duration { get; set; } = TimeSpan.FromHours(72);

    /// <summary>
    /// Total entry lifetime from the last write or successful revalidation, including stale fallback.
    /// Defaults to 7 days. Must be at least <see cref="Duration"/>; equal values disable stale fallback.
    /// </summary>
    public TimeSpan FailSafeMaxDuration { get; set; } = TimeSpan.FromDays(7);

    /// <summary>
    /// Whether new cached bodies may be gzip-compressed when smaller. Defaults to <see langword="true"/>;
    /// existing compressed entries are always decoded.
    /// </summary>
    public bool CompressionEnabled { get; set; } = true;

    /// <summary>
    /// GZip level for new cached bodies. Defaults to <see cref="CompressionLevel.Optimal"/>;
    /// <see cref="CompressionLevel.NoCompression"/> stores new bodies raw.
    /// </summary>
    public CompressionLevel CompressionLevel { get; set; } = CompressionLevel.Optimal;
}
