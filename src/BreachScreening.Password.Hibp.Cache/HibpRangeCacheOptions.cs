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
    /// Target maximum number of cached range entries retained after compaction. Defaults to 1024.
    /// The internal memory cache adds ~5% headroom to offset its default 5% compaction watermark.
    /// </summary>
    public int MaxEntries { get; set; } = 1024;

    /// <summary>
    /// How long cached entries are considered fresh. Defaults to 72 hours.
    /// While fresh, entries are served directly without an outbound HTTP request.
    /// </summary>
    public TimeSpan Duration { get; set; } = TimeSpan.FromHours(72);

    /// <summary>
    /// How long expired entries are retained so they can still be served if HIBP is unreachable.
    /// Defaults to 7 days. Must be greater than or equal to <see cref="Duration"/>.
    /// </summary>
    public TimeSpan FailSafeMaxDuration { get; set; } = TimeSpan.FromDays(7);

    /// <summary>
    /// Whether new cached range responses may be gzip-compressed when smaller.
    /// Defaults to <see langword="true"/>. Existing compressed entries are always decoded.
    /// </summary>
    public bool CompressionEnabled { get; set; } = true;

    /// <summary>
    /// GZip compression level used for new cached range responses. Defaults to
    /// <see cref="CompressionLevel.Optimal"/>. <see cref="CompressionLevel.NoCompression"/>
    /// disables compression for new writes.
    /// </summary>
    public CompressionLevel CompressionLevel { get; set; } = CompressionLevel.Optimal;
}
