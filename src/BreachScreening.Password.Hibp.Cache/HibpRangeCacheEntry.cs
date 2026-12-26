namespace BreachScreening.Password.Hibp.Cache;

/// <summary>
/// Cached HIBP password range response with conditional metadata (ETag / Last-Modified)
/// used for conditional requests. Entries read back from L1/L2 are validated before use;
/// malformed entries are treated as cache misses. Shared/distributed caches must be trusted
/// infrastructure because written entries are trusted as HIBP range responses.
/// </summary>
public sealed class HibpRangeCacheEntry
{
    /// <summary>
    /// Stored HIBP prefix-range payload. Compressible responses are stored as standard gzip bytes
    /// (detected by the gzip signature); tiny, incompressible, and legacy entries remain raw response
    /// bytes. Treat this value as opaque.
    /// </summary>
    public required byte[] Body { get; init; }

    /// <summary>
    /// Value of the <c>ETag</c> response header, if present.
    /// </summary>
    public string? ETag { get; init; }

    /// <summary>
    /// Value of the <c>Last-Modified</c> response header, if present.
    /// </summary>
    public DateTimeOffset? LastModified { get; init; }
}
