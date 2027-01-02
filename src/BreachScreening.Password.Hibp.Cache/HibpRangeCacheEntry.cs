namespace BreachScreening.Password.Hibp.Cache;

/// <summary>
/// Cached HIBP range response with optional conditional validators (<c>ETag</c> / <c>Last-Modified</c>).
/// Entries read from L1/L2 are validated before use; invalid entries count as misses.
/// Shared caches must be trusted infrastructure because stored entries are trusted as-is.
/// </summary>
public sealed class HibpRangeCacheEntry
{
    /// <summary>
    /// Opaque range payload: standard gzip bytes when compressed, otherwise raw response bytes.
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
