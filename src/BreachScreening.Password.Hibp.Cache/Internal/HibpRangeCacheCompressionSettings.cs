using System.IO.Compression;

namespace BreachScreening.Password.Hibp.Cache.Internal;

/// <summary>
/// Write-side gzip settings captured from <see cref="HibpRangeCacheOptions"/>.
/// </summary>
internal readonly record struct HibpRangeCacheCompressionSettings(bool Enabled, CompressionLevel Level)
{
    public static HibpRangeCacheCompressionSettings Default { get; } =
        new(true, CompressionLevel.Optimal);

    public static HibpRangeCacheCompressionSettings FromOptions(HibpRangeCacheOptions? options) =>
        new(
            options?.CompressionEnabled ?? Default.Enabled,
            options?.CompressionLevel ?? Default.Level);
}
