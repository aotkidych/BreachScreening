namespace BreachScreening.Password.Hibp.Cache;

public sealed class HibpRangeCacheOptions
{
    /// <summary>
    /// Default prefix applied to every FusionCache key.
    /// </summary>
    public const string DefaultKeyPrefix = "BreachScreening.Password.Hibp:range:";

    /// <summary>
    /// Prefix applied to every FusionCache key to avoid collisions in shared caches.
    /// </summary>
    public string KeyPrefix { get; set; } = DefaultKeyPrefix;
}
