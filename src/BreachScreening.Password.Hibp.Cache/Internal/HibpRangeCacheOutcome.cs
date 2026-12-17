namespace BreachScreening.Password.Hibp.Cache.Internal;

internal enum HibpRangeCacheOutcome
{
    Bypass,
    Miss,
    Revalidated,
    Refreshed,
    NotCacheable,
    Stale
}
