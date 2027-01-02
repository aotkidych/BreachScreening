namespace BreachScreening.Password.Hibp.Cache.Internal;

internal enum HibpRangeCacheOutcome
{
    Bypass,
    Miss,
    Hit,
    Revalidated,
    Refreshed,
    Stale
}
