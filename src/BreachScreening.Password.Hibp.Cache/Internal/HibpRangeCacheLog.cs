using Microsoft.Extensions.Logging;

namespace BreachScreening.Password.Hibp.Cache.Internal;

internal static partial class HibpRangeCacheLog
{
    [LoggerMessage(
        EventId = 2001,
        Level = LogLevel.Warning,
        Message = "HIBP range request failed; serving the stale cached response.")]
    internal static partial void StaleFallback(this ILogger logger, Exception exception);

    [LoggerMessage(
        EventId = 2002,
        Level = LogLevel.Warning,
        Message = "Ignoring malformed cached HIBP range response.")]
    internal static partial void MalformedEntry(this ILogger logger);

    [LoggerMessage(
        EventId = 2003,
        Level = LogLevel.Warning,
        Message = "Ignoring invalid cached HIBP range response.")]
    internal static partial void InvalidEntry(this ILogger logger, Exception exception);
}
