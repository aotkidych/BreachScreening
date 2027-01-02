using Microsoft.Extensions.Logging;

namespace BreachScreening.Password.Hibp.Internal;

internal static partial class HibpPasswordScreeningLog
{
    [LoggerMessage(
        EventId = 1001,
        Level = LogLevel.Warning,
        Message = "HIBP returned unsuccessful HTTP status {StatusCode}.")]
    internal static partial void UnsuccessfulHttpStatus(this ILogger logger, int statusCode);

    [LoggerMessage(
        EventId = 1002,
        Level = LogLevel.Warning,
        Message = "HIBP returned an invalid response.")]
    internal static partial void InvalidResponse(this ILogger logger);

    [LoggerMessage(
        EventId = 1003,
        Level = LogLevel.Warning,
        Message = "HIBP screening timed out after {Timeout}.")]
    internal static partial void Timeout(
        this ILogger logger,
        TimeSpan timeout,
        Exception? exception);

    [LoggerMessage(
        EventId = 1004,
        Level = LogLevel.Debug,
        Message = "HIBP screening was canceled by the caller.")]
    internal static partial void CallerCanceled(this ILogger logger);

    [LoggerMessage(
        EventId = 1005,
        Level = LogLevel.Warning,
        Message = "HIBP screening request failed.")]
    internal static partial void RequestFailed(this ILogger logger, Exception exception);

    [LoggerMessage(
        EventId = 1006,
        Level = LogLevel.Warning,
        Message = "Reading the HIBP response failed.")]
    internal static partial void ResponseReadFailed(this ILogger logger, Exception exception);

    [LoggerMessage(
        EventId = 1008,
        Level = LogLevel.Warning,
        Message = "HIBP screening failed and was mapped to {FailureReason} by the configured exception mapper.")]
    internal static partial void MappedFailure(
        this ILogger logger,
        string failureReason,
        Exception exception);

    [LoggerMessage(
        EventId = 1009,
        Level = LogLevel.Debug,
        Message = "HIBP screening completed with {Status} for {Algorithm} in {ElapsedMilliseconds} ms; failure reason: {FailureReason}.")]
    internal static partial void Completed(
        this ILogger logger,
        PasswordScreeningStatus status,
        HibpHashAlgorithm algorithm,
        double elapsedMilliseconds,
        string failureReason);

    [LoggerMessage(
        EventId = 1101,
        Level = LogLevel.Debug,
        Message = "HIBP request was rejected by the outbound rate limiter.")]
    internal static partial void RateLimitRejected(this ILogger logger);
}
