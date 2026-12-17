namespace BreachScreening.Password;

/// <summary>
/// Well-known values for <see cref="PasswordScreeningResult.FailureReason"/>.
/// </summary>
public static class PasswordScreeningFailureReasons
{
    /// <summary>
    /// Screening did not complete within the configured timeout.
    /// </summary>
    public const string Timeout = "timeout";

    /// <summary>
    /// The screening provider could not be reached or returned an unsuccessful response.
    /// </summary>
    public const string Unavailable = "unavailable";

    /// <summary>
    /// The screening provider returned a response that could not be interpreted.
    /// </summary>
    public const string InvalidResponse = "invalid_response";

    /// <summary>
    /// The screening request was rejected by the configured outbound rate limiter.
    /// </summary>
    public const string RateLimited = "rate_limited";
}
