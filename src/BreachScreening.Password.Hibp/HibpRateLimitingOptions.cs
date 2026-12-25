using System.Threading.RateLimiting;

namespace BreachScreening.Password.Hibp;

/// <summary>
/// Outbound rate limiting options for HIBP requests. Each outbound attempt, including retries
/// from host resilience handlers, consumes one token.
/// </summary>
public sealed class HibpRateLimitingOptions
{
    /// <summary>
    /// Enables outbound token-bucket rate limiting. Defaults to <see langword="true"/>.
    /// </summary>
    public bool Enabled { get; set; } = true;

    /// <summary>
    /// Maximum number of tokens available in a burst. Defaults to 10.
    /// </summary>
    public int TokenLimit { get; set; } = 10;

    /// <summary>
    /// Number of tokens added each replenishment period. Defaults to 5.
    /// </summary>
    public int TokensPerPeriod { get; set; } = 5;

    /// <summary>
    /// How often tokens are replenished. Defaults to one second.
    /// </summary>
    public TimeSpan ReplenishmentPeriod { get; set; } = TimeSpan.FromSeconds(1);

    /// <summary>
    /// Maximum number of requests waiting for a token. Additional requests are rejected with
    /// <c>429 Too Many Requests</c>. Defaults to 20.
    /// </summary>
    public int QueueLimit { get; set; } = 20;

    /// <summary>
    /// Order in which queued requests are processed. Defaults to
    /// <see cref="QueueProcessingOrder.OldestFirst"/>.
    /// </summary>
    public QueueProcessingOrder QueueProcessingOrder { get; set; } = QueueProcessingOrder.OldestFirst;
}
