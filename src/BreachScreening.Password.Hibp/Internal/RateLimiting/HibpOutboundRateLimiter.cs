using System.Threading.RateLimiting;

namespace BreachScreening.Password.Hibp.Internal.RateLimiting;

internal sealed class HibpOutboundRateLimiter : IDisposable
{
    private readonly TokenBucketRateLimiter? _limiter;

    public HibpOutboundRateLimiter(HibpPasswordScreeningOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);

        if (!options.RateLimiting.Enabled)
        {
            return;
        }

        HibpRateLimitingOptions rateLimiting = options.RateLimiting;
        _limiter = new TokenBucketRateLimiter(
            new TokenBucketRateLimiterOptions
            {
                TokenLimit = rateLimiting.TokenLimit,
                TokensPerPeriod = rateLimiting.TokensPerPeriod,
                ReplenishmentPeriod = rateLimiting.ReplenishmentPeriod,
                AutoReplenishment = true,
                QueueLimit = rateLimiting.QueueLimit,
                QueueProcessingOrder = rateLimiting.QueueProcessingOrder
            });
    }

    public bool Enabled => _limiter is not null;

    public async ValueTask<RateLimitLease?> AcquireAsync(CancellationToken cancellationToken)
    {
        if (_limiter is null)
        {
            return null;
        }

        return await _limiter
            .AcquireAsync(1, cancellationToken)
            .ConfigureAwait(false);
    }

    public void Dispose() => _limiter?.Dispose();
}
