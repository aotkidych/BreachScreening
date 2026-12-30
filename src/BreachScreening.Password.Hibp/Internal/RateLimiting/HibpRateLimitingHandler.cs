using System.Threading.RateLimiting;
using Microsoft.Extensions.Logging;

namespace BreachScreening.Password.Hibp.Internal.RateLimiting;

internal sealed class HibpRateLimitingHandler(
    HibpOutboundRateLimiter limiter,
    ILogger<HibpRateLimitingHandler>? logger = null) : DelegatingHandler
{
    protected override async Task<HttpResponseMessage> SendAsync(
        HttpRequestMessage request,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);

        if (!limiter.Enabled)
        {
            return await base.SendAsync(request, cancellationToken).ConfigureAwait(false);
        }

        using RateLimitLease? lease = await limiter
            .AcquireAsync(cancellationToken)
            .ConfigureAwait(false);

        if (lease is not { IsAcquired: true })
        {
            logger?.RateLimitRejected();
            return HibpRateLimitMarker.CreateRejectedResponse();
        }

        return await base.SendAsync(request, cancellationToken).ConfigureAwait(false);
    }
}
