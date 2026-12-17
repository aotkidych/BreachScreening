using System.Net;
using System.Threading.RateLimiting;
using Microsoft.Extensions.Logging;

namespace BreachScreening.Password.Hibp.Internal.RateLimiting;

internal sealed class HibpRateLimitingHandler(
    HibpOutboundRateLimiter limiter,
    ILogger<HibpRateLimitingHandler>? logger = null) : DelegatingHandler
{
    internal const string RateLimitedResponseHeader = "X-BreachScreening-Rate-Limited";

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
            logger?.LogWarning(
                "HIBP request was rejected by the outbound rate limiter.");

            var response = new HttpResponseMessage(HttpStatusCode.TooManyRequests);
            response.Headers.TryAddWithoutValidation(RateLimitedResponseHeader, "true");
            return response;
        }

        return await base.SendAsync(request, cancellationToken).ConfigureAwait(false);
    }
}
