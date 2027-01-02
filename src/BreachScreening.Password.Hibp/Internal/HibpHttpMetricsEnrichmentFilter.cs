using Microsoft.Extensions.Http;

namespace BreachScreening.Password.Hibp.Internal;

internal sealed class HibpHttpMetricsEnrichmentFilter : IHttpMessageHandlerBuilderFilter
{
    public Action<HttpMessageHandlerBuilder> Configure(Action<HttpMessageHandlerBuilder> next)
    {
        ArgumentNullException.ThrowIfNull(next);

        return builder =>
        {
            next(builder);

            // Append last (innermost) so it runs for every retry attempt from resilience handlers.
            if (string.Equals(
                builder.Name,
                HibpPasswordScreeningServiceCollectionExtensions.HttpClientName,
                StringComparison.Ordinal))
            {
                builder.AdditionalHandlers.Add(new HibpHttpMetricsEnrichmentHandler());
            }
        };
    }
}
