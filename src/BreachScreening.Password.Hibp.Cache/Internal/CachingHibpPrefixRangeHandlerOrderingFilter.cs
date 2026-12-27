using BreachScreening.Password.Hibp;
using Microsoft.Extensions.Http;

namespace BreachScreening.Password.Hibp.Cache.Internal;

internal sealed class CachingHibpPrefixRangeHandlerOrderingFilter : IHttpMessageHandlerBuilderFilter
{
    public Action<HttpMessageHandlerBuilder> Configure(Action<HttpMessageHandlerBuilder> next)
    {
        ArgumentNullException.ThrowIfNull(next);

        return builder =>
        {
            next(builder);

            if (!string.Equals(
                    builder.Name,
                    HibpPasswordScreeningServiceCollectionExtensions.HttpClientName,
                    StringComparison.Ordinal))
            {
                return;
            }

            // Run before rate limiting and host resilience handlers so fresh hits skip both.
            for (int i = 0; i < builder.AdditionalHandlers.Count; i++)
            {
                if (builder.AdditionalHandlers[i] is CachingHibpPrefixRangeHandler handler)
                {
                    if (i != 0)
                    {
                        builder.AdditionalHandlers.RemoveAt(i);
                        builder.AdditionalHandlers.Insert(0, handler);
                    }

                    return;
                }
            }
        };
    }
}
