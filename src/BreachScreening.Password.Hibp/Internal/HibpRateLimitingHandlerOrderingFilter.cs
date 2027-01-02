using Microsoft.Extensions.Http;

namespace BreachScreening.Password.Hibp.Internal;

/// <summary>
/// Orders the outbound rate-limiting handler inside host resilience/retry handlers so every
/// outbound attempt (including retries) consumes a token, regardless of registration order.
/// </summary>
internal sealed class HibpRateLimitingHandlerOrderingFilter : IHttpMessageHandlerBuilderFilter
{
    public Action<HttpMessageHandlerBuilder> Configure(Action<HttpMessageHandlerBuilder> next)
    {
        ArgumentNullException.ThrowIfNull(next);

        return builder =>
        {
            // Run all normal handler configuration first so host resilience/retry handlers
            // registered before or after AddHibpPasswordScreening are already in the list.
            next(builder);

            // Only reorder the library's named HIBP client (the default client and host
            // clients with other names are untouched).
            if (!string.Equals(
                    builder.Name,
                    HibpPasswordScreeningServiceCollectionExtensions.HttpClientName,
                    StringComparison.Ordinal))
            {
                return;
            }

            MoveRateLimitingHandlerToEnd(builder.AdditionalHandlers);
        };
    }

    /// <summary>
    /// Moves the HIBP rate-limiting handler to the end of the additional handlers list,
    /// making it innermost so every outbound attempt (including retries) consumes a token.
    /// </summary>
    private static void MoveRateLimitingHandlerToEnd(IList<DelegatingHandler> handlers)
    {
        // AdditionalHandlers index 0 is outermost and the last index is innermost.
        for (int index = 0; index < handlers.Count; index++)
        {
            if (handlers[index] is RateLimiting.HibpRateLimitingHandler handler)
            {
                int lastIndex = handlers.Count - 1;
                if (index != lastIndex)
                {
                    // Preserve the existing handler instance and relative order of all
                    // other handlers while making the rate limiter innermost.
                    handlers.RemoveAt(index);
                    handlers.Add(handler);
                }

                // Only one HIBP rate-limiting handler is registered per named client.
                return;
            }
        }
    }
}
