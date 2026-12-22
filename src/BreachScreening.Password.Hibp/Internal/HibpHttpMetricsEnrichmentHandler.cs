using System.Net.Http.Metrics;

namespace BreachScreening.Password.Hibp.Internal;

internal sealed class HibpHttpMetricsEnrichmentHandler : DelegatingHandler
{
    protected override Task<HttpResponseMessage> SendAsync(
        HttpRequestMessage request,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);

        // Register per attempt: HttpMetricsEnrichmentContext consumes callbacks when the
        // built-in metrics handler records the attempt, so retries need a fresh callback.
        HttpMetricsEnrichmentContext.AddCallback(
            request,
            static context => context.AddCustomTag(
                HibpPasswordScreeningDiagnostics.HttpClientNameTag,
                HibpPasswordScreeningServiceCollectionExtensions.HttpClientName));

        return base.SendAsync(request, cancellationToken);
    }
}
