using System.Net.Http.Metrics;

namespace BreachScreening.Password.Hibp.Internal;

/// <summary>
/// Adds the HIBP client-name tag to each outbound HTTP attempt's duration metric.
/// </summary>
internal sealed class HibpHttpMetricsEnrichmentHandler : DelegatingHandler
{
    protected override Task<HttpResponseMessage> SendAsync(
        HttpRequestMessage request,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);

        // One callback per attempt: HttpMetricsEnrichmentContext consumes it when recording.
        HttpMetricsEnrichmentContext.AddCallback(
            request,
            static context => context.AddCustomTag(
                HibpPasswordScreeningDiagnostics.HttpClientNameTag,
                HibpPasswordScreeningServiceCollectionExtensions.HttpClientName));

        return base.SendAsync(request, cancellationToken);
    }
}
