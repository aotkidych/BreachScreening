namespace BreachScreening.Password.Hibp;

/// <summary>
/// Observability names for the HIBP password screening provider.
/// </summary>
public static class HibpPasswordScreeningDiagnostics
{
    /// <summary>
    /// Name of the <see cref="System.Diagnostics.Metrics.Meter"/> that emits password screening metrics.
    /// Subscribe to this meter in OpenTelemetry with <c>AddMeter(MeterName)</c>.
    /// </summary>
    public const string MeterName = "BreachScreening.Password.Hibp";

    /// <summary>
    /// Tag added to <c>http.client.request.duration</c> measurements for HTTP requests made by the HIBP provider.
    /// Its value is <see cref="HibpPasswordScreeningServiceCollectionExtensions.HttpClientName"/>.
    /// </summary>
    public const string HttpClientNameTag = "http.client.name";
}
