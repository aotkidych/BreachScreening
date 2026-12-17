namespace BreachScreening.Password.Hibp.Cache;

/// <summary>
/// Observability names for the HIBP range cache.
/// </summary>
public static class HibpRangeCacheDiagnostics
{
    /// <summary>
    /// Name of the <see cref="System.Diagnostics.Metrics.Meter"/> that emits HIBP range cache metrics.
    /// Subscribe to this meter in OpenTelemetry with <c>AddMeter(MeterName)</c>.
    /// </summary>
    public const string MeterName = "BreachScreening.Password.Hibp.Cache";
}
