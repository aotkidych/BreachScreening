namespace BreachScreening.Password.Blacklist;

/// <summary>
/// Observability names for the local common-password blacklist provider.
/// </summary>
public static class BlacklistPasswordScreeningDiagnostics
{
    /// <summary>
    /// Name of the <see cref="System.Diagnostics.Metrics.Meter"/> that emits blacklist provider
    /// metrics. Subscribe to this meter in OpenTelemetry with <c>AddMeter(MeterName)</c>.
    /// </summary>
    public const string MeterName = "BreachScreening.Password.Blacklist";
}
