namespace BreachScreening.Password;

/// <summary>
/// Observability names for the composite password screening service.
/// </summary>
public static class PasswordScreeningDiagnostics
{
    /// <summary>
    /// Name of the <see cref="System.Diagnostics.Metrics.Meter"/> that emits composite
    /// password screening metrics. Subscribe to this meter in OpenTelemetry with
    /// <c>AddMeter(MeterName)</c>.
    /// </summary>
    public const string MeterName = "BreachScreening.Password";
}
