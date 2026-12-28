using System.Diagnostics;
using System.Diagnostics.Metrics;

namespace BreachScreening.Password.Internal;

internal sealed class PasswordScreeningMetrics : IDisposable
{
    private readonly Meter _meter;
    private readonly Counter<long> _requests;

    public PasswordScreeningMetrics()
    {
        _meter = new Meter(
            PasswordScreeningDiagnostics.MeterName,
            typeof(PasswordScreeningMetrics).Assembly.GetName().Version?.ToString());

        _requests = _meter.CreateCounter<long>(
            "password_screening.requests",
            unit: "{request}",
            description: "Number of password screening requests by final outcome.");
    }

    public void Record(PasswordScreeningResult result)
    {
        if (!_requests.Enabled)
        {
            return;
        }

        string outcome = result.Status switch
        {
            PasswordScreeningStatus.Breached => "breached",
            PasswordScreeningStatus.NotBreached => "not_breached",
            PasswordScreeningStatus.NotVerified => "not_verified",
            _ => "unknown"
        };

        TagList tags = new()
        {
            { "outcome", outcome }
        };

        _requests.Add(1, tags);
    }

    public void Dispose() => _meter.Dispose();
}
