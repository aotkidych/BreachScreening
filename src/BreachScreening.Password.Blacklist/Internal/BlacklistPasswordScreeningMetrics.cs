using System.Diagnostics;
using System.Diagnostics.Metrics;

namespace BreachScreening.Password.Blacklist.Internal;

internal sealed class BlacklistPasswordScreeningMetrics : IDisposable
{
    private readonly Meter _meter;
    private readonly Counter<long> _requests;

    public BlacklistPasswordScreeningMetrics()
    {
        _meter = new Meter(
            BlacklistPasswordScreeningDiagnostics.MeterName,
            typeof(BlacklistPasswordScreeningMetrics).Assembly.GetName().Version?.ToString());

        _requests = _meter.CreateCounter<long>(
            "blacklist_password_screening.requests",
            unit: "{request}",
            description: "Number of blacklist password screening requests by outcome.");
    }

    public void Record(bool breached)
    {
        if (!_requests.Enabled)
        {
            return;
        }

        TagList tags = new()
        {
            { "outcome", breached ? "breached" : "no_decision" }
        };

        _requests.Add(1, tags);
    }

    public void Dispose() => _meter.Dispose();
}
