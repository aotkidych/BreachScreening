using System.Diagnostics;
using System.Diagnostics.Metrics;

namespace BreachScreening.Password.Hibp.Internal;

internal sealed class HibpPasswordScreeningMetrics : IDisposable
{
    private readonly Meter _meter;
    private readonly Counter<long> _requests;
    private readonly Histogram<double> _duration;
    private readonly Counter<long> _notVerified;

    public HibpPasswordScreeningMetrics()
    {
        _meter = new Meter(
            HibpPasswordScreeningDiagnostics.MeterName,
            typeof(HibpPasswordScreeningMetrics).Assembly.GetName().Version?.ToString());

        _requests = _meter.CreateCounter<long>(
            "hibp_password_screening.requests",
            unit: "{request}",
            description: "Number of password screening requests by hash algorithm and outcome.");

        _duration = _meter.CreateHistogram<double>(
            "hibp_password_screening.duration",
            unit: "s",
            description: "Duration of password screening requests by hash algorithm and outcome.");

        _notVerified = _meter.CreateCounter<long>(
            "hibp_password_screening.not_verified",
            unit: "{request}",
            description: "Number of password screening requests that could not be verified, by reason.");
    }

    public void Record(
        PasswordScreeningResult result,
        HibpHashAlgorithm algorithm,
        TimeSpan elapsed)
    {
        bool recordRequests = _requests.Enabled;
        bool recordDuration = _duration.Enabled;
        string algorithmTag = algorithm == HibpHashAlgorithm.Ntlm ? "ntlm" : "sha1";

        if (recordRequests || recordDuration)
        {
            string outcome = result.Status switch
            {
                PasswordScreeningStatus.Breached => "breached",
                PasswordScreeningStatus.NotBreached => "not_breached",
                _ => "not_verified"
            };

            TagList tags = new()
            {
                { "algorithm", algorithmTag },
                { "outcome", outcome }
            };

            if (recordRequests)
            {
                _requests.Add(1, tags);
            }

            if (recordDuration)
            {
                _duration.Record(elapsed.TotalSeconds, tags);
            }
        }

        if (result.Status == PasswordScreeningStatus.NotVerified && _notVerified.Enabled)
        {
            TagList failureTags = new()
            {
                { "algorithm", algorithmTag },
                { "reason", GetReasonTag(result.FailureReason) }
            };

            _notVerified.Add(1, failureTags);
        }
    }

    public void Dispose() => _meter.Dispose();

    private static string GetReasonTag(string? failureReason) => failureReason switch
    {
        null => "unknown",
        PasswordScreeningFailureReasons.Timeout => PasswordScreeningFailureReasons.Timeout,
        PasswordScreeningFailureReasons.Unavailable => PasswordScreeningFailureReasons.Unavailable,
        PasswordScreeningFailureReasons.InvalidResponse => PasswordScreeningFailureReasons.InvalidResponse,
        PasswordScreeningFailureReasons.RateLimited => PasswordScreeningFailureReasons.RateLimited,
        _ => "other"
    };
}
