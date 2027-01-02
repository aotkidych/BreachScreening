using System.Diagnostics;
using System.Diagnostics.Metrics;

namespace BreachScreening.Password.Hibp.Cache.Internal;

internal sealed class HibpRangeCacheMetrics : IDisposable
{
    private readonly Meter _meter;
    private readonly Counter<long> _requests;
    private readonly Counter<long> _bytesSaved;

    public HibpRangeCacheMetrics()
    {
        _meter = new Meter(
            HibpRangeCacheDiagnostics.MeterName,
            typeof(HibpRangeCacheMetrics).Assembly.GetName().Version?.ToString());

        _requests = _meter.CreateCounter<long>(
            "hibp_range_cache.requests",
            unit: "{request}",
            description: "Number of HIBP range cache outcomes by result.");

        _bytesSaved = _meter.CreateCounter<long>(
            "hibp_range_cache.bytes_saved",
            unit: "By",
            description: "Number of HIBP range response body bytes served from the cache instead of downloaded.");
    }

    public void Record(HibpRangeCacheOutcome outcome, long bytesSaved = 0)
    {
        if (_requests.Enabled)
        {
            TagList tags = new()
            {
                { "outcome", GetOutcomeTag(outcome) }
            };

            _requests.Add(1, tags);
        }

        if (bytesSaved > 0 && _bytesSaved.Enabled)
        {
            _bytesSaved.Add(bytesSaved);
        }
    }

    public void Dispose() => _meter.Dispose();

    private static string GetOutcomeTag(HibpRangeCacheOutcome outcome) => outcome switch
    {
        HibpRangeCacheOutcome.Miss => "miss",
        HibpRangeCacheOutcome.Hit => "hit",
        HibpRangeCacheOutcome.Revalidated => "revalidated",
        HibpRangeCacheOutcome.Refreshed => "refreshed",
        HibpRangeCacheOutcome.Stale => "stale",
        _ => "bypass"
    };
}
