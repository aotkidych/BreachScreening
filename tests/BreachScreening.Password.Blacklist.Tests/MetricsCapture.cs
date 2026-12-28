using System.Diagnostics.Metrics;

namespace BreachScreening.Password.Blacklist.Tests;

internal sealed class MetricsCapture : IDisposable
{
    private readonly MeterListener _listener = new();
    private readonly object _gate = new();

    public List<(string MeterName, string Name, string? Unit)> PublishedInstruments { get; } = [];

    public List<(string Name, long Value, IReadOnlyDictionary<string, object?> Tags)> LongMeasurements { get; } = [];

    public MetricsCapture(params string[] meterNames)
    {
        HashSet<string> enabledMeters = new(meterNames, StringComparer.Ordinal);

        _listener.InstrumentPublished = (instrument, listener) =>
        {
            if (enabledMeters.Contains(instrument.Meter.Name))
            {
                lock (_gate)
                {
                    PublishedInstruments.Add((instrument.Meter.Name, instrument.Name, instrument.Unit));
                }

                listener.EnableMeasurementEvents(instrument);
            }
        };

        _listener.SetMeasurementEventCallback<long>((instrument, value, tags, _) =>
        {
            var tagDictionary = new Dictionary<string, object?>(StringComparer.Ordinal);
            foreach (KeyValuePair<string, object?> tag in tags)
            {
                tagDictionary[tag.Key] = tag.Value;
            }

            lock (_gate)
            {
                LongMeasurements.Add((instrument.Name, value, tagDictionary));
            }
        });

        _listener.Start();
    }

    public void Dispose() => _listener.Dispose();
}
