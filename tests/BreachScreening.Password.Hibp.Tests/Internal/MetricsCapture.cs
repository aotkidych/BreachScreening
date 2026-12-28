using System.Diagnostics.Metrics;
using BreachScreening.Password.Hibp.Internal;

namespace BreachScreening.Password.Hibp.Tests.Internal;

internal sealed class MetricsCapture : IDisposable
{
    private readonly MeterListener _listener = new();
    private readonly object _gate = new();

    public List<(string MeterName, string Name, string? Unit)> PublishedInstruments { get; } = [];

    public List<(string Name, long Value, IReadOnlyDictionary<string, object?> Tags)> LongMeasurements { get; } = [];

    public List<(string Name, double Value, IReadOnlyDictionary<string, object?> Tags)> DoubleMeasurements { get; } = [];

    public MetricsCapture(string meterName = HibpPasswordScreeningDiagnostics.MeterName)
    {
        _listener.InstrumentPublished = (instrument, listener) =>
        {
            if (instrument.Meter.Name == meterName)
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
            IReadOnlyDictionary<string, object?> tagDictionary = ToDictionary(tags);
            lock (_gate)
            {
                LongMeasurements.Add((instrument.Name, value, tagDictionary));
            }
        });

        _listener.SetMeasurementEventCallback<double>((instrument, value, tags, _) =>
        {
            IReadOnlyDictionary<string, object?> tagDictionary = ToDictionary(tags);
            lock (_gate)
            {
                DoubleMeasurements.Add((instrument.Name, value, tagDictionary));
            }
        });

        _listener.Start();
    }

    public void Dispose() => _listener.Dispose();

    private static IReadOnlyDictionary<string, object?> ToDictionary(
        ReadOnlySpan<KeyValuePair<string, object?>> tags)
    {
        var dictionary = new Dictionary<string, object?>(StringComparer.Ordinal);
        foreach (KeyValuePair<string, object?> tag in tags)
        {
            dictionary[tag.Key] = tag.Value;
        }

        return dictionary;
    }
}
