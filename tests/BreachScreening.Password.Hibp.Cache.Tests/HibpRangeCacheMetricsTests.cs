using BreachScreening.Password.Hibp.Cache.Internal;

namespace BreachScreening.Password.Hibp.Cache.Tests;

[Collection("HibpRangeCacheMetrics")]
public sealed class HibpRangeCacheMetricsTests
{
    [Fact]
    public void Constructor_PublishesExpectedMeterAndInstruments()
    {
        using var capture = new MetricsCapture();
        using var metrics = new HibpRangeCacheMetrics();

        Assert.Equal("BreachScreening.Password.Hibp.Cache", HibpRangeCacheDiagnostics.MeterName);
        Assert.Equal(2, capture.PublishedInstruments.Count);
        Assert.Contains(capture.PublishedInstruments, i =>
            i.MeterName == HibpRangeCacheDiagnostics.MeterName
            && i.Name == "hibp_range_cache.requests"
            && i.Unit == "{request}");
        Assert.Contains(capture.PublishedInstruments, i =>
            i.MeterName == HibpRangeCacheDiagnostics.MeterName
            && i.Name == "hibp_range_cache.bytes_saved"
            && i.Unit == "By");
    }

    [Fact]
    public void Record_Revalidated_RecordsOutcomeAndBytesSaved()
    {
        using var capture = new MetricsCapture();
        using var metrics = new HibpRangeCacheMetrics();

        metrics.Record(HibpRangeCacheOutcome.Revalidated, bytesSaved: 1234);

        var request = Assert.Single(
            capture.LongMeasurements,
            m => m.Name == "hibp_range_cache.requests");
        Assert.Equal(1, request.Value);
        Assert.Equal("revalidated", request.Tags["outcome"]);

        var bytesSaved = Assert.Single(
            capture.LongMeasurements,
            m => m.Name == "hibp_range_cache.bytes_saved");
        Assert.Equal(1234, bytesSaved.Value);
    }

    [Theory]
    [InlineData("Miss", "miss")]
    [InlineData("Refreshed", "refreshed")]
    [InlineData("NotCacheable", "not_cacheable")]
    [InlineData("Stale", "stale")]
    [InlineData("Bypass", "bypass")]
    public void Record_NonRevalidatedOutcome_RecordsOutcomeWithoutBytesSaved(
        string outcomeName,
        string expectedTag)
    {
        using var capture = new MetricsCapture();
        using var metrics = new HibpRangeCacheMetrics();

        metrics.Record(Enum.Parse<HibpRangeCacheOutcome>(outcomeName));

        var request = Assert.Single(
            capture.LongMeasurements,
            m => m.Name == "hibp_range_cache.requests");
        Assert.Equal(1, request.Value);
        Assert.Equal(expectedTag, request.Tags["outcome"]);
        Assert.DoesNotContain(
            capture.LongMeasurements,
            m => m.Name == "hibp_range_cache.bytes_saved");
    }

    [Fact]
    public void Record_RevalidatedWithZeroBytes_DoesNotRecordBytesSaved()
    {
        using var capture = new MetricsCapture();
        using var metrics = new HibpRangeCacheMetrics();

        metrics.Record(HibpRangeCacheOutcome.Revalidated, bytesSaved: 0);

        Assert.Single(capture.LongMeasurements, m => m.Name == "hibp_range_cache.requests");
        Assert.DoesNotContain(
            capture.LongMeasurements,
            m => m.Name == "hibp_range_cache.bytes_saved");
    }
}
