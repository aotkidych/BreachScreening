using BreachScreening.Password;
using BreachScreening.Password.Hibp.Internal;

namespace BreachScreening.Password.Hibp.Tests.Internal;

[Collection("HibpMetrics")]
public sealed class HibpPasswordScreeningMetricsTests
{
    [Fact]
    public void Constructor_PublishesExpectedMeterAndInstruments()
    {
        using var capture = new MetricsCapture();
        using var metrics = new HibpPasswordScreeningMetrics();

        Assert.Equal(3, capture.PublishedInstruments.Count);
        Assert.Contains(capture.PublishedInstruments, i =>
            i.MeterName == HibpPasswordScreeningDiagnostics.MeterName
            && i.Name == "hibp_password_screening.requests"
            && i.Unit == "{request}");
        Assert.Contains(capture.PublishedInstruments, i =>
            i.MeterName == HibpPasswordScreeningDiagnostics.MeterName
            && i.Name == "hibp_password_screening.duration"
            && i.Unit == "s");
        Assert.Contains(capture.PublishedInstruments, i =>
            i.MeterName == HibpPasswordScreeningDiagnostics.MeterName
            && i.Name == "hibp_password_screening.not_verified"
            && i.Unit == "{request}");
    }

    [Fact]
    public void Record_Breached_RecordsRequestAndDurationWithoutNotVerifiedCounter()
    {
        using var capture = new MetricsCapture();
        using var metrics = new HibpPasswordScreeningMetrics();

        metrics.Record(
            PasswordScreeningResult.Breached(42),
            HibpHashAlgorithm.Sha1,
            TimeSpan.FromSeconds(1.5));

        var request = Assert.Single(
            capture.LongMeasurements,
            m => m.Name == "hibp_password_screening.requests");
        Assert.Equal(1, request.Value);
        Assert.Equal("sha1", request.Tags["algorithm"]);
        Assert.Equal("breached", request.Tags["outcome"]);

        var duration = Assert.Single(
            capture.DoubleMeasurements,
            m => m.Name == "hibp_password_screening.duration");
        Assert.Equal(1.5, duration.Value);
        Assert.Equal("sha1", duration.Tags["algorithm"]);
        Assert.Equal("breached", duration.Tags["outcome"]);

        Assert.DoesNotContain(
            capture.LongMeasurements,
            m => m.Name == "hibp_password_screening.not_verified");
    }

    [Fact]
    public void Record_NotBreached_UsesNtlmAlgorithmAndNotBreachedOutcome()
    {
        using var capture = new MetricsCapture();
        using var metrics = new HibpPasswordScreeningMetrics();

        metrics.Record(
            PasswordScreeningResult.NotBreached,
            HibpHashAlgorithm.Ntlm,
            TimeSpan.FromMilliseconds(250));

        var request = Assert.Single(
            capture.LongMeasurements,
            m => m.Name == "hibp_password_screening.requests");
        Assert.Equal(1, request.Value);
        Assert.Equal("ntlm", request.Tags["algorithm"]);
        Assert.Equal("not_breached", request.Tags["outcome"]);

        var duration = Assert.Single(
            capture.DoubleMeasurements,
            m => m.Name == "hibp_password_screening.duration");
        Assert.Equal(0.25, duration.Value);
        Assert.Equal("ntlm", duration.Tags["algorithm"]);
        Assert.Equal("not_breached", duration.Tags["outcome"]);

        Assert.DoesNotContain(
            capture.LongMeasurements,
            m => m.Name == "hibp_password_screening.not_verified");
    }

    [Theory]
    [InlineData(PasswordScreeningFailureReasons.Timeout)]
    [InlineData(PasswordScreeningFailureReasons.Unavailable)]
    [InlineData(PasswordScreeningFailureReasons.InvalidResponse)]
    [InlineData(PasswordScreeningFailureReasons.RateLimited)]
    public void Record_NotVerified_RecordsFailureReasonTag(string reason)
    {
        using var capture = new MetricsCapture();
        using var metrics = new HibpPasswordScreeningMetrics();

        metrics.Record(
            PasswordScreeningResult.NotVerified(reason),
            HibpHashAlgorithm.Ntlm,
            TimeSpan.FromMilliseconds(500));

        var request = Assert.Single(
            capture.LongMeasurements,
            m => m.Name == "hibp_password_screening.requests");
        Assert.Equal(1, request.Value);
        Assert.Equal("ntlm", request.Tags["algorithm"]);
        Assert.Equal("not_verified", request.Tags["outcome"]);

        var duration = Assert.Single(
            capture.DoubleMeasurements,
            m => m.Name == "hibp_password_screening.duration");
        Assert.Equal(0.5, duration.Value);
        Assert.Equal("ntlm", duration.Tags["algorithm"]);
        Assert.Equal("not_verified", duration.Tags["outcome"]);

        var notVerified = Assert.Single(
            capture.LongMeasurements,
            m => m.Name == "hibp_password_screening.not_verified");
        Assert.Equal(1, notVerified.Value);
        Assert.Equal("ntlm", notVerified.Tags["algorithm"]);
        Assert.Equal(reason, notVerified.Tags["reason"]);
    }

    [Fact]
    public void Record_NotVerified_RecordsOtherReasonTag_ForUnrecognizedFailureReason()
    {
        using var capture = new MetricsCapture();
        using var metrics = new HibpPasswordScreeningMetrics();

        metrics.Record(
            PasswordScreeningResult.NotVerified("dynamic: connection to host-42 reset"),
            HibpHashAlgorithm.Sha1,
            TimeSpan.FromMilliseconds(100));

        var notVerified = Assert.Single(
            capture.LongMeasurements,
            m => m.Name == "hibp_password_screening.not_verified");
        Assert.Equal("sha1", notVerified.Tags["algorithm"]);
        Assert.Equal("other", notVerified.Tags["reason"]);
    }

    [Fact]
    public void Record_MultipleCalls_RecordsEachCall()
    {
        using var capture = new MetricsCapture();
        using var metrics = new HibpPasswordScreeningMetrics();

        metrics.Record(PasswordScreeningResult.NotBreached, HibpHashAlgorithm.Sha1, TimeSpan.FromMilliseconds(100));
        metrics.Record(PasswordScreeningResult.Breached(2), HibpHashAlgorithm.Sha1, TimeSpan.FromMilliseconds(200));
        metrics.Record(
            PasswordScreeningResult.NotVerified(PasswordScreeningFailureReasons.Timeout),
            HibpHashAlgorithm.Ntlm,
            TimeSpan.FromMilliseconds(300));

        Assert.Equal(
            3,
            capture.LongMeasurements.Count(m => m.Name == "hibp_password_screening.requests"));
        Assert.Equal(
            3,
            capture.DoubleMeasurements.Count(m => m.Name == "hibp_password_screening.duration"));

        var notVerified = Assert.Single(
            capture.LongMeasurements,
            m => m.Name == "hibp_password_screening.not_verified");
        Assert.Equal("ntlm", notVerified.Tags["algorithm"]);
        Assert.Equal(PasswordScreeningFailureReasons.Timeout, notVerified.Tags["reason"]);
    }
}
