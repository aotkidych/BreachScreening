using BreachScreening.Password.Blacklist.Internal;
using Microsoft.Extensions.DependencyInjection;

namespace BreachScreening.Password.Blacklist.Tests;

[Collection("BlacklistMetrics")]
public sealed class BlacklistPasswordScreeningMetricsTests
{
    private const string SafePassword = "BreachScreening-Safe-Not-In-Top-1000-2026!";

    [Fact]
    public void Constructor_PublishesExpectedMeterAndInstrument()
    {
        using var capture = new MetricsCapture(BlacklistPasswordScreeningDiagnostics.MeterName);
        using var metrics = new BlacklistPasswordScreeningMetrics();

        var instrument = Assert.Single(capture.PublishedInstruments);
        Assert.Equal(BlacklistPasswordScreeningDiagnostics.MeterName, instrument.MeterName);
        Assert.Equal("blacklist_password_screening.requests", instrument.Name);
        Assert.Equal("{request}", instrument.Unit);
    }

    [Theory]
    [InlineData(true, "breached")]
    [InlineData(false, "no_decision")]
    public void Record_TagsOutcome(bool breached, string expectedOutcome)
    {
        using var capture = new MetricsCapture(BlacklistPasswordScreeningDiagnostics.MeterName);
        using var metrics = new BlacklistPasswordScreeningMetrics();

        metrics.Record(breached);

        var measurement = Assert.Single(
            capture.LongMeasurements,
            m => m.Name == "blacklist_password_screening.requests");
        Assert.Equal(1, measurement.Value);
        Assert.Equal(expectedOutcome, measurement.Tags["outcome"]);
    }

    [Fact]
    public async Task AddBlacklistPasswordScreening_RecordsMatchedAndMissedOutcomes()
    {
        using var capture = new MetricsCapture(BlacklistPasswordScreeningDiagnostics.MeterName);
        var services = new ServiceCollection();
        services.AddBlacklistPasswordScreening();

        await using ServiceProvider provider = services.BuildServiceProvider();
        IPasswordScreeningService service = provider.GetRequiredService<IPasswordScreeningService>();

        await service.ScreenAsync(new PasswordScreeningContext("password"));
        await service.ScreenAsync(new PasswordScreeningContext(SafePassword));

        var measurements = capture.LongMeasurements
            .Where(static m => m.Name == "blacklist_password_screening.requests")
            .ToList();
        Assert.Equal(2, measurements.Count);
        Assert.Equal(1, measurements.Count(m => Equals(m.Tags["outcome"], "breached")));
        Assert.Equal(1, measurements.Count(m => Equals(m.Tags["outcome"], "no_decision")));
    }
}
