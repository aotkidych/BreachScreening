using BreachScreening.Password.Internal;
using Microsoft.Extensions.DependencyInjection;

namespace BreachScreening.Password.Hibp.Tests.Internal;

[Collection("HibpMetrics")]
public sealed class PasswordScreeningMetricsTests
{
    [Fact]
    public void Constructor_PublishesExpectedMeterAndInstrument()
    {
        using var capture = new MetricsCapture(PasswordScreeningDiagnostics.MeterName);
        using var metrics = new PasswordScreeningMetrics();

        var instrument = Assert.Single(capture.PublishedInstruments);
        Assert.Equal(PasswordScreeningDiagnostics.MeterName, instrument.MeterName);
        Assert.Equal("password_screening.requests", instrument.Name);
        Assert.Equal("{request}", instrument.Unit);
    }

    [Theory]
    [InlineData(PasswordScreeningStatus.Breached, "breached")]
    [InlineData(PasswordScreeningStatus.NotBreached, "not_breached")]
    [InlineData(PasswordScreeningStatus.NotVerified, "not_verified")]
    public void Record_TagsFinalOutcome(PasswordScreeningStatus status, string expectedOutcome)
    {
        using var capture = new MetricsCapture(PasswordScreeningDiagnostics.MeterName);
        using var metrics = new PasswordScreeningMetrics();
        PasswordScreeningResult result = status switch
        {
            PasswordScreeningStatus.Breached => PasswordScreeningResult.Breached(1),
            PasswordScreeningStatus.NotBreached => PasswordScreeningResult.NotBreached,
            _ => PasswordScreeningResult.NotVerified(PasswordScreeningFailureReasons.Unavailable)
        };

        metrics.Record(result);

        var measurement = Assert.Single(
            capture.LongMeasurements,
            m => m.Name == "password_screening.requests");
        Assert.Equal(1, measurement.Value);
        Assert.Equal(expectedOutcome, measurement.Tags["outcome"]);
    }

    [Fact]
    public async Task CompositeService_RecordsShortCircuitedBlacklistOutcome_AndSkippedProviders()
    {
        using var capture = new MetricsCapture(PasswordScreeningDiagnostics.MeterName);
        using var metrics = new PasswordScreeningMetrics();
        var service = new CompositePasswordScreeningService(
            [
                new StubProvider(PasswordScreeningResult.Breached(1)),
                new StubProvider(PasswordScreeningResult.NotVerified(PasswordScreeningFailureReasons.Unavailable))
            ],
            metrics);

        PasswordScreeningResult result = await service.ScreenAsync(
            new PasswordScreeningContext("password"));

        Assert.Equal(PasswordScreeningStatus.Breached, result.Status);
        var measurement = Assert.Single(capture.LongMeasurements);
        Assert.Equal("password_screening.requests", measurement.Name);
        Assert.Equal(1, measurement.Value);
        Assert.Equal("breached", measurement.Tags["outcome"]);
    }

    [Fact]
    public async Task CompositeService_RecordsNotVerifiedOutcome_FromFirstNotVerifiedFallback()
    {
        using var capture = new MetricsCapture(PasswordScreeningDiagnostics.MeterName);
        using var metrics = new PasswordScreeningMetrics();
        var service = new CompositePasswordScreeningService(
            [
                new StubProvider(PasswordScreeningResult.NoDecision),
                new StubProvider(
                    PasswordScreeningResult.NotVerified(PasswordScreeningFailureReasons.Unavailable))
            ],
            metrics);

        PasswordScreeningResult result = await service.ScreenAsync(
            new PasswordScreeningContext("password"));

        Assert.Equal(PasswordScreeningStatus.NotVerified, result.Status);
        var measurement = Assert.Single(capture.LongMeasurements);
        Assert.Equal("password_screening.requests", measurement.Name);
        Assert.Equal(1, measurement.Value);
        Assert.Equal("not_verified", measurement.Tags["outcome"]);
    }

    [Fact]
    public async Task CompositeService_RecordsNotBreached_WhenAllProvidersReturnNoDecision()
    {
        using var capture = new MetricsCapture(PasswordScreeningDiagnostics.MeterName);
        using var metrics = new PasswordScreeningMetrics();
        var service = new CompositePasswordScreeningService(
            [
                new StubProvider(PasswordScreeningResult.NoDecision),
                new StubProvider(PasswordScreeningResult.NoDecision)
            ],
            metrics);

        PasswordScreeningResult result = await service.ScreenAsync(
            new PasswordScreeningContext("password"));

        Assert.Same(PasswordScreeningResult.NotBreached, result);
        var measurement = Assert.Single(capture.LongMeasurements);
        Assert.Equal("password_screening.requests", measurement.Name);
        Assert.Equal(1, measurement.Value);
        Assert.Equal("not_breached", measurement.Tags["outcome"]);
    }

    [Fact]
    public async Task AddPasswordScreening_RegistersMetricsUsedByResolvedComposite()
    {
        using var capture = new MetricsCapture(PasswordScreeningDiagnostics.MeterName);
        var services = new ServiceCollection();
        services.AddSingleton<IPasswordScreeningProvider>(
            new StubProvider(PasswordScreeningResult.NotBreached));
        services.AddPasswordScreening();

        await using ServiceProvider provider = services.BuildServiceProvider();
        IPasswordScreeningService service = provider.GetRequiredService<IPasswordScreeningService>();

        await service.ScreenAsync(new PasswordScreeningContext("password"));

        var measurement = Assert.Single(capture.LongMeasurements);
        Assert.Equal(1, measurement.Value);
        Assert.Equal("not_breached", measurement.Tags["outcome"]);
    }

    private sealed class StubProvider(PasswordScreeningResult result) : IPasswordScreeningProvider
    {
        public Task<PasswordScreeningResult> ScreenAsync(
            PasswordScreeningContext context,
            CancellationToken cancellationToken = default) =>
            Task.FromResult(result);
    }
}
