using System.Net;
using System.Text;
using BreachScreening.Password.Hibp;
using Microsoft.Extensions.DependencyInjection;

namespace BreachScreening.Password.Blacklist.Tests.Integration;

[Collection("BlacklistMetrics")]
public sealed class BlacklistMetricsIntegrationTests
{
    private const string BlockedPassword = "password";
    private const string SafePassword = "BreachScreening-Safe-Not-In-Top-1000-2026!";
    private const string SafeSha1Suffix = "01874E70543181FCC7549A11F5E531A38E8";

    [Fact]
    public async Task ScreenAsync_BlacklistHit_RecordsCompositeAndBlacklistBreachedMetrics_WithoutCallingHibp()
    {
        using var capture = new MetricsCapture(
            PasswordScreeningDiagnostics.MeterName,
            BlacklistPasswordScreeningDiagnostics.MeterName,
            HibpPasswordScreeningDiagnostics.MeterName);
        var handler = new StubHttpMessageHandler(() => Ok($"{SafeSha1Suffix}:7"));
        await using ServiceProvider provider = CreateProvider(handler);
        IPasswordScreeningService service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult result = await service.ScreenAsync(
            new PasswordScreeningContext(BlockedPassword));

        Assert.Equal(PasswordScreeningStatus.Breached, result.Status);
        Assert.Equal(0, handler.CallCount);

        var composite = Assert.Single(
            capture.LongMeasurements,
            m => m.Name == "password_screening.requests");
        Assert.Equal(1, composite.Value);
        Assert.Equal("breached", composite.Tags["outcome"]);

        var blacklist = Assert.Single(
            capture.LongMeasurements,
            m => m.Name == "blacklist_password_screening.requests");
        Assert.Equal(1, blacklist.Value);
        Assert.Equal("breached", blacklist.Tags["outcome"]);

        Assert.DoesNotContain(
            capture.LongMeasurements,
            m => m.Name == "hibp_password_screening.requests");
    }

    [Fact]
    public async Task ScreenAsync_BlacklistMissThenHibpBreach_RecordsCompositeBlacklistAndHibpMetrics()
    {
        using var capture = new MetricsCapture(
            PasswordScreeningDiagnostics.MeterName,
            BlacklistPasswordScreeningDiagnostics.MeterName,
            HibpPasswordScreeningDiagnostics.MeterName);
        var handler = new StubHttpMessageHandler(() => Ok($"{SafeSha1Suffix}:7"));
        await using ServiceProvider provider = CreateProvider(handler);
        IPasswordScreeningService service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult result = await service.ScreenAsync(
            new PasswordScreeningContext(SafePassword));

        Assert.Equal(PasswordScreeningStatus.Breached, result.Status);
        Assert.Equal(7, result.Occurrences);
        Assert.Equal(1, handler.CallCount);

        var composite = Assert.Single(
            capture.LongMeasurements,
            m => m.Name == "password_screening.requests");
        Assert.Equal(1, composite.Value);
        Assert.Equal("breached", composite.Tags["outcome"]);

        var blacklist = Assert.Single(
            capture.LongMeasurements,
            m => m.Name == "blacklist_password_screening.requests");
        Assert.Equal(1, blacklist.Value);
        Assert.Equal("no_decision", blacklist.Tags["outcome"]);

        var hibp = Assert.Single(
            capture.LongMeasurements,
            m => m.Name == "hibp_password_screening.requests");
        Assert.Equal(1, hibp.Value);
        Assert.Equal("sha1", hibp.Tags["algorithm"]);
        Assert.Equal("breached", hibp.Tags["outcome"]);
    }

    private static ServiceProvider CreateProvider(HttpMessageHandler handler)
    {
        var services = new ServiceCollection();
        services.AddBlacklistPasswordScreening();
        services
            .AddHibpPasswordScreening(options =>
            {
                options.BaseAddress = new Uri("https://api.pwnedpasswords.com/");
                options.UserAgent = "BreachScreening.Tests/1.0";
            })
            .ConfigurePrimaryHttpMessageHandler(() => handler);

        return services.BuildServiceProvider();
    }

    private static HttpResponseMessage Ok(string body) =>
        new(HttpStatusCode.OK)
        {
            Content = new StringContent(body, Encoding.UTF8)
        };

    private sealed class StubHttpMessageHandler(
        Func<HttpResponseMessage> respond) : HttpMessageHandler
    {
        public int CallCount { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            CallCount++;
            return Task.FromResult(respond());
        }
    }
}
