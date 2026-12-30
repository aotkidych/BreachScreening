using System.Net;
using System.Net.Http.Headers;
using System.Text;
using BreachScreening.Password;
using BreachScreening.Password.Hibp;
using BreachScreening.Password.Hibp.Cache;
using BreachScreening.Password.Hibp.Cache.Internal;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace BreachScreening.Password.Hibp.Cache.Tests.Integration;

[Collection("HibpRangeCacheMetrics")]
public sealed class ObservabilityIntegrationTests
{
    private const string Password = "password";
    private const string Sha1Prefix = "5BAA6";
    private const string Sha1Suffix = "1E4C9B93F3F0682250B6CF8331B7EE68FD8";

    [Fact]
    public async Task ScreenAsync_ServingStaleResponse_LogsWarningWithoutPasswordOrHash()
    {
        var logger = new RecordingLogger<CachingHibpPrefixRangeHandler>();
        var handler = new StubHttpMessageHandler((index, _) => index == 0
            ? OkWithConditionalMetadata($"{Sha1Suffix}:3", "\"etag-v1\"")
            : throw new HttpRequestException("HIBP unavailable"));
        var services = new ServiceCollection();
        services.AddSingleton<ILogger<CachingHibpPrefixRangeHandler>>(logger);
        services
            .AddHibpPasswordScreening(options =>
            {
                options.BaseAddress = new Uri("https://api.pwnedpasswords.com/");
                options.UserAgent = "BreachScreening.Tests/1.0";
            })
            .ConfigurePrimaryHttpMessageHandler(() => handler);
        services.AddHibpRangeCache(options =>
        {
            options.Duration = TimeSpan.FromMilliseconds(50);
            options.FailSafeMaxDuration = TimeSpan.FromMinutes(1);
        });
        await using ServiceProvider provider = services.BuildServiceProvider();
        var service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult first = await service.ScreenAsync(
            new PasswordScreeningContext(Password));
        await Task.Delay(TimeSpan.FromMilliseconds(200));
        PasswordScreeningResult second = await service.ScreenAsync(
            new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.Breached, first.Status);
        Assert.Equal(PasswordScreeningStatus.Breached, second.Status);
        LogEntry warning = Assert.Single(logger.Entries, entry => entry.Level == LogLevel.Warning);
        Assert.Equal(2001, warning.EventId.Id);
        Assert.Equal(
            "HIBP range request failed; serving the stale cached response.",
            warning.Message);
        Assert.IsType<HttpRequestException>(warning.Exception);
        AssertNoSecret(warning.Message);
        AssertNoSecret(warning.Exception!.Message);
    }

    [Fact]
    public async Task ScreenAsync_HostExceptionPayloadOnStaleFallback_IsLoggedVerbatimButMessageStaysRedacted()
    {
        var logger = new RecordingLogger<CachingHibpPrefixRangeHandler>();
        var handler = new StubHttpMessageHandler((index, request) => index == 0
            ? OkWithConditionalMetadata($"{Sha1Suffix}:3", "\"etag-v1\"")
            : throw new HttpRequestException($"custom failure for {request.RequestUri}"));
        var services = new ServiceCollection();
        services.AddSingleton<ILogger<CachingHibpPrefixRangeHandler>>(logger);
        services
            .AddHibpPasswordScreening(options =>
            {
                options.BaseAddress = new Uri("https://api.pwnedpasswords.com/");
                options.UserAgent = "BreachScreening.Tests/1.0";
            })
            .ConfigurePrimaryHttpMessageHandler(() => handler);
        services.AddHibpRangeCache(options =>
        {
            options.Duration = TimeSpan.FromMilliseconds(50);
            options.FailSafeMaxDuration = TimeSpan.FromMinutes(1);
        });
        await using ServiceProvider provider = services.BuildServiceProvider();
        var service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult first = await service.ScreenAsync(
            new PasswordScreeningContext(Password));
        await Task.Delay(TimeSpan.FromMilliseconds(200));
        PasswordScreeningResult second = await service.ScreenAsync(
            new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.Breached, first.Status);
        Assert.Equal(PasswordScreeningStatus.Breached, second.Status);
        LogEntry warning = Assert.Single(logger.Entries, entry => entry.Level == LogLevel.Warning);
        Assert.Equal(2001, warning.EventId.Id);
        Assert.Equal(
            "HIBP range request failed; serving the stale cached response.",
            warning.Message);
        AssertNoSecret(warning.Message);
        Assert.IsType<HttpRequestException>(warning.Exception);
        Assert.Contains(Sha1Prefix, warning.Exception.Message);
    }

    private static void AssertNoSecret(string text)
    {
        Assert.DoesNotContain(Password, text);
        Assert.DoesNotContain(Sha1Prefix, text);
        Assert.DoesNotContain(Sha1Suffix, text);
    }

    private static HttpResponseMessage OkWithConditionalMetadata(string body, string etag)
    {
        var response = new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent(body, Encoding.UTF8)
        };
        response.Headers.ETag = new EntityTagHeaderValue(etag);
        return response;
    }

    private sealed class RecordingLogger<T> : ILogger<T>
    {
        public List<LogEntry> Entries { get; } = [];

        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(
            LogLevel logLevel,
            EventId eventId,
            TState state,
            Exception? exception,
            Func<TState, Exception?, string> formatter) =>
            Entries.Add(new LogEntry(logLevel, eventId, formatter(state, exception), exception));
    }

    private sealed record LogEntry(
        LogLevel Level,
        EventId EventId,
        string Message,
        Exception? Exception);

    private sealed class StubHttpMessageHandler : HttpMessageHandler
    {
        private readonly Func<int, HttpRequestMessage, HttpResponseMessage> _respond;

        public StubHttpMessageHandler(Func<int, HttpRequestMessage, HttpResponseMessage> respond)
        {
            _respond = respond;
        }

        public int CallCount { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            int index = CallCount;
            CallCount++;
            return Task.FromResult(_respond(index, request));
        }
    }
}
