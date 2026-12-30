using System.Net;
using System.Text;
using BreachScreening.Password;
using BreachScreening.Password.Hibp;
using BreachScreening.Password.Hibp.Internal;
using BreachScreening.Password.Hibp.Internal.RateLimiting;
using BreachScreening.Password.Hibp.Tests.Internal;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace BreachScreening.Password.Hibp.Tests.Integration;

[Collection("HibpMetrics")]
public sealed class ObservabilityIntegrationTests
{
    private const string Password = "password";
    private const string Sha1Prefix = "5BAA6";
    private const string Sha1Suffix = "1E4C9B93F3F0682250B6CF8331B7EE68FD8";
    private const string NtlmSuffix = "7EAEE8FB117AD06BDD830B7586C";

    [Theory]
    [InlineData(HibpHashAlgorithm.Sha1, "sha1", Sha1Suffix)]
    [InlineData(HibpHashAlgorithm.Ntlm, "ntlm", NtlmSuffix)]
    public async Task ScreenAsync_Success_RecordsRequestsAndDurationWithAlgorithmTag(
        HibpHashAlgorithm algorithm,
        string expectedAlgorithm,
        string suffix)
    {
        using var capture = new MetricsCapture();
        var handler = new StubHttpMessageHandler((_, _) => OkAsync($"{suffix}:1"));
        await using ServiceProvider provider = CreateProvider(
            handler,
            options => options.HashAlgorithm = algorithm);
        var service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult result = await service.ScreenAsync(
            new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.Breached, result.Status);

        var request = Assert.Single(
            capture.LongMeasurements,
            measurement => measurement.Name == "hibp_password_screening.requests");
        Assert.Equal(1, request.Value);
        Assert.Equal(expectedAlgorithm, request.Tags["algorithm"]);
        Assert.Equal("breached", request.Tags["outcome"]);

        var duration = Assert.Single(
            capture.DoubleMeasurements,
            measurement => measurement.Name == "hibp_password_screening.duration");
        Assert.Equal(expectedAlgorithm, duration.Tags["algorithm"]);
        Assert.Equal("breached", duration.Tags["outcome"]);

        Assert.DoesNotContain(
            capture.LongMeasurements,
            measurement => measurement.Name == "hibp_password_screening.not_verified");
    }

    [Theory]
    [InlineData("unavailable")]
    [InlineData("timeout")]
    [InlineData("invalid_response")]
    public async Task ScreenAsync_NotVerifiedFailure_RecordsReasonTag(string expectedReason)
    {
        using var capture = new MetricsCapture();
        HttpMessageHandler handler = expectedReason switch
        {
            "unavailable" => new StubHttpMessageHandler((_, _) =>
                throw new HttpRequestException("HIBP unavailable")),
            "timeout" => new StubHttpMessageHandler(async (_, cancellationToken) =>
            {
                await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
                return Ok(string.Empty);
            }),
            _ => new StubHttpMessageHandler((_, _) => OkAsync("not a valid range"))
        };
        await using ServiceProvider provider = CreateProvider(
            handler,
            options =>
            {
                if (expectedReason == "timeout")
                {
                    options.Timeout = TimeSpan.FromMilliseconds(50);
                }
            });
        var service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult result = await service.ScreenAsync(
            new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.NotVerified, result.Status);
        Assert.Equal(expectedReason, result.FailureReason);

        var request = Assert.Single(
            capture.LongMeasurements,
            measurement => measurement.Name == "hibp_password_screening.requests");
        Assert.Equal(1, request.Value);
        Assert.Equal("sha1", request.Tags["algorithm"]);
        Assert.Equal("not_verified", request.Tags["outcome"]);

        var duration = Assert.Single(
            capture.DoubleMeasurements,
            measurement => measurement.Name == "hibp_password_screening.duration");
        Assert.Equal("sha1", duration.Tags["algorithm"]);
        Assert.Equal("not_verified", duration.Tags["outcome"]);

        var notVerified = Assert.Single(
            capture.LongMeasurements,
            measurement => measurement.Name == "hibp_password_screening.not_verified");
        Assert.Equal(1, notVerified.Value);
        Assert.Equal("sha1", notVerified.Tags["algorithm"]);
        Assert.Equal(expectedReason, notVerified.Tags["reason"]);
    }

    [Fact]
    public async Task ScreenAsync_RateLimited_RecordsRequestsDurationAndReasonTag()
    {
        using var capture = new MetricsCapture();
        var handler = new StubHttpMessageHandler((_, _) => OkAsync($"{Sha1Suffix}:1"));
        await using ServiceProvider provider = CreateProvider(handler, options =>
        {
            options.RateLimiting.TokenLimit = 1;
            options.RateLimiting.TokensPerPeriod = 1;
            options.RateLimiting.ReplenishmentPeriod = TimeSpan.FromMinutes(1);
            options.RateLimiting.QueueLimit = 0;
        });
        var service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult first = await service.ScreenAsync(
            new PasswordScreeningContext(Password));
        Assert.Equal(PasswordScreeningStatus.Breached, first.Status);
        capture.LongMeasurements.Clear();
        capture.DoubleMeasurements.Clear();

        PasswordScreeningResult second = await service.ScreenAsync(
            new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.NotVerified, second.Status);
        Assert.Equal(PasswordScreeningFailureReasons.RateLimited, second.FailureReason);
        Assert.Equal(1, handler.CallCount);

        var request = Assert.Single(
            capture.LongMeasurements,
            measurement => measurement.Name == "hibp_password_screening.requests");
        Assert.Equal(1, request.Value);
        Assert.Equal("sha1", request.Tags["algorithm"]);
        Assert.Equal("not_verified", request.Tags["outcome"]);

        var duration = Assert.Single(
            capture.DoubleMeasurements,
            measurement => measurement.Name == "hibp_password_screening.duration");
        Assert.Equal("sha1", duration.Tags["algorithm"]);
        Assert.Equal("not_verified", duration.Tags["outcome"]);

        var notVerified = Assert.Single(
            capture.LongMeasurements,
            measurement => measurement.Name == "hibp_password_screening.not_verified");
        Assert.Equal(1, notVerified.Value);
        Assert.Equal("sha1", notVerified.Tags["algorithm"]);
        Assert.Equal(PasswordScreeningFailureReasons.RateLimited, notVerified.Tags["reason"]);
    }

    [Fact]
    public async Task ScreenAsync_Success_LogsDebugCompletionWithoutPasswordOrHash()
    {
        var logger = new RecordingLogger<HibpPasswordScreeningService>();
        var handler = new StubHttpMessageHandler((_, _) => OkAsync($"{Sha1Suffix}:1"));
        await using ServiceProvider provider = CreateProvider(handler, logger: logger);
        var service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult result = await service.ScreenAsync(
            new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.Breached, result.Status);
        LogEntry entry = Assert.Single(logger.Entries);
        Assert.Equal(LogLevel.Debug, entry.Level);
        Assert.Equal(1009, entry.EventId.Id);
        Assert.Contains("Breached", entry.Message);
        Assert.Contains("Sha1", entry.Message);
        Assert.Null(entry.Exception);
        AssertNoSecret(entry.Message);
    }

    [Theory]
    [InlineData("unavailable", "HIBP screening request failed.", 1005)]
    [InlineData("timeout", "HIBP screening timed out after", 1003)]
    [InlineData("invalid_response", "HIBP returned an invalid response.", 1002)]
    public async Task ScreenAsync_Failures_LogWarningWithoutPasswordOrHash(
        string scenario,
        string expectedMessage,
        int expectedEventId)
    {
        var logger = new RecordingLogger<HibpPasswordScreeningService>();
        HttpMessageHandler handler = scenario switch
        {
            "unavailable" => new StubHttpMessageHandler((_, _) =>
                throw new HttpRequestException("HIBP unavailable")),
            "timeout" => new StubHttpMessageHandler(async (_, cancellationToken) =>
            {
                await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
                return Ok(string.Empty);
            }),
            _ => new StubHttpMessageHandler((_, _) => OkAsync("not a valid range"))
        };
        await using ServiceProvider provider = CreateProvider(
            handler,
            options =>
            {
                if (scenario == "timeout")
                {
                    options.Timeout = TimeSpan.FromMilliseconds(50);
                }
            },
            logger);
        var service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult result = await service.ScreenAsync(
            new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.NotVerified, result.Status);
        LogEntry warning = Assert.Single(logger.Entries, entry => entry.Level == LogLevel.Warning);
        Assert.Equal(expectedEventId, warning.EventId.Id);
        Assert.Contains(expectedMessage, warning.Message);
        AssertNoSecret(warning.Message);
        if (warning.Exception is not null)
        {
            AssertNoSecret(warning.Exception.Message);
        }
    }

    [Fact]
    public async Task ScreenAsync_HostExceptionPayload_IsLoggedVerbatimButMessageStaysRedacted()
    {
        var logger = new RecordingLogger<HibpPasswordScreeningService>();
        var handler = new StubHttpMessageHandler((request, _) =>
            throw new HttpRequestException($"custom failure for {request.RequestUri}"));
        await using ServiceProvider provider = CreateProvider(handler, logger: logger);
        var service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult result = await service.ScreenAsync(
            new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.NotVerified, result.Status);
        Assert.Equal(PasswordScreeningFailureReasons.Unavailable, result.FailureReason);
        LogEntry warning = Assert.Single(logger.Entries, entry => entry.Level == LogLevel.Warning);
        Assert.Equal(1005, warning.EventId.Id);
        Assert.Equal("HIBP screening request failed.", warning.Message);
        AssertNoSecret(warning.Message);
        Assert.IsType<HttpRequestException>(warning.Exception);
        Assert.Contains(Sha1Prefix, warning.Exception.Message);
        Assert.Contains("range/", warning.Exception.Message);
    }

    [Fact]
    public async Task ScreenAsync_RateLimited_LogsDebugWithoutPasswordOrHash()
    {
        var logger = new RecordingLogger<HibpRateLimitingHandler>();
        var handler = new StubHttpMessageHandler((_, _) => OkAsync($"{Sha1Suffix}:1"));
        await using ServiceProvider provider = CreateProvider(
            handler,
            options =>
            {
                options.RateLimiting.TokenLimit = 1;
                options.RateLimiting.TokensPerPeriod = 1;
                options.RateLimiting.ReplenishmentPeriod = TimeSpan.FromMinutes(1);
                options.RateLimiting.QueueLimit = 0;
            },
            rateLimitLogger: logger);
        var service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult first = await service.ScreenAsync(
            new PasswordScreeningContext(Password));
        PasswordScreeningResult second = await service.ScreenAsync(
            new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.Breached, first.Status);
        Assert.Equal(PasswordScreeningStatus.NotVerified, second.Status);
        Assert.Equal(PasswordScreeningFailureReasons.RateLimited, second.FailureReason);
        LogEntry debug = Assert.Single(logger.Entries, entry => entry.Level == LogLevel.Debug);
        Assert.Equal(1101, debug.EventId.Id);
        Assert.Equal("HIBP request was rejected by the outbound rate limiter.", debug.Message);
        Assert.Null(debug.Exception);
        AssertNoSecret(debug.Message);
    }

    private static void AssertNoSecret(string text)
    {
        Assert.DoesNotContain(Password, text);
        Assert.DoesNotContain(Sha1Prefix, text);
        Assert.DoesNotContain(Sha1Suffix, text);
        Assert.DoesNotContain(NtlmSuffix, text);
    }

    private static ServiceProvider CreateProvider(
        HttpMessageHandler handler,
        Action<HibpPasswordScreeningOptions>? configureOptions = null,
        ILogger<HibpPasswordScreeningService>? logger = null,
        ILogger<HibpRateLimitingHandler>? rateLimitLogger = null)
    {
        var services = new ServiceCollection();
        if (logger is not null)
        {
            services.AddSingleton(logger);
        }

        if (rateLimitLogger is not null)
        {
            services.AddSingleton(rateLimitLogger);
        }

        services
            .AddHibpPasswordScreening(options =>
            {
                options.BaseAddress = new Uri("https://api.pwnedpasswords.com/");
                options.UserAgent = "BreachScreening.Tests/1.0";
                configureOptions?.Invoke(options);
            })
            .ConfigurePrimaryHttpMessageHandler(() => handler);

        return services.BuildServiceProvider();
    }

    [Fact]
    public async Task ScreenAsync_WithLoggingEnabled_DoesNotLogRequestUriOrHashPrefix()
    {
        var logProvider = new CapturingLoggerProvider();
        var handler = new StubHttpMessageHandler((_, _) => OkAsync($"{Sha1Suffix}:1"));
        var services = new ServiceCollection();
        services.AddLogging(builder =>
        {
            builder.SetMinimumLevel(LogLevel.Trace);
            builder.AddProvider(logProvider);
        });
        services
            .AddHibpPasswordScreening(options =>
            {
                options.BaseAddress = new Uri("https://api.pwnedpasswords.com/");
                options.UserAgent = "BreachScreening.Tests/1.0";
            })
            .ConfigurePrimaryHttpMessageHandler(() => handler);

        await using ServiceProvider provider = services.BuildServiceProvider();
        var service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult result = await service.ScreenAsync(
            new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.Breached, result.Status);
        Assert.Contains(
            logProvider.Entries,
            entry => entry.Contains("HIBP screening completed", StringComparison.Ordinal));
        Assert.All(logProvider.Entries, entry => AssertNoSecret(entry));
        Assert.All(
            logProvider.Entries,
            entry => Assert.DoesNotContain(
                "range/",
                entry,
                StringComparison.OrdinalIgnoreCase));
    }

    private static Task<HttpResponseMessage> OkAsync(string body) => Task.FromResult(Ok(body));

    private static HttpResponseMessage Ok(string body) =>
        new(HttpStatusCode.OK)
        {
            Content = new StringContent(body, Encoding.UTF8)
        };

    private sealed class CapturingLoggerProvider : ILoggerProvider
    {
        private readonly object _gate = new();
        private readonly List<string> _entries = [];

        public IReadOnlyList<string> Entries
        {
            get
            {
                lock (_gate)
                {
                    return [.. _entries];
                }
            }
        }

        public ILogger CreateLogger(string categoryName) => new CapturingLogger(this, categoryName);

        public void Dispose()
        {
        }

        private void Add(string entry)
        {
            lock (_gate)
            {
                _entries.Add(entry);
            }
        }

        private sealed class CapturingLogger(
            CapturingLoggerProvider provider,
            string categoryName) : ILogger
        {
            public IDisposable? BeginScope<TState>(TState state)
                where TState : notnull
            {
                provider.Add($"{categoryName}|scope|{state}");
                return null;
            }

            public bool IsEnabled(LogLevel logLevel) => true;

            public void Log<TState>(
                LogLevel logLevel,
                EventId eventId,
                TState state,
                Exception? exception,
                Func<TState, Exception?, string> formatter)
            {
                provider.Add(
                    $"{categoryName}|{logLevel}|{formatter(state, exception)}|{exception}");
            }
        }
    }

    private sealed class StubHttpMessageHandler : HttpMessageHandler
    {
        private readonly Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> _send;
        private int _callCount;

        public StubHttpMessageHandler(
            Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> send)
        {
            _send = send;
        }

        public int CallCount => Volatile.Read(ref _callCount);

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _callCount);
            return _send(request, cancellationToken);
        }
    }
}
