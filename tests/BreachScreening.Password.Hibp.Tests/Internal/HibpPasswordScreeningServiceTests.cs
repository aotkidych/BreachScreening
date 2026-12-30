using System.Net;
using System.Text;
using BreachScreening.Password;
using BreachScreening.Password.Hibp;
using BreachScreening.Password.Hibp.Internal;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace BreachScreening.Password.Hibp.Tests.Internal;

[Collection("HibpMetrics")]
public sealed class HibpPasswordScreeningServiceTests
{
    private const string Password = "password";
    private const string Sha1Prefix = "5BAA6";
    private const string Sha1Suffix = "1E4C9B93F3F0682250B6CF8331B7EE68FD8";
    private const string Sha1Prefix4 = "5BAA";
    private const string Sha1SuffixAfter4 = "61E4C9B93F3F0682250B6CF8331B7EE68FD8";
    private const string NtlmPrefix = "8846F";
    private const string NtlmSuffix = "7EAEE8FB117AD06BDD830B7586C";

    [Fact]
    public async Task ScreenAsync_Sha1_ReturnsBreachedAndSendsExpectedRequest()
    {
        var (result, handler) = await ScreenAsync(
            respond: (_, _) => Task.FromResult(Ok($"{Sha1Suffix}:3\r\n")));

        Assert.Equal(PasswordScreeningStatus.Breached, result.Status);
        Assert.True(result.IsBreached);
        Assert.Equal(3, result.Occurrences);
        Assert.Null(result.FailureReason);

        Assert.Equal(1, handler.CallCount);
        Assert.Equal(HttpMethod.Get, handler.Method);
        Assert.Equal(
            $"https://api.pwnedpasswords.com/range/{Sha1Prefix}",
            handler.RequestUri!.AbsoluteUri);
        Assert.Equal("BreachScreening.Tests/1.0", handler.UserAgent);
        Assert.Equal("true", handler.AddPadding);
    }

    [Fact]
    public async Task ScreenAsync_ReturnsNotBreached_WhenValidEntriesDoNotMatchSuffix()
    {
        string otherSuffix = new('0', Sha1Suffix.Length);

        var (result, _) = await ScreenAsync(
            respond: (_, _) => Task.FromResult(Ok($"{otherSuffix}:1\r\n")));

        Assert.Equal(PasswordScreeningStatus.NotBreached, result.Status);
        Assert.False(result.IsBreached);
        Assert.Equal(0, result.Occurrences);
        Assert.Null(result.FailureReason);
    }

    [Fact]
    public async Task ScreenAsync_ReturnsNotVerifiedInvalidResponse_WhenBodyHasNoValidEntries()
    {
        var (result, _) = await ScreenAsync(
            respond: (_, _) => Task.FromResult(Ok("not a hash range")));

        Assert.Equal(PasswordScreeningStatus.NotVerified, result.Status);
        Assert.Equal(0, result.Occurrences);
        Assert.Equal(PasswordScreeningFailureReasons.InvalidResponse, result.FailureReason);
    }

    [Fact]
    public async Task ScreenAsync_Ntlm_UsesNtlmHashAndModeQuery()
    {
        var (result, handler) = await ScreenAsync(
            respond: (_, _) => Task.FromResult(Ok($"{NtlmSuffix}:9")),
            options: CreateOptions(hashAlgorithm: HibpHashAlgorithm.Ntlm));

        Assert.Equal(PasswordScreeningStatus.Breached, result.Status);
        Assert.Equal(9, result.Occurrences);
        Assert.Equal(
            $"https://api.pwnedpasswords.com/range/{NtlmPrefix}?mode=ntlm",
            handler.RequestUri!.AbsoluteUri);
    }

    [Fact]
    public async Task ScreenAsync_CustomPrefixLength_UsesConfiguredPrefixAndSuffix()
    {
        var (result, handler) = await ScreenAsync(
            respond: (_, _) => Task.FromResult(Ok($"{Sha1SuffixAfter4}:2")),
            options: CreateOptions(prefixLength: 4));

        Assert.Equal(PasswordScreeningStatus.Breached, result.Status);
        Assert.Equal(2, result.Occurrences);
        Assert.Equal(
            $"https://api.pwnedpasswords.com/range/{Sha1Prefix4}",
            handler.RequestUri!.AbsoluteUri);
    }

    [Theory]
    [InlineData(true, "true")]
    [InlineData(false, null)]
    public async Task ScreenAsync_SendsAddPaddingHeaderOnlyWhenEnabled(bool addPadding, string? expectedHeader)
    {
        var (_, handler) = await ScreenAsync(
            respond: (_, _) => Task.FromResult(Ok($"{Sha1Suffix}:1")),
            options: CreateOptions(addPadding: addPadding));

        Assert.Equal(expectedHeader, handler.AddPadding);
    }

    [Fact]
    public async Task ScreenAsync_UsesConfiguredBaseAddressAndUserAgent()
    {
        var (_, handler) = await ScreenAsync(
            respond: (_, _) => Task.FromResult(Ok($"{Sha1Suffix}:1")),
            options: CreateOptions(
                baseAddress: "https://example.com/hibp",
                userAgent: "CustomApp/2.0"));

        Assert.Equal(
            $"https://example.com/hibp/range/{Sha1Prefix}",
            handler.RequestUri!.AbsoluteUri);
        Assert.Equal("CustomApp/2.0", handler.UserAgent);
    }

    [Theory]
    [InlineData(HttpStatusCode.BadRequest)]
    [InlineData(HttpStatusCode.TooManyRequests)]
    [InlineData(HttpStatusCode.InternalServerError)]
    [InlineData(HttpStatusCode.ServiceUnavailable)]
    public async Task ScreenAsync_ReturnsNotVerifiedUnavailable_WhenResponseIsNotSuccessful(
        HttpStatusCode statusCode)
    {
        var (result, _) = await ScreenAsync(
            respond: (_, _) => Task.FromResult(new HttpResponseMessage(statusCode)));

        Assert.Equal(PasswordScreeningStatus.NotVerified, result.Status);
        Assert.Equal(0, result.Occurrences);
        Assert.Equal(PasswordScreeningFailureReasons.Unavailable, result.FailureReason);
    }

    [Fact]
    public async Task ScreenAsync_ReturnsNotVerifiedUnavailable_WhenTransportThrowsHttpRequestException()
    {
        var (result, _) = await ScreenAsync(
            respond: (_, _) => Task.FromException<HttpResponseMessage>(
                new HttpRequestException("transport failed")));

        Assert.Equal(PasswordScreeningStatus.NotVerified, result.Status);
        Assert.Equal(PasswordScreeningFailureReasons.Unavailable, result.FailureReason);
    }

    [Fact]
    public async Task ScreenAsync_ReturnsNotVerifiedUnavailable_WhenReadingResponseStreamThrowsIOException()
    {
        var (result, _) = await ScreenAsync(
            respond: (_, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StreamContent(new ThrowingReadStream())
            }));

        Assert.Equal(PasswordScreeningStatus.NotVerified, result.Status);
        Assert.Equal(PasswordScreeningFailureReasons.Unavailable, result.FailureReason);
    }

    [Fact]
    public async Task ScreenAsync_ReturnsNotVerifiedTimeout_WhenRequestExceedsTimeout()
    {
        var (result, handler) = await ScreenAsync(
            respond: async (_, cancellationToken) =>
            {
                await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
                throw new InvalidOperationException("Unreachable.");
            },
            options: CreateOptions(timeout: TimeSpan.FromMilliseconds(50)));

        Assert.Equal(PasswordScreeningStatus.NotVerified, result.Status);
        Assert.Equal(0, result.Occurrences);
        Assert.Equal(PasswordScreeningFailureReasons.Timeout, result.FailureReason);
        Assert.Equal(1, handler.CallCount);
    }

    [Fact]
    public void Constructor_ThrowsArgumentException_WhenBaseAddressIsHttpAndAllowInsecureHttpIsNotEnabled()
    {
        using var httpClient = new HttpClient(new RecordingHandler(
            (_, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK))));
        using var metrics = new HibpPasswordScreeningMetrics();
        HibpPasswordScreeningOptions options = CreateOptions(baseAddress: "http://api.pwnedpasswords.com/");

        var exception = Assert.Throws<ArgumentException>(
            () => new HibpPasswordScreeningService(httpClient, options, metrics));

        Assert.Contains("AllowInsecureHttp", exception.Message);
    }

    [Fact]
    public async Task ScreenAsync_UsesHttpBaseAddress_WhenAllowInsecureHttpIsEnabled()
    {
        var (result, handler) = await ScreenAsync(
            respond: (_, _) => Task.FromResult(Ok($"{Sha1Suffix}:1")),
            options: CreateOptions(
                baseAddress: "http://api.pwnedpasswords.com/",
                allowInsecureHttp: true));

        Assert.Equal(PasswordScreeningStatus.Breached, result.Status);
        Assert.Equal(
            $"http://api.pwnedpasswords.com/range/{Sha1Prefix}",
            handler.RequestUri!.AbsoluteUri);
    }

    [Fact]
    public async Task ScreenAsync_PropagatesCallerCancellation()
    {
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            ScreenAsync(cancellationToken: cts.Token));
    }

    [Fact]
    public void Constructor_ThrowsArgumentNullException_WhenHttpClientIsNull()
    {
        using var metrics = new HibpPasswordScreeningMetrics();

        Assert.Throws<ArgumentNullException>(
            () => new HibpPasswordScreeningService(null!, CreateOptions(), metrics));
    }

    [Fact]
    public void Constructor_ThrowsArgumentNullException_WhenMetricsIsNull()
    {
        using var httpClient = new HttpClient(new RecordingHandler(
            (_, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK))));

        Assert.Throws<ArgumentNullException>(
            () => new HibpPasswordScreeningService(httpClient, CreateOptions(), null!));
    }

    [Fact]
    public async Task ScreenAsync_AcceptsInfiniteTimeout()
    {
        var (result, _) = await ScreenAsync(
            respond: (_, _) => Task.FromResult(Ok($"{Sha1Suffix}:1")),
            options: CreateOptions(timeout: Timeout.InfiniteTimeSpan));

        Assert.Equal(PasswordScreeningStatus.Breached, result.Status);
    }

    [Fact]
    public async Task ScreenAsync_AcceptsMaximumTimeout()
    {
        var (result, _) = await ScreenAsync(
            respond: (_, _) => Task.FromResult(Ok($"{Sha1Suffix}:1")),
            options: CreateOptions(
                timeout: HibpPasswordScreeningOptionsValidator.MaxTimerDelay));

        Assert.Equal(PasswordScreeningStatus.Breached, result.Status);
    }

    [Fact]
    public async Task ScreenAsync_ThrowsArgumentNullException_WhenContextIsNull()
    {
        using var httpClient = new HttpClient(new RecordingHandler(
            (_, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK))));
        using var metrics = new HibpPasswordScreeningMetrics();
        var service = new HibpPasswordScreeningService(httpClient, CreateOptions(), metrics);

        await Assert.ThrowsAsync<ArgumentNullException>(() => service.ScreenAsync(null!));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ScreenAsync_RecordsMetrics_RegardlessOfLoggerConfiguration(bool configureLogger)
    {
        using var capture = new MetricsCapture();
        RecordingLogger<HibpPasswordScreeningService>? logger = configureLogger
            ? new RecordingLogger<HibpPasswordScreeningService>()
            : null;

        var (result, _) = await ScreenAsync(
            respond: (_, _) => Task.FromResult(Ok($"{Sha1Suffix}:3")),
            logger: logger);

        Assert.Equal(PasswordScreeningStatus.Breached, result.Status);

        var request = Assert.Single(
            capture.LongMeasurements,
            m => m.Name == "hibp_password_screening.requests");
        Assert.Equal(1, request.Value);
        Assert.Equal("sha1", request.Tags["algorithm"]);
        Assert.Equal("breached", request.Tags["outcome"]);

        var duration = Assert.Single(
            capture.DoubleMeasurements,
            m => m.Name == "hibp_password_screening.duration");
        Assert.Equal("sha1", duration.Tags["algorithm"]);
        Assert.Equal("breached", duration.Tags["outcome"]);

        Assert.DoesNotContain(
            capture.LongMeasurements,
            m => m.Name == "hibp_password_screening.not_verified");
    }

    [Fact]
    public async Task ScreenAsync_RecordsNotVerifiedMetricWithFailureReason()
    {
        using var capture = new MetricsCapture();

        var (result, _) = await ScreenAsync(
            respond: (_, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.ServiceUnavailable)));

        Assert.Equal(PasswordScreeningStatus.NotVerified, result.Status);

        var request = Assert.Single(
            capture.LongMeasurements,
            m => m.Name == "hibp_password_screening.requests");
        Assert.Equal("sha1", request.Tags["algorithm"]);
        Assert.Equal("not_verified", request.Tags["outcome"]);

        var notVerified = Assert.Single(
            capture.LongMeasurements,
            m => m.Name == "hibp_password_screening.not_verified");
        Assert.Equal(1, notVerified.Value);
        Assert.Equal("sha1", notVerified.Tags["algorithm"]);
        Assert.Equal(PasswordScreeningFailureReasons.Unavailable, notVerified.Tags["reason"]);
    }

    [Fact]
    public async Task ScreenAsync_LogsDebugCompletion_WithOutcomeAndAlgorithm()
    {
        var logger = new RecordingLogger<HibpPasswordScreeningService>();

        var (result, _) = await ScreenAsync(
            respond: (_, _) => Task.FromResult(Ok($"{Sha1Suffix}:3")),
            logger: logger);

        Assert.Equal(PasswordScreeningStatus.Breached, result.Status);
        LogEntry entry = Assert.Single(logger.Entries);
        Assert.Equal(LogLevel.Debug, entry.Level);
        Assert.Equal(1009, entry.EventId.Id);
        Assert.Contains("Breached", entry.Message);
        Assert.Contains("Sha1", entry.Message);
        Assert.Contains("failure reason: none", entry.Message);
        Assert.Null(entry.Exception);
        Assert.DoesNotContain(Password, entry.Message);
        Assert.DoesNotContain(Sha1Prefix, entry.Message);
        Assert.DoesNotContain(Sha1Suffix, entry.Message);
    }

    [Fact]
    public async Task ScreenAsync_LogsDebugCompletionWithFailureReason_WhenNotVerified()
    {
        var logger = new RecordingLogger<HibpPasswordScreeningService>();

        var (result, _) = await ScreenAsync(
            respond: (_, _) => Task.FromResult(
                new HttpResponseMessage(HttpStatusCode.ServiceUnavailable)),
            logger: logger);

        Assert.Equal(PasswordScreeningStatus.NotVerified, result.Status);
        Assert.Equal(PasswordScreeningFailureReasons.Unavailable, result.FailureReason);
        LogEntry entry = Assert.Single(logger.Entries, e => e.Level == LogLevel.Debug);
        Assert.Equal(1009, entry.EventId.Id);
        Assert.Contains("NotVerified", entry.Message);
        Assert.Contains("Sha1", entry.Message);
        Assert.Contains("failure reason: unavailable", entry.Message);
        Assert.Null(entry.Exception);
    }

    [Fact]
    public async Task ScreenAsync_LogsWarning_WhenHttpStatusIsNotSuccessful()
    {
        var logger = new RecordingLogger<HibpPasswordScreeningService>();

        var (result, _) = await ScreenAsync(
            respond: (_, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.TooManyRequests)),
            logger: logger);

        Assert.Equal(PasswordScreeningStatus.NotVerified, result.Status);
        LogEntry warning = Assert.Single(logger.Entries, e => e.Level == LogLevel.Warning);
        Assert.Equal(1001, warning.EventId.Id);
        Assert.Contains("429", warning.Message);
        Assert.Null(warning.Exception);
    }

    [Fact]
    public async Task ScreenAsync_LogsWarning_WhenResponseIsInvalid()
    {
        var logger = new RecordingLogger<HibpPasswordScreeningService>();

        var (result, _) = await ScreenAsync(
            respond: (_, _) => Task.FromResult(Ok("not a hash range")),
            logger: logger);

        Assert.Equal(PasswordScreeningStatus.NotVerified, result.Status);
        LogEntry warning = Assert.Single(logger.Entries, e => e.Level == LogLevel.Warning);
        Assert.Equal(1002, warning.EventId.Id);
        Assert.Equal("HIBP returned an invalid response.", warning.Message);
        Assert.Null(warning.Exception);
    }

    [Fact]
    public async Task ScreenAsync_LogsWarning_WhenRequestTimesOut()
    {
        var logger = new RecordingLogger<HibpPasswordScreeningService>();

        var (result, _) = await ScreenAsync(
            respond: async (_, cancellationToken) =>
            {
                await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
                throw new InvalidOperationException("Unreachable.");
            },
            options: CreateOptions(timeout: TimeSpan.FromMilliseconds(50)),
            logger: logger);

        Assert.Equal(PasswordScreeningStatus.NotVerified, result.Status);
        LogEntry warning = Assert.Single(logger.Entries, e => e.Level == LogLevel.Warning);
        Assert.Equal(1003, warning.EventId.Id);
        Assert.Contains("timed out", warning.Message);
        Assert.Contains("00:00:00.05", warning.Message);
        Assert.Null(warning.Exception);
    }

    [Fact]
    public async Task ScreenAsync_LogsWarningWithException_WhenTransportFails()
    {
        var logger = new RecordingLogger<HibpPasswordScreeningService>();

        var (result, _) = await ScreenAsync(
            respond: (_, _) => Task.FromException<HttpResponseMessage>(
                new HttpRequestException("transport failed")),
            logger: logger);

        Assert.Equal(PasswordScreeningStatus.NotVerified, result.Status);
        LogEntry warning = Assert.Single(logger.Entries, e => e.Level == LogLevel.Warning);
        Assert.Equal(1005, warning.EventId.Id);
        Assert.Equal("HIBP screening request failed.", warning.Message);
        Assert.IsType<HttpRequestException>(warning.Exception);
    }

    [Fact]
    public async Task ScreenAsync_LogsWarningWithException_WhenReadingResponseStreamFails()
    {
        var logger = new RecordingLogger<HibpPasswordScreeningService>();

        var (result, _) = await ScreenAsync(
            respond: (_, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StreamContent(new ThrowingReadStream())
            }),
            logger: logger);

        Assert.Equal(PasswordScreeningStatus.NotVerified, result.Status);
        LogEntry warning = Assert.Single(logger.Entries, e => e.Level == LogLevel.Warning);
        Assert.Equal(1006, warning.EventId.Id);
        Assert.Equal("Reading the HIBP response failed.", warning.Message);
        Assert.IsType<IOException>(warning.Exception);
    }

    [Fact]
    public async Task ScreenAsync_LogsWarningWithException_WhenRequestThrowsTimeoutException()
    {
        var logger = new RecordingLogger<HibpPasswordScreeningService>();

        var (result, _) = await ScreenAsync(
            respond: (_, _) => Task.FromException<HttpResponseMessage>(
                new TimeoutException("timed out")),
            logger: logger);

        Assert.Equal(PasswordScreeningStatus.NotVerified, result.Status);
        Assert.Equal(PasswordScreeningFailureReasons.Timeout, result.FailureReason);
        LogEntry warning = Assert.Single(logger.Entries, e => e.Level == LogLevel.Warning);
        Assert.Equal(1003, warning.EventId.Id);
        Assert.Equal("HIBP screening timed out after 00:00:05.", warning.Message);
        Assert.IsType<TimeoutException>(warning.Exception);
    }

    [Fact]
    public async Task ScreenAsync_LogsWarningWithException_WhenExceptionIsMapped()
    {
        var logger = new RecordingLogger<HibpPasswordScreeningService>();
        HibpPasswordScreeningOptions options = CreateOptions();
        options.ExceptionFailureReasonMapper = _ =>
            PasswordScreeningFailureReasons.Unavailable;

        var (result, _) = await ScreenAsync(
            respond: (_, _) => Task.FromException<HttpResponseMessage>(
                new NotSupportedException("custom failure")),
            options: options,
            logger: logger);

        Assert.Equal(PasswordScreeningStatus.NotVerified, result.Status);
        Assert.Equal(PasswordScreeningFailureReasons.Unavailable, result.FailureReason);
        LogEntry warning = Assert.Single(logger.Entries, e => e.Level == LogLevel.Warning);
        Assert.Equal(1008, warning.EventId.Id);
        Assert.Equal(
            "HIBP screening failed and was mapped to unavailable by the configured exception mapper.",
            warning.Message);
        Assert.IsType<NotSupportedException>(warning.Exception);
    }

    [Theory]
    [InlineData("http", false)]
    [InlineData("io", false)]
    [InlineData("invalid_data", false)]
    [InlineData("timeout", false)]
    [InlineData("http", true)]
    [InlineData("io", true)]
    [InlineData("invalid_data", true)]
    [InlineData("timeout", true)]
    public async Task ScreenAsync_PropagatesCallerCancellation_WhenTransportThrowsAfterCancellation(
        string exceptionKind,
        bool failDuringBodyRead)
    {
        var logger = new RecordingLogger<HibpPasswordScreeningService>();
        using var cts = new CancellationTokenSource();
        Exception failure = CreateFailure(exceptionKind);
        var handler = new RecordingHandler((_, _) =>
        {
            if (!failDuringBodyRead)
            {
                cts.Cancel();
                return Task.FromException<HttpResponseMessage>(failure);
            }

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StreamContent(new CancelingFailureReadStream(cts, failure))
            });
        });
        using var httpClient = new HttpClient(handler);
        using var metrics = new HibpPasswordScreeningMetrics();
        var service = new HibpPasswordScreeningService(
            httpClient,
            CreateOptions(),
            metrics,
            logger);

        OperationCanceledException exception =
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
                service.ScreenAsync(new PasswordScreeningContext(Password), cts.Token));

        Assert.Equal(cts.Token, exception.CancellationToken);
        if (failDuringBodyRead)
        {
            Assert.Same(failure, exception.InnerException);
        }

        LogEntry entry = Assert.Single(logger.Entries);
        Assert.Equal(LogLevel.Debug, entry.Level);
        Assert.Equal(1004, entry.EventId.Id);
        Assert.Equal("HIBP screening was canceled by the caller.", entry.Message);

        static Exception CreateFailure(string exceptionKind) => exceptionKind switch
        {
            "http" => new HttpRequestException("transport failed"),
            "io" => new IOException("transport failed"),
            "invalid_data" => new InvalidDataException("transport failed"),
            _ => new TimeoutException("transport timed out")
        };
    }

    [Fact]
    public async Task ScreenAsync_PropagatesMapperException_WhenMapperThrows()
    {
        var mapperException = new InvalidOperationException("mapper failed");
        HibpPasswordScreeningOptions options = CreateOptions();
        options.ExceptionFailureReasonMapper = _ => throw mapperException;

        var exception = await Assert.ThrowsAsync<InvalidOperationException>(
            () => ScreenAsync(
                respond: (_, _) => Task.FromException<HttpResponseMessage>(
                    new NotSupportedException("custom failure")),
                options: options));

        Assert.Same(mapperException, exception);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public async Task ScreenAsync_PropagatesOriginalException_WhenMapperReturnsNoFailureReason(string? mappedReason)
    {
        var original = new NotSupportedException("custom failure");
        HibpPasswordScreeningOptions options = CreateOptions();
        options.ExceptionFailureReasonMapper = _ => mappedReason;

        var exception = await Assert.ThrowsAsync<NotSupportedException>(
            () => ScreenAsync(
                respond: (_, _) => Task.FromException<HttpResponseMessage>(original),
                options: options));

        Assert.Same(original, exception);
    }

    [Fact]
    public async Task ScreenAsync_ThrowsOperationCanceledException_WhenMappedExceptionOccursAfterCallerCancellation()
    {
        var logger = new RecordingLogger<HibpPasswordScreeningService>();
        using var cts = new CancellationTokenSource();
        var failure = new NotSupportedException("mapped failure");
        HibpPasswordScreeningOptions options = CreateOptions();
        options.ExceptionFailureReasonMapper = _ => PasswordScreeningFailureReasons.Unavailable;

        OperationCanceledException exception = await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => ScreenAsync(
                respond: (_, _) =>
                {
                    cts.Cancel();
                    return Task.FromException<HttpResponseMessage>(failure);
                },
                options: options,
                cancellationToken: cts.Token,
                logger: logger));

        Assert.Equal(cts.Token, exception.CancellationToken);
        Assert.Same(failure, exception.InnerException);
        LogEntry entry = Assert.Single(logger.Entries);
        Assert.Equal(LogLevel.Debug, entry.Level);
        Assert.Equal(1004, entry.EventId.Id);
        Assert.Equal("HIBP screening was canceled by the caller.", entry.Message);
    }

    [Fact]
    public async Task ScreenAsync_LogsDebugAndRethrows_WhenCallerCancels()
    {
        var logger = new RecordingLogger<HibpPasswordScreeningService>();
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            ScreenAsync(cancellationToken: cts.Token, logger: logger));

        LogEntry entry = Assert.Single(logger.Entries);
        Assert.Equal(LogLevel.Debug, entry.Level);
        Assert.Equal(1004, entry.EventId.Id);
        Assert.Equal("HIBP screening was canceled by the caller.", entry.Message);
        Assert.Null(entry.Exception);
    }

    [Fact]
    public async Task ScreenAsync_DoesNotLogDebugCompletion_WhenDebugIsDisabled()
    {
        var logger = new RecordingLogger<HibpPasswordScreeningService>(LogLevel.Warning);

        var (result, _) = await ScreenAsync(
            respond: (_, _) => Task.FromResult(Ok($"{Sha1Suffix}:3")),
            logger: logger);

        Assert.Equal(PasswordScreeningStatus.Breached, result.Status);
        Assert.Empty(logger.Entries);
    }

    [Fact]
    public async Task ScreenAsync_StillScreens_WhenLoggerFiltersWarnings()
    {
        var logger = new RecordingLogger<HibpPasswordScreeningService>(LogLevel.Error);

        var (result, _) = await ScreenAsync(
            respond: (_, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.ServiceUnavailable)),
            logger: logger);

        Assert.Equal(PasswordScreeningStatus.NotVerified, result.Status);
        Assert.Equal(PasswordScreeningFailureReasons.Unavailable, result.FailureReason);
        Assert.Empty(logger.Entries);
    }

    [Fact]
    public async Task ScreenAsync_ResolvesFromDi_WhenLoggingIsNotConfigured()
    {
        var handler = new RecordingHandler(
            (_, _) => Task.FromResult(Ok($"{Sha1Suffix}:1")));
        var services = new ServiceCollection();
        services.AddHibpPasswordScreening(options =>
        {
            options.BaseAddress = new Uri("https://api.pwnedpasswords.com/");
            options.UserAgent = "BreachScreening.Tests/1.0";
        }).ConfigurePrimaryHttpMessageHandler(() => handler);

        await using ServiceProvider provider = services.BuildServiceProvider();
        var service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult result = await service.ScreenAsync(
            new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.Breached, result.Status);
        Assert.Equal(1, result.Occurrences);
        Assert.Equal(1, handler.CallCount);
    }

    private static async Task<(PasswordScreeningResult Result, RecordingHandler Handler)> ScreenAsync(
        Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>>? respond = null,
        HibpPasswordScreeningOptions? options = null,
        string password = Password,
        CancellationToken cancellationToken = default,
        ILogger<HibpPasswordScreeningService>? logger = null)
    {
        var handler = new RecordingHandler(
            respond ?? ((_, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK))));
        using var httpClient = new HttpClient(handler);
        using var metrics = new HibpPasswordScreeningMetrics();
        var service = new HibpPasswordScreeningService(
            httpClient,
            options ?? CreateOptions(),
            metrics,
            logger);

        PasswordScreeningResult result = await service.ScreenAsync(
            new PasswordScreeningContext(password),
            cancellationToken);

        return (result, handler);
    }

    private static HibpPasswordScreeningOptions CreateOptions(
        HibpHashAlgorithm hashAlgorithm = HibpHashAlgorithm.Sha1,
        int prefixLength = 5,
        bool addPadding = true,
        TimeSpan? timeout = null,
        string baseAddress = "https://api.pwnedpasswords.com/",
        string userAgent = "BreachScreening.Tests/1.0",
        bool allowInsecureHttp = false) => new()
        {
            BaseAddress = new Uri(baseAddress, UriKind.Absolute),
            AllowInsecureHttp = allowInsecureHttp,
            UserAgent = userAgent,
            HashAlgorithm = hashAlgorithm,
            PrefixLength = prefixLength,
            AddPadding = addPadding,
            Timeout = timeout ?? TimeSpan.FromSeconds(5)
        };

    private static HttpResponseMessage Ok(string body) =>
        new(HttpStatusCode.OK)
        {
            Content = new StringContent(body, Encoding.UTF8)
        };

    private sealed class RecordingHandler : HttpMessageHandler
    {
        private readonly Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> _send;

        public RecordingHandler(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> send)
        {
            _send = send;
        }

        public int CallCount { get; private set; }

        public HttpMethod? Method { get; private set; }

        public Uri? RequestUri { get; private set; }

        public string? UserAgent { get; private set; }

        public string? AddPadding { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            CallCount++;
            Method = request.Method;
            RequestUri = request.RequestUri;
            UserAgent = GetHeader(request, HibpHeaderNames.UserAgent);
            AddPadding = GetHeader(request, HibpHeaderNames.AddPadding);

            return _send(request, cancellationToken);
        }

        private static string? GetHeader(HttpRequestMessage request, string name) =>
            request.Headers.TryGetValues(name, out IEnumerable<string>? values)
                ? string.Join(",", values)
                : null;
    }

    private sealed class ThrowingReadStream : Stream
    {
        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => false;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override void Flush()
        {
        }

        public override int Read(byte[] buffer, int offset, int count) =>
            throw new IOException("read failed");

        public override Task<int> ReadAsync(
            byte[] buffer,
            int offset,
            int count,
            CancellationToken cancellationToken) =>
            Task.FromException<int>(new IOException("read failed"));

        public override ValueTask<int> ReadAsync(
            Memory<byte> buffer,
            CancellationToken cancellationToken = default) =>
            ValueTask.FromException<int>(new IOException("read failed"));

        public override long Seek(long offset, SeekOrigin origin) =>
            throw new NotSupportedException();

        public override void SetLength(long value) =>
            throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) =>
            throw new NotSupportedException();
    }

    private sealed class CancelingFailureReadStream(
        CancellationTokenSource cts,
        Exception failure) : Stream
    {
        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => false;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override void Flush()
        {
        }

        public override int Read(byte[] buffer, int offset, int count) =>
            throw CancelAndGetFailure();

        public override Task<int> ReadAsync(
            byte[] buffer,
            int offset,
            int count,
            CancellationToken cancellationToken) =>
            Task.FromException<int>(CancelAndGetFailure());

        public override ValueTask<int> ReadAsync(
            Memory<byte> buffer,
            CancellationToken cancellationToken = default) =>
            ValueTask.FromException<int>(CancelAndGetFailure());

        public override long Seek(long offset, SeekOrigin origin) =>
            throw new NotSupportedException();

        public override void SetLength(long value) =>
            throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) =>
            throw new NotSupportedException();

        private Exception CancelAndGetFailure()
        {
            cts.Cancel();
            return failure;
        }
    }
}
