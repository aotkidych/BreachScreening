using System.Net;
using System.Text;
using BreachScreening.Password;
using BreachScreening.Password.Hibp;
using BreachScreening.Password.Hibp.Internal;
using BreachScreening.Password.Hibp.Internal.RateLimiting;
using BreachScreening.Password.Hibp.Tests.Internal;
using Microsoft.Extensions.DependencyInjection;

namespace BreachScreening.Password.Hibp.Tests.Integration;

[Collection("HibpMetrics")]
public sealed class RateLimitingPipelineIntegrationTests
{
    private const string Password = "password";
    private const string Sha1Suffix = "1E4C9B93F3F0682250B6CF8331B7EE68FD8";

    [Fact]
    public async Task ScreenAsync_PropagatesCallerCancellation_WhenQueuedByRateLimiter()
    {
        var firstEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseFirst = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        int primaryCalls = 0;
        var handler = new StubHttpMessageHandler(async (_, cancellationToken) =>
        {
            if (Interlocked.Increment(ref primaryCalls) == 1)
            {
                firstEntered.TrySetResult();
                await releaseFirst.Task.WaitAsync(cancellationToken);
            }

            return Ok($"{Sha1Suffix}:1");
        });
        await using ServiceProvider provider = CreateProvider(handler, options =>
        {
            options.RateLimiting.TokenLimit = 1;
            options.RateLimiting.TokensPerPeriod = 1;
            options.RateLimiting.ReplenishmentPeriod = TimeSpan.FromMinutes(1);
            options.RateLimiting.QueueLimit = 1;
        });
        var service = provider.GetRequiredService<IPasswordScreeningService>();

        Task<PasswordScreeningResult> firstTask = service.ScreenAsync(
            new PasswordScreeningContext(Password));
        await firstEntered.Task.WaitAsync(TimeSpan.FromSeconds(5));

        using var cts = new CancellationTokenSource();
        Task<PasswordScreeningResult> secondTask = service.ScreenAsync(
            new PasswordScreeningContext(Password),
            cts.Token);
        await Task.Delay(TimeSpan.FromMilliseconds(100));
        await cts.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => secondTask);

        releaseFirst.TrySetResult();
        PasswordScreeningResult first = await firstTask;
        Assert.Equal(PasswordScreeningStatus.Breached, first.Status);
        Assert.Equal(1, handler.CallCount);
    }

    [Fact]
    public async Task ScreenAsync_ReturnsUnavailable_WhenServerReturnsTooManyRequestsWithoutLimiterHeader()
    {
        using var capture = new MetricsCapture();
        var handler = new StubHttpMessageHandler(
            (_, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.TooManyRequests)));
        await using ServiceProvider provider = CreateProvider(handler);
        var service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult result = await service.ScreenAsync(
            new PasswordScreeningContext(Password));

        // Only the synthetic local-limiter 429 carries the internal marker header and maps
        // to RateLimited; an upstream 429 is currently reported as Unavailable.
        Assert.Equal(PasswordScreeningStatus.NotVerified, result.Status);
        Assert.Equal(PasswordScreeningFailureReasons.Unavailable, result.FailureReason);
        Assert.Equal(1, handler.CallCount);

        var notVerified = Assert.Single(
            capture.LongMeasurements,
            measurement => measurement.Name == "hibp_password_screening.not_verified");
        Assert.Equal(PasswordScreeningFailureReasons.Unavailable, notVerified.Tags["reason"]);
    }

    [Fact]
    public async Task ScreenAsync_DoesNotTreatMarkerHeaderAsRateLimited_WhenStatusIsNotTooManyRequests()
    {
        var handler = new StubHttpMessageHandler((_, _) =>
        {
            var response = new HttpResponseMessage(HttpStatusCode.ServiceUnavailable);
            response.Headers.TryAddWithoutValidation(
                HibpRateLimitMarker.HeaderName,
                "true");
            return Task.FromResult(response);
        });
        await using ServiceProvider provider = CreateProvider(handler);
        var service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult result = await service.ScreenAsync(
            new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.NotVerified, result.Status);
        Assert.Equal(PasswordScreeningFailureReasons.Unavailable, result.FailureReason);
        Assert.Equal(1, handler.CallCount);
    }

    [Fact]
    public async Task ScreenAsync_ReturnsUnavailable_WhenTooManyRequestsMarkerHasWrongValue()
    {
        var handler = new StubHttpMessageHandler((_, _) =>
        {
            var response = new HttpResponseMessage(HttpStatusCode.TooManyRequests);
            response.Headers.TryAddWithoutValidation(
                HibpRateLimitMarker.HeaderName,
                "false");
            return Task.FromResult(response);
        });
        await using ServiceProvider provider = CreateProvider(handler);
        var service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult result = await service.ScreenAsync(
            new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.NotVerified, result.Status);
        Assert.Equal(PasswordScreeningFailureReasons.Unavailable, result.FailureReason);
        Assert.Equal(1, handler.CallCount);
    }

    [Fact]
    public async Task ScreenAsync_ConsumesTokenPerAttempt_WhenRetryHandlerIsRegisteredAfterScreening()
    {
        var sequence = new Queue<Func<HttpResponseMessage>>(
            [
                () => new HttpResponseMessage(HttpStatusCode.ServiceUnavailable),
                () => Ok($"{Sha1Suffix}:1"),
                () => Ok($"{Sha1Suffix}:1")
            ]);
        var handler = new StubHttpMessageHandler((_, _) => Task.FromResult(sequence.Dequeue()()));
        await using ServiceProvider provider = CreateProvider(
            handler,
            options =>
            {
                options.RateLimiting.TokenLimit = 2;
                options.RateLimiting.TokensPerPeriod = 1;
                options.RateLimiting.ReplenishmentPeriod = TimeSpan.FromMinutes(1);
                options.RateLimiting.QueueLimit = 0;
            },
            builder => builder.AddHttpMessageHandler(() => new RetryOnServiceUnavailableHandler()));
        var service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult first = await service.ScreenAsync(
            new PasswordScreeningContext(Password));
        PasswordScreeningResult second = await service.ScreenAsync(
            new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.Breached, first.Status);
        Assert.Equal(PasswordScreeningStatus.NotVerified, second.Status);
        Assert.Equal(PasswordScreeningFailureReasons.RateLimited, second.FailureReason);
        Assert.Equal(2, handler.CallCount);
    }

    [Fact]
    public async Task ScreenAsync_StopsRetry_WhenRetryExhaustsRateLimitTokens()
    {
        var sequence = new Queue<Func<HttpResponseMessage>>(
            [
                () => new HttpResponseMessage(HttpStatusCode.ServiceUnavailable),
                () => Ok($"{Sha1Suffix}:1")
            ]);
        var handler = new StubHttpMessageHandler((_, _) => Task.FromResult(sequence.Dequeue()()));
        await using ServiceProvider provider = CreateProvider(
            handler,
            ConfigureSingleToken,
            builder => builder.AddHttpMessageHandler(() => new RetryOnServiceUnavailableHandler()));
        var service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult result = await service.ScreenAsync(
            new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.NotVerified, result.Status);
        Assert.Equal(PasswordScreeningFailureReasons.RateLimited, result.FailureReason);
        Assert.Equal(1, handler.CallCount);
    }

    [Fact]
    public async Task ScreenAsync_ConsumesTokenPerAttempt_WhenRetryHandlerIsRegisteredBeforeScreening()
    {
        var sequence = new Queue<Func<HttpResponseMessage>>(
            [
                () => new HttpResponseMessage(HttpStatusCode.ServiceUnavailable),
                () => Ok($"{Sha1Suffix}:1"),
                () => Ok($"{Sha1Suffix}:1")
            ]);
        var handler = new StubHttpMessageHandler((_, _) => Task.FromResult(sequence.Dequeue()()));
        var services = new ServiceCollection();
        services
            .AddHttpClient(HibpPasswordScreeningServiceCollectionExtensions.HttpClientName)
            .AddHttpMessageHandler(static () => new RetryOnServiceUnavailableHandler());
        services
            .AddHibpPasswordScreening(options =>
            {
                options.BaseAddress = new Uri("https://api.pwnedpasswords.com/");
                options.UserAgent = "BreachScreening.Tests/1.0";
                options.RateLimiting.TokenLimit = 2;
                options.RateLimiting.TokensPerPeriod = 1;
                options.RateLimiting.ReplenishmentPeriod = TimeSpan.FromMinutes(1);
                options.RateLimiting.QueueLimit = 0;
            })
            .ConfigurePrimaryHttpMessageHandler(() => handler);

        await using ServiceProvider provider = services.BuildServiceProvider();
        var service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult first = await service.ScreenAsync(
            new PasswordScreeningContext(Password));
        PasswordScreeningResult second = await service.ScreenAsync(
            new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.Breached, first.Status);
        Assert.Equal(PasswordScreeningStatus.NotVerified, second.Status);
        Assert.Equal(PasswordScreeningFailureReasons.RateLimited, second.FailureReason);
        Assert.Equal(2, handler.CallCount);
    }

    [Fact]
    public async Task ScreenAsync_ConcurrentRequests_NeverExceedTokenLimit()
    {
        using var capture = new MetricsCapture();
        var handler = new StubHttpMessageHandler(async (_, cancellationToken) =>
        {
            await Task.Delay(TimeSpan.FromMilliseconds(50), cancellationToken);
            return Ok($"{Sha1Suffix}:1");
        });
        await using ServiceProvider provider = CreateProvider(handler, options =>
        {
            options.RateLimiting.TokenLimit = 4;
            options.RateLimiting.TokensPerPeriod = 1;
            options.RateLimiting.ReplenishmentPeriod = TimeSpan.FromMinutes(1);
            options.RateLimiting.QueueLimit = 0;
        });
        var service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult[] results = await Task.WhenAll(
            Enumerable.Range(0, 12).Select(
                _ => service.ScreenAsync(new PasswordScreeningContext(Password))));

        Assert.Equal(4, results.Count(result => result.Status == PasswordScreeningStatus.Breached));
        Assert.Equal(8, results.Count(result =>
            result.Status == PasswordScreeningStatus.NotVerified
            && result.FailureReason == PasswordScreeningFailureReasons.RateLimited));
        Assert.Equal(4, handler.CallCount);
        Assert.Equal(
            12,
            capture.LongMeasurements.Count(measurement => measurement.Name == "hibp_password_screening.requests"));
        Assert.Equal(
            12,
            capture.DoubleMeasurements.Count(measurement => measurement.Name == "hibp_password_screening.duration"));
        var notVerified = capture.LongMeasurements
            .Where(measurement => measurement.Name == "hibp_password_screening.not_verified")
            .ToList();
        Assert.Equal(8, notVerified.Count);
        Assert.All(notVerified, measurement =>
        {
            Assert.Equal(1, measurement.Value);
            Assert.Equal(PasswordScreeningFailureReasons.RateLimited, measurement.Tags["reason"]);
        });
    }

    [Fact]
    public async Task ScreenAsync_ConcurrentQueuedRequests_CancellationPropagates()
    {
        var firstEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseFirst = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        int primaryCalls = 0;
        var handler = new StubHttpMessageHandler(async (_, cancellationToken) =>
        {
            if (Interlocked.Increment(ref primaryCalls) == 1)
            {
                firstEntered.TrySetResult();
                await releaseFirst.Task.WaitAsync(cancellationToken);
            }

            return Ok($"{Sha1Suffix}:1");
        });
        await using ServiceProvider provider = CreateProvider(handler, options =>
        {
            options.RateLimiting.TokenLimit = 1;
            options.RateLimiting.TokensPerPeriod = 1;
            options.RateLimiting.ReplenishmentPeriod = TimeSpan.FromMinutes(1);
            options.RateLimiting.QueueLimit = 10;
        });
        var service = provider.GetRequiredService<IPasswordScreeningService>();

        Task<PasswordScreeningResult> firstTask = service.ScreenAsync(
            new PasswordScreeningContext(Password));
        await firstEntered.Task.WaitAsync(TimeSpan.FromSeconds(5));

        CancellationTokenSource[] sources = Enumerable.Range(0, 5)
            .Select(_ => new CancellationTokenSource())
            .ToArray();
        Task<PasswordScreeningResult>[] queuedTasks = sources
            .Select(source => service.ScreenAsync(new PasswordScreeningContext(Password), source.Token))
            .ToArray();
        await Task.Delay(TimeSpan.FromMilliseconds(100));
        await Task.WhenAll(sources.Select(source => source.CancelAsync()));

        foreach (Task<PasswordScreeningResult> task in queuedTasks)
        {
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => task);
        }

        releaseFirst.TrySetResult();
        PasswordScreeningResult first = await firstTask;
        Assert.Equal(PasswordScreeningStatus.Breached, first.Status);
        Assert.Equal(1, handler.CallCount);

        foreach (CancellationTokenSource source in sources)
        {
            source.Dispose();
        }
    }

    [Fact]
    public async Task ScreenAsync_ReturnsTimeout_WhenProviderTimeoutExpires()
    {
        var handler = new StubHttpMessageHandler(async (_, cancellationToken) =>
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
            throw new InvalidOperationException("Unreachable.");
        });
        await using ServiceProvider provider = CreateProvider(handler, options =>
            options.Timeout = TimeSpan.FromMilliseconds(50));
        var service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult result = await service.ScreenAsync(
            new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.NotVerified, result.Status);
        Assert.Equal(PasswordScreeningFailureReasons.Timeout, result.FailureReason);
        Assert.Equal(1, handler.CallCount);
    }

    [Fact]
    public async Task ScreenAsync_ReturnsTimeout_WhenHandlerAttemptTimeoutCancels()
    {
        var handler = new StubHttpMessageHandler(async (_, _) =>
        {
            using var attemptCts = new CancellationTokenSource(TimeSpan.FromMilliseconds(30));
            await Task.Delay(Timeout.InfiniteTimeSpan, attemptCts.Token);
            throw new InvalidOperationException("Unreachable.");
        });
        await using ServiceProvider provider = CreateProvider(handler);
        var service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult result = await service.ScreenAsync(
            new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.NotVerified, result.Status);
        Assert.Equal(PasswordScreeningFailureReasons.Timeout, result.FailureReason);
        Assert.Equal(1, handler.CallCount);
    }

    private static void ConfigureSingleToken(HibpPasswordScreeningOptions options)
    {
        options.RateLimiting.TokenLimit = 1;
        options.RateLimiting.TokensPerPeriod = 1;
        options.RateLimiting.ReplenishmentPeriod = TimeSpan.FromMinutes(1);
        options.RateLimiting.QueueLimit = 0;
    }

    private static ServiceProvider CreateProvider(
        HttpMessageHandler handler,
        Action<HibpPasswordScreeningOptions>? configureOptions = null,
        Action<IHttpClientBuilder>? configureClient = null)
    {
        var services = new ServiceCollection();
        IHttpClientBuilder builder = services
            .AddHibpPasswordScreening(options =>
            {
                options.BaseAddress = new Uri("https://api.pwnedpasswords.com/");
                options.UserAgent = "BreachScreening.Tests/1.0";
                configureOptions?.Invoke(options);
            })
            .ConfigurePrimaryHttpMessageHandler(() => handler);
        configureClient?.Invoke(builder);

        return services.BuildServiceProvider();
    }

    private static HttpResponseMessage Ok(string body) =>
        new(HttpStatusCode.OK)
        {
            Content = new StringContent(body, Encoding.UTF8)
        };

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

    private sealed class RetryOnServiceUnavailableHandler : DelegatingHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            HttpResponseMessage response = await base
                .SendAsync(request, cancellationToken)
                .ConfigureAwait(false);
            if (response.StatusCode != HttpStatusCode.ServiceUnavailable)
            {
                return response;
            }

            response.Dispose();
            return await base
                .SendAsync(request, cancellationToken)
                .ConfigureAwait(false);
        }
    }
}
