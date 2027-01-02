using System.Net;
using System.Reflection;
using System.Runtime.ExceptionServices;
using System.Text;
using System.Threading.RateLimiting;
using BreachScreening.Password;
using BreachScreening.Password.Hibp;
using BreachScreening.Password.Hibp.Internal;
using BreachScreening.Password.Hibp.Internal.RateLimiting;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace BreachScreening.Password.Hibp.Tests.Internal;

[Collection("HibpMetrics")]
public sealed class HibpRateLimitingTests
{
    private const string Password = "password";
    private const string Sha1Suffix = "1E4C9B93F3F0682250B6CF8331B7EE68FD8";

    [Fact]
    public void HibpRateLimitingOptions_Defaults_EnableReasonableTokenBucket()
    {
        var options = new HibpRateLimitingOptions();

        Assert.True(options.Enabled);
        Assert.Equal(10, options.TokenLimit);
        Assert.Equal(5, options.TokensPerPeriod);
        Assert.Equal(TimeSpan.FromSeconds(1), options.ReplenishmentPeriod);
        Assert.Equal(20, options.QueueLimit);
        Assert.Equal(System.Threading.RateLimiting.QueueProcessingOrder.OldestFirst, options.QueueProcessingOrder);
    }

    [Fact]
    public async Task ScreenAsync_ReturnsNotVerifiedRateLimited_WhenRateLimitIsExhausted()
    {
        using var capture = new MetricsCapture();
        var logger = new RecordingLogger<HibpRateLimitingHandler>();
        var handler = new StubHttpMessageHandler(
            _ => Ok($"{Sha1Suffix}:1"));
        await using ServiceProvider provider = CreateProvider(handler, options =>
        {
            options.RateLimiting.TokenLimit = 1;
            options.RateLimiting.TokensPerPeriod = 1;
            options.RateLimiting.ReplenishmentPeriod = TimeSpan.FromMinutes(1);
            options.RateLimiting.QueueLimit = 0;
        }, logger);
        var service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult first = await service.ScreenAsync(new PasswordScreeningContext(Password));
        PasswordScreeningResult second = await service.ScreenAsync(new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.Breached, first.Status);
        Assert.Equal(PasswordScreeningStatus.NotVerified, second.Status);
        Assert.Equal(PasswordScreeningFailureReasons.RateLimited, second.FailureReason);
        Assert.Equal(1, handler.CallCount);
        LogEntry debug = Assert.Single(logger.Entries, e => e.Level == LogLevel.Debug);
        Assert.Equal(1101, debug.EventId.Id);
        Assert.Equal("HIBP request was rejected by the outbound rate limiter.", debug.Message);

        var notVerified = Assert.Single(
            capture.LongMeasurements,
            m => m.Name == "hibp_password_screening.not_verified");
        Assert.Equal(PasswordScreeningFailureReasons.RateLimited, notVerified.Tags["reason"]);
    }

    [Fact]
    public void HibpOutboundRateLimiter_AcceptsMaximumReplenishmentPeriod()
    {
        var options = new HibpPasswordScreeningOptions
        {
            BaseAddress = new Uri("https://api.pwnedpasswords.com/"),
            RateLimiting = new HibpRateLimitingOptions
            {
                Enabled = true,
                ReplenishmentPeriod = HibpPasswordScreeningOptionsValidator.MaxTimerDelay
            }
        };
        using var limiter = new HibpOutboundRateLimiter(options);

        Assert.True(limiter.Enabled);
    }

    [Fact]
    public async Task AcquireAsync_ReturnsNull_WhenRateLimitingIsDisabled()
    {
        var options = new HibpPasswordScreeningOptions
        {
            BaseAddress = new Uri("https://api.pwnedpasswords.com/"),
            RateLimiting = new HibpRateLimitingOptions { Enabled = false }
        };
        using var limiter = new HibpOutboundRateLimiter(options);

        RateLimitLease? lease = await limiter.AcquireAsync(CancellationToken.None);

        Assert.False(limiter.Enabled);
        Assert.Null(lease);
    }

    [Fact]
    public async Task HibpRateLimitingHandler_RejectsWithoutLogger_WhenRateLimitIsExhausted()
    {
        var options = new HibpPasswordScreeningOptions
        {
            BaseAddress = new Uri("https://api.pwnedpasswords.com/"),
            RateLimiting = new HibpRateLimitingOptions
            {
                Enabled = true,
                TokenLimit = 1,
                TokensPerPeriod = 1,
                ReplenishmentPeriod = TimeSpan.FromMinutes(1),
                QueueLimit = 0
            }
        };
        using var limiter = new HibpOutboundRateLimiter(options);
        var handler = new HibpRateLimitingHandler(limiter)
        {
            InnerHandler = new StubHttpMessageHandler(_ => Ok($"{Sha1Suffix}:1"))
        };
        using var client = new HttpClient(handler);
        var uri = new Uri("https://api.pwnedpasswords.com/range/ABCDE");

        using HttpResponseMessage first = await client.GetAsync(uri);
        using HttpResponseMessage second = await client.GetAsync(uri);

        Assert.Equal(HttpStatusCode.OK, first.StatusCode);
        Assert.Equal(HttpStatusCode.TooManyRequests, second.StatusCode);
        Assert.True(second.Headers.Contains(HibpRateLimitMarker.HeaderName));
        Assert.True(HibpRateLimitMarker.IsRateLimitedRequest(second));
    }

    [Fact]
    public async Task ScreenAsync_DoesNotRateLimit_WhenDisabled()
    {
        var handler = new StubHttpMessageHandler(
            _ => Ok($"{Sha1Suffix}:1"));
        await using ServiceProvider provider = CreateProvider(handler, options =>
        {
            options.RateLimiting.Enabled = false;
            options.RateLimiting.TokenLimit = 1;
            options.RateLimiting.QueueLimit = 0;
        });
        var service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult first = await service.ScreenAsync(new PasswordScreeningContext(Password));
        PasswordScreeningResult second = await service.ScreenAsync(new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.Breached, first.Status);
        Assert.Equal(PasswordScreeningStatus.Breached, second.Status);
        Assert.Equal(2, handler.CallCount);
    }

    [Fact]
    public void HibpOutboundRateLimiter_ThrowsArgumentNullException_WhenOptionsIsNull()
    {
        Assert.Throws<ArgumentNullException>(
            () => new HibpOutboundRateLimiter(null!));
    }

    [Fact]
    public async Task AcquireAsync_ReturnsRejectedLease_WhenTokenIsExhaustedAndQueueLimitIsZero()
    {
        var options = new HibpPasswordScreeningOptions
        {
            BaseAddress = new Uri("https://api.pwnedpasswords.com/"),
            RateLimiting = new HibpRateLimitingOptions
            {
                Enabled = true,
                TokenLimit = 1,
                TokensPerPeriod = 1,
                ReplenishmentPeriod = TimeSpan.FromMinutes(1),
                QueueLimit = 0
            }
        };
        using var limiter = new HibpOutboundRateLimiter(options);

        using RateLimitLease first = Assert.IsAssignableFrom<RateLimitLease>(
            await limiter.AcquireAsync(CancellationToken.None));
        RateLimitLease? second = await limiter.AcquireAsync(CancellationToken.None);

        Assert.True(first.IsAcquired);
        Assert.NotNull(second);
        Assert.False(second.IsAcquired);
        second.Dispose();
    }

    [Fact]
    public async Task AcquireAsync_RejectsImmediately_WhenQueueLimitIsReached()
    {
        var options = new HibpPasswordScreeningOptions
        {
            BaseAddress = new Uri("https://api.pwnedpasswords.com/"),
            RateLimiting = new HibpRateLimitingOptions
            {
                Enabled = true,
                TokenLimit = 1,
                TokensPerPeriod = 1,
                ReplenishmentPeriod = TimeSpan.FromMinutes(1),
                QueueLimit = 1
            }
        };
        using var limiter = new HibpOutboundRateLimiter(options);
        using RateLimitLease first = Assert.IsAssignableFrom<RateLimitLease>(
            await limiter.AcquireAsync(CancellationToken.None));
        using var queuedCts = new CancellationTokenSource();

        ValueTask<RateLimitLease?> queued = limiter.AcquireAsync(queuedCts.Token);
        Assert.False(queued.IsCompleted);

        RateLimitLease? rejected = await limiter.AcquireAsync(CancellationToken.None);
        Assert.NotNull(rejected);
        Assert.False(rejected.IsAcquired);
        rejected.Dispose();

        await queuedCts.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () => await queued);
    }

    [Fact]
    public async Task AcquireAsync_ReplenishesTokensAutomatically()
    {
        var options = new HibpPasswordScreeningOptions
        {
            BaseAddress = new Uri("https://api.pwnedpasswords.com/"),
            RateLimiting = new HibpRateLimitingOptions
            {
                Enabled = true,
                TokenLimit = 1,
                TokensPerPeriod = 1,
                ReplenishmentPeriod = TimeSpan.FromMilliseconds(50),
                QueueLimit = 0
            }
        };
        using var limiter = new HibpOutboundRateLimiter(options);

        using RateLimitLease first = Assert.IsAssignableFrom<RateLimitLease>(
            await limiter.AcquireAsync(CancellationToken.None));
        Assert.True(first.IsAcquired);

        await Task.Delay(TimeSpan.FromMilliseconds(300));

        RateLimitLease? second = await limiter.AcquireAsync(CancellationToken.None);
        Assert.NotNull(second);
        Assert.True(second.IsAcquired);
        second.Dispose();
    }

    [Fact]
    public async Task HibpRateLimitingHandler_ThrowsWithoutConsumingToken_WhenRequestIsNull()
    {
        var options = new HibpPasswordScreeningOptions
        {
            BaseAddress = new Uri("https://api.pwnedpasswords.com/"),
            RateLimiting = new HibpRateLimitingOptions
            {
                Enabled = true,
                TokenLimit = 1,
                TokensPerPeriod = 1,
                ReplenishmentPeriod = TimeSpan.FromMinutes(1),
                QueueLimit = 0
            }
        };
        using var limiter = new HibpOutboundRateLimiter(options);
        var inner = new StubHttpMessageHandler(_ => Ok($"{Sha1Suffix}:1"));
        var handler = new HibpRateLimitingHandler(limiter)
        {
            InnerHandler = inner
        };

        var exception = await Assert.ThrowsAsync<ArgumentNullException>(
            () => InvokeSendAsync(handler, null));

        Assert.Equal("request", exception.ParamName);

        using var invoker = new HttpMessageInvoker(handler);
        using var request = new HttpRequestMessage(
            HttpMethod.Get,
            new Uri("https://api.pwnedpasswords.com/range/ABCDE"));
        using HttpResponseMessage response = await invoker.SendAsync(
            request,
            CancellationToken.None);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(1, inner.CallCount);
    }

    private static async Task<HttpResponseMessage> InvokeSendAsync(
        DelegatingHandler handler,
        HttpRequestMessage? request)
    {
        MethodInfo method = typeof(DelegatingHandler).GetMethod(
            "SendAsync",
            BindingFlags.Instance | BindingFlags.NonPublic,
            binder: null,
            types: [typeof(HttpRequestMessage), typeof(CancellationToken)],
            modifiers: null)
            ?? throw new InvalidOperationException("DelegatingHandler.SendAsync not found.");

        try
        {
            var task = (Task<HttpResponseMessage>)method.Invoke(
                handler,
                [request!, CancellationToken.None])!;
            return await task;
        }
        catch (TargetInvocationException ex) when (ex.InnerException is not null)
        {
            ExceptionDispatchInfo.Capture(ex.InnerException).Throw();
            throw;
        }
    }

    private static ServiceProvider CreateProvider(
        HttpMessageHandler handler,
        Action<HibpPasswordScreeningOptions>? configureOptions = null,
        ILogger<HibpRateLimitingHandler>? logger = null)
    {
        var services = new ServiceCollection();
        if (logger is not null)
        {
            services.AddSingleton(logger);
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

    private static HttpResponseMessage Ok(string body) =>
        new(HttpStatusCode.OK)
        {
            Content = new StringContent(body, Encoding.UTF8)
        };

    private sealed class StubHttpMessageHandler : HttpMessageHandler
    {
        private readonly Func<HttpRequestMessage, HttpResponseMessage> _respond;

        public StubHttpMessageHandler(Func<HttpRequestMessage, HttpResponseMessage> respond)
        {
            _respond = respond;
        }

        public int CallCount { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            CallCount++;
            return Task.FromResult(_respond(request));
        }
    }
}
