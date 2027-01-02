using System.Net;
using System.Text;
using BreachScreening.Password;
using BreachScreening.Password.Hibp;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Http;
using Polly;
using Polly.CircuitBreaker;
using Polly.RateLimiting;
using Polly.Timeout;

namespace BreachScreening.Password.Hibp.Tests.Integration;

[Collection("HibpMetrics")]
public sealed class ResiliencePipelineIntegrationTests
{
    private const string Password = "password";
    private const string Sha1Suffix = "1E4C9B93F3F0682250B6CF8331B7EE68FD8";

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ScreenAsync_ConsumesTokenPerAttempt_WhenStandardResilienceRetries(
        bool registerResilienceBeforeScreening)
    {
        var sequence = new Queue<Func<HttpResponseMessage>>(
            [
                () => new HttpResponseMessage(HttpStatusCode.ServiceUnavailable),
                () => Ok($"{Sha1Suffix}:1"),
                () => Ok($"{Sha1Suffix}:1")
            ]);
        var handler = new StubHttpMessageHandler(
            (_, _) => Task.FromResult(sequence.Dequeue()()));
        var services = new ServiceCollection();
        if (registerResilienceBeforeScreening)
        {
            ConfigureResilience();
        }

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
        if (!registerResilienceBeforeScreening)
        {
            ConfigureResilience();
        }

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

        void ConfigureResilience()
        {
            services
                .AddHttpClient(HibpPasswordScreeningServiceCollectionExtensions.HttpClientName)
                .AddStandardResilienceHandler(options =>
                {
                    options.Retry.MaxRetryAttempts = 1;
                    options.Retry.Delay = TimeSpan.Zero;
                    options.Retry.BackoffType = DelayBackoffType.Constant;
                });
        }
    }

    [Fact]
    public async Task ScreenAsync_ReturnsTimeout_WhenHostResilienceTimeoutRejectsRequest()
    {
        var handler = new StubHttpMessageHandler(async (_, cancellationToken) =>
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
            throw new InvalidOperationException("Unreachable.");
        });
        await using ServiceProvider provider = CreateProvider(
            handler,
            options =>
            {
                options.Timeout = TimeSpan.FromSeconds(10);
                options.ExceptionFailureReasonMapper = MapPollyException;
            },
            builder => builder.AddStandardResilienceHandler(options =>
            {
                options.TotalRequestTimeout.Timeout = TimeSpan.FromMilliseconds(300);
                options.AttemptTimeout.Timeout = TimeSpan.FromMilliseconds(100);
                options.Retry.MaxRetryAttempts = 1;
                options.Retry.Delay = TimeSpan.Zero;
            }));
        var service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult result = await service.ScreenAsync(
            new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.NotVerified, result.Status);
        Assert.Equal(PasswordScreeningFailureReasons.Timeout, result.FailureReason);
    }

    [Fact]
    public async Task ScreenAsync_ReturnsUnavailable_WhenHostResilienceCircuitIsOpen()
    {
        var handler = new StubHttpMessageHandler(
            (_, _) => Task.FromException<HttpResponseMessage>(new BrokenCircuitException()));
        await using ServiceProvider provider = CreateProvider(
            handler,
            options => options.ExceptionFailureReasonMapper = MapPollyException);
        var service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult result = await service.ScreenAsync(
            new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.NotVerified, result.Status);
        Assert.Equal(PasswordScreeningFailureReasons.Unavailable, result.FailureReason);
    }

    [Fact]
    public async Task ScreenAsync_ReturnsRateLimited_WhenHostResilienceRateLimiterRejectsRequest()
    {
        var handler = new StubHttpMessageHandler(
            (_, _) => Task.FromException<HttpResponseMessage>(new RateLimiterRejectedException()));
        await using ServiceProvider provider = CreateProvider(
            handler,
            options => options.ExceptionFailureReasonMapper = MapPollyException);
        var service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult result = await service.ScreenAsync(
            new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.NotVerified, result.Status);
        Assert.Equal(PasswordScreeningFailureReasons.RateLimited, result.FailureReason);
    }

    [Fact]
    public async Task ScreenAsync_ReturnsTimeout_WhenHandlerThrowsTimeoutException()
    {
        var handler = new StubHttpMessageHandler(
            (_, _) => Task.FromException<HttpResponseMessage>(new TimeoutException()));
        await using ServiceProvider provider = CreateProvider(handler);
        var service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult result = await service.ScreenAsync(
            new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.NotVerified, result.Status);
        Assert.Equal(PasswordScreeningFailureReasons.Timeout, result.FailureReason);
    }

    [Fact]
    public async Task ScreenAsync_MapsCustomException_WhenConfiguredMapperReturnsFailureReason()
    {
        var handler = new StubHttpMessageHandler(
            (_, _) => Task.FromException<HttpResponseMessage>(new CustomResilienceException()));
        await using ServiceProvider provider = CreateProvider(
            handler,
            options => options.ExceptionFailureReasonMapper =
                exception => exception is CustomResilienceException
                    ? PasswordScreeningFailureReasons.Unavailable
                    : null);
        var service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult result = await service.ScreenAsync(
            new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.NotVerified, result.Status);
        Assert.Equal(PasswordScreeningFailureReasons.Unavailable, result.FailureReason);
    }

    [Fact]
    public async Task ScreenAsync_PropagatesUnmappedException_WhenMapperReturnsNull()
    {
        var handler = new StubHttpMessageHandler(
            (_, _) => Task.FromException<HttpResponseMessage>(new CustomResilienceException()));
        await using ServiceProvider provider = CreateProvider(
            handler,
            options => options.ExceptionFailureReasonMapper = _ => null);
        var service = provider.GetRequiredService<IPasswordScreeningService>();

        await Assert.ThrowsAsync<CustomResilienceException>(() => service.ScreenAsync(
            new PasswordScreeningContext(Password)));
    }

    private static string? MapPollyException(Exception exception) => exception switch
    {
        TimeoutRejectedException => PasswordScreeningFailureReasons.Timeout,
        RateLimiterRejectedException => PasswordScreeningFailureReasons.RateLimited,
        ExecutionRejectedException => PasswordScreeningFailureReasons.Unavailable,
        _ => null
    };

    private static HttpResponseMessage Ok(string body) =>
        new(HttpStatusCode.OK)
        {
            Content = new StringContent(body, Encoding.UTF8)
        };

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

    private sealed class CustomResilienceException : Exception;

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
