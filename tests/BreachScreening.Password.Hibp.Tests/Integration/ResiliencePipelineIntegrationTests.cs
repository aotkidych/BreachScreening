using System.Net;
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

        public StubHttpMessageHandler(
            Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> send)
        {
            _send = send;
        }

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken) =>
            _send(request, cancellationToken);
    }
}
