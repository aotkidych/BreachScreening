using System.Net;
using System.Text;
using BreachScreening.Password;
using BreachScreening.Password.Hibp;
using BreachScreening.Password.Hibp.Cache;
using Microsoft.Extensions.DependencyInjection;
using ZiggyCreatures.Caching.Fusion;

namespace BreachScreening.Password.Hibp.Cache.Tests.Integration;

[Collection("HibpRangeCacheMetrics")]
public sealed class CacheConcurrencyIntegrationTests
{
    private const string Password = "password";
    private const string Sha1Prefix = "5BAA6";

    [Fact]
    public async Task ScreenAsync_CancellationDuringInFlightRequest_PropagatesAndDoesNotCache()
    {
        const int requestCount = 4;
        var allEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        int enteredCount = 0;
        var handler = new AsyncStubHttpMessageHandler(async (_, cancellationToken) =>
        {
            if (Interlocked.Increment(ref enteredCount) == requestCount)
            {
                allEntered.TrySetResult();
            }

            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
            return new HttpResponseMessage(HttpStatusCode.OK);
        });
        var services = new ServiceCollection();
        services
            .AddHibpPasswordScreening(options =>
            {
                options.BaseAddress = new Uri("https://api.pwnedpasswords.com/");
                options.UserAgent = "BreachScreening.Tests/1.0";
            })
            .ConfigurePrimaryHttpMessageHandler(() => handler);
        services.AddHibpRangeCache();
        await using ServiceProvider provider = services.BuildServiceProvider();
        var service = provider.GetRequiredService<IPasswordScreeningService>();
        var cache = provider
            .GetRequiredService<IFusionCacheProvider>()
            .GetCache(HibpRangeCacheOptions.CacheName);

        CancellationTokenSource[] sources = Enumerable.Range(0, requestCount)
            .Select(_ => new CancellationTokenSource())
            .ToArray();
        Task<PasswordScreeningResult>[] tasks = sources
            .Select(source => service.ScreenAsync(new PasswordScreeningContext(Password), source.Token))
            .ToArray();
        await allEntered.Task.WaitAsync(TimeSpan.FromSeconds(5));
        await Task.WhenAll(sources.Select(source => source.CancelAsync()));

        foreach (Task<PasswordScreeningResult> task in tasks)
        {
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => task);
        }

        Assert.Equal(requestCount, handler.CallCount);
        HibpRangeCacheEntry? entry = await cache.GetOrDefaultAsync<HibpRangeCacheEntry?>(
            $"{HibpRangeCacheOptions.DefaultKeyPrefix}https://api.pwnedpasswords.com/range/{Sha1Prefix}|true",
            defaultValue: null);
        Assert.Null(entry);

        foreach (CancellationTokenSource source in sources)
        {
            source.Dispose();
        }
    }

    private sealed class AsyncStubHttpMessageHandler : HttpMessageHandler
    {
        private readonly Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> _send;
        private int _callCount;

        public AsyncStubHttpMessageHandler(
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
