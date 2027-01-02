using System.Net;
using System.Net.Http.Headers;
using System.Text;
using BreachScreening.Password;
using BreachScreening.Password.Hibp;
using BreachScreening.Password.Hibp.Cache;
using BreachScreening.Password.Hibp.Cache.Internal;
using Microsoft.Extensions.DependencyInjection;
using ZiggyCreatures.Caching.Fusion;

namespace BreachScreening.Password.Hibp.Cache.Tests.Integration;

[Collection("HibpRangeCacheMetrics")]
public sealed class CacheResilienceIntegrationTests
{
    private const string Password = "password";
    private const string Sha1Prefix = "5BAA6";
    private const string Sha1Suffix = "1E4C9B93F3F0682250B6CF8331B7EE68FD8";

    [Fact]
    public async Task RetryHandler_RetriesOutboundRequest_AndCacheRecordsFinalOutcomePerScreening()
    {
        using var capture = new MetricsCapture();
        var handler = new StubHttpMessageHandler((index, _) => index switch
        {
            0 => new HttpResponseMessage(HttpStatusCode.ServiceUnavailable),
            1 => OkWithConditionalMetadata($"{Sha1Suffix}:3", "\"etag-v1\""),
            _ => new HttpResponseMessage(HttpStatusCode.NotModified)
        });
        await using ServiceProvider provider = CreateProvider(handler, cacheFirst: false, singleToken: false, configureCache: options =>
        {
            options.Duration = TimeSpan.FromMilliseconds(50);
            options.FailSafeMaxDuration = TimeSpan.FromMinutes(1);
        });
        var service = provider.GetRequiredService<IPasswordScreeningService>();
        var cache = provider
            .GetRequiredService<IFusionCacheProvider>()
            .GetCache(HibpRangeCacheOptions.CacheName);

        PasswordScreeningResult first = await service.ScreenAsync(
            new PasswordScreeningContext(Password));
        await Task.Delay(TimeSpan.FromMilliseconds(200));
        PasswordScreeningResult second = await service.ScreenAsync(
            new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.Breached, first.Status);
        Assert.Equal(PasswordScreeningStatus.Breached, second.Status);
        Assert.Equal(3, handler.CallCount);
        Assert.Null(handler.IfNoneMatches[0]);
        Assert.Null(handler.IfNoneMatches[1]);
        Assert.Equal("\"etag-v1\"", handler.IfNoneMatches[2]);
        Assert.Equal(["miss", "revalidated"], GetCacheOutcomes(capture));

        HibpRangeCacheEntry? entry = await cache.GetOrDefaultAsync<HibpRangeCacheEntry?>(
            CacheKey,
            defaultValue: null);
        Assert.NotNull(entry);
        Assert.Equal(Encoding.UTF8.GetBytes($"{Sha1Suffix}:3"), HibpRangeCacheCompression.Decompress(entry.Body));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task CacheHandlerAlwaysRunsBeforeRateLimiter(bool cacheFirst)
    {
        using var capture = new MetricsCapture();
        var handler = new StubHttpMessageHandler((_, _) => OkWithConditionalMetadata($"{Sha1Suffix}:3", "\"etag-v1\""));
        await using ServiceProvider provider = CreateProvider(handler, cacheFirst, singleToken: true);
        var service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult first = await service.ScreenAsync(
            new PasswordScreeningContext(Password));
        PasswordScreeningResult second = await service.ScreenAsync(
            new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.Breached, first.Status);
        Assert.Equal(PasswordScreeningStatus.Breached, second.Status);
        Assert.Equal(1, handler.CallCount);
        Assert.Equal(["miss", "hit"], GetCacheOutcomes(capture));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task FreshCacheHit_DoesNotConsumeRateLimitToken(bool cacheFirst)
    {
        var handler = new StubHttpMessageHandler((_, _) => Ok($"{Sha1Suffix}:3"));
        await using ServiceProvider provider = CreateProvider(handler, cacheFirst, singleToken: true);
        var service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult first = await service.ScreenAsync(
            new PasswordScreeningContext(Password));
        PasswordScreeningResult second = await service.ScreenAsync(
            new PasswordScreeningContext(Password));
        PasswordScreeningResult third = await service.ScreenAsync(
            new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.Breached, first.Status);
        Assert.Equal(PasswordScreeningStatus.Breached, second.Status);
        Assert.Equal(PasswordScreeningStatus.Breached, third.Status);
        Assert.Equal(1, handler.CallCount);
        Assert.Null(handler.IfNoneMatches[0]);
    }

    private static string CacheKey =>
        $"{HibpRangeCacheOptions.DefaultKeyPrefix}https://api.pwnedpasswords.com/range/{Sha1Prefix}|true";

    private static List<string> GetCacheOutcomes(MetricsCapture capture) =>
        capture.LongMeasurements
            .Where(measurement => measurement.Name == "hibp_range_cache.requests")
            .Select(measurement => Assert.IsType<string>(measurement.Tags["outcome"]))
            .ToList();

    private static ServiceProvider CreateProvider(
        HttpMessageHandler handler,
        bool cacheFirst,
        bool singleToken,
        Action<HibpRangeCacheOptions>? configureCache = null)
    {
        var services = new ServiceCollection();
        if (cacheFirst)
        {
            services.AddHibpRangeCache(configureCache);
        }

        services
            .AddHibpPasswordScreening(options =>
            {
                options.BaseAddress = new Uri("https://api.pwnedpasswords.com/");
                options.UserAgent = "BreachScreening.Tests/1.0";
                if (singleToken)
                {
                    options.RateLimiting.TokenLimit = 1;
                    options.RateLimiting.TokensPerPeriod = 1;
                    options.RateLimiting.ReplenishmentPeriod = TimeSpan.FromMinutes(1);
                    options.RateLimiting.QueueLimit = 0;
                }
            })
            .ConfigurePrimaryHttpMessageHandler(() => handler)
            .AddHttpMessageHandler(static () => new RetryOnServiceUnavailableHandler());

        if (!cacheFirst)
        {
            services.AddHibpRangeCache(configureCache);
        }

        return services.BuildServiceProvider();
    }

    private static HttpResponseMessage Ok(string body) =>
        new(HttpStatusCode.OK)
        {
            Content = new StringContent(body, Encoding.UTF8)
        };

    private static HttpResponseMessage OkWithConditionalMetadata(string body, string etag)
    {
        HttpResponseMessage response = Ok(body);
        response.Headers.ETag = new EntityTagHeaderValue(etag);
        return response;
    }

    private sealed class StubHttpMessageHandler : HttpMessageHandler
    {
        private readonly object _gate = new();
        private readonly Func<int, HttpRequestMessage, HttpResponseMessage> _respond;
        private int _callCount;

        public StubHttpMessageHandler(Func<int, HttpRequestMessage, HttpResponseMessage> respond)
        {
            _respond = respond;
        }

        public int CallCount
        {
            get
            {
                lock (_gate)
                {
                    return _callCount;
                }
            }
        }

        public List<string?> IfNoneMatches { get; } = [];

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            int index;
            lock (_gate)
            {
                index = _callCount;
                _callCount++;
                IfNoneMatches.Add(
                    request.Headers.TryGetValues("If-None-Match", out IEnumerable<string>? values)
                        ? string.Join(",", values)
                        : null);
            }

            return Task.FromResult(_respond(index, request));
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
