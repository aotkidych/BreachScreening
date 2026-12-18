using System.Net;
using System.Net.Http.Headers;
using System.Text;
using BenchmarkDotNet.Attributes;
using BreachScreening.Password.Hibp.Cache;
using BreachScreening.Password.Hibp.Cache.Internal;
using Microsoft.Extensions.DependencyInjection;
using ZiggyCreatures.Caching.Fusion;

namespace BreachScreening.Benchmarks;

[MemoryDiagnoser]
public class CacheHandlerBenchmarks
{
    private const string HitPrefix = "AAAAA";
    private const string StalePrefix = "BBBBB";
    private const string RefreshPrefix = "CCCCC";

    private readonly byte[] _body = Encoding.UTF8.GetBytes(BuildResponseBody());
    private ServiceProvider _provider = null!;
    private CachingHibpRangeHandler _handler = null!;
    private HttpClient _client = null!;

    [GlobalSetup]
    public async Task Setup()
    {
        var services = new ServiceCollection();
        services.AddHibpRangeCache();
        _provider = services.BuildServiceProvider();
        var cacheProvider = _provider.GetRequiredService<IFusionCacheProvider>();
        IFusionCache cache = cacheProvider.GetCache(HibpRangeCacheOptions.CacheName);

        await cache.SetAsync(
            Key(HitPrefix),
            new HibpRangeCacheEntry { Body = _body });
        await cache.SetAsync(
            Key(StalePrefix),
            new HibpRangeCacheEntry { Body = _body, ETag = "\"etag-v1\"" });
        await cache.SetAsync(
            Key(RefreshPrefix),
            new HibpRangeCacheEntry { Body = _body, ETag = "\"etag-v1\"" });

        _handler = new CachingHibpRangeHandler(cacheProvider)
        {
            InnerHandler = new ScriptedHandler(_body)
        };
        _client = new HttpClient(_handler);
    }

    [GlobalCleanup]
    public void Cleanup()
    {
        _client.Dispose();
        _provider.Dispose();
    }

    [Benchmark]
    public async Task CacheHit()
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, Uri(HitPrefix));
        using HttpResponseMessage response = await _client.SendAsync(
            request,
            HttpCompletionOption.ResponseHeadersRead,
            CancellationToken.None);
    }

    [Benchmark]
    public async Task CacheStale()
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, Uri(StalePrefix));
        using HttpResponseMessage response = await _client.SendAsync(
            request,
            HttpCompletionOption.ResponseHeadersRead,
            CancellationToken.None);
    }

    [Benchmark]
    public async Task CacheRefresh()
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, Uri(RefreshPrefix));
        using HttpResponseMessage response = await _client.SendAsync(
            request,
            HttpCompletionOption.ResponseHeadersRead,
            CancellationToken.None);
    }

    private static string BuildResponseBody()
    {
        var builder = new StringBuilder(100_000);
        while (builder.Length < 100_000)
        {
            builder.Append("00000000000000000000000000000000000:0\r\n");
        }

        return builder.ToString();
    }

    private static string Key(string prefix) =>
        $"{HibpRangeCacheOptions.DefaultKeyPrefix}{Uri(prefix)}|false";

    private static string Uri(string prefix) =>
        $"https://api.pwnedpasswords.com/range/{prefix}";

    private sealed class ScriptedHandler(byte[] body) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            string path = request.RequestUri!.AbsolutePath;
            if (path.EndsWith($"/{HitPrefix}", StringComparison.Ordinal))
            {
                throw new InvalidOperationException(
                    "The cache hit benchmark unexpectedly called the primary handler.");
            }

            if (path.EndsWith($"/{StalePrefix}", StringComparison.Ordinal))
            {
                throw new HttpRequestException("Simulated HIBP outage.");
            }

            var response = new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new ByteArrayContent(body)
            };
            response.Headers.ETag = new EntityTagHeaderValue("\"etag-v1\"");
            return Task.FromResult(response);
        }
    }
}
