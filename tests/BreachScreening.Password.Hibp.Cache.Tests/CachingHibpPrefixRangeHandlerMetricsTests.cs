using System.Net;
using System.Net.Http.Headers;
using System.Text;
using BreachScreening.Password.Hibp.Cache;
using BreachScreening.Password.Hibp.Cache.Internal;
using Microsoft.Extensions.DependencyInjection;
using ZiggyCreatures.Caching.Fusion;

namespace BreachScreening.Password.Hibp.Cache.Tests;

[Collection("HibpRangeCacheMetrics")]
public sealed class CachingHibpPrefixRangeHandlerMetricsTests
{
    [Fact]
    public async Task SendAsync_RecordsMissThenRevalidatedWithBytesSaved()
    {
        using var capture = new MetricsCapture();
        using var metrics = new HibpRangeCacheMetrics();
        await using ServiceProvider provider = CreateProvider(options =>
        {
            options.Duration = TimeSpan.FromMilliseconds(50);
            options.FailSafeMaxDuration = TimeSpan.FromMinutes(1);
        });
        var inner = new StubHttpMessageHandler((index, _) => index == 0
            ? OkWithConditionalMetadata("Alpha:1", "\"etag-a\"")
            : new HttpResponseMessage(HttpStatusCode.NotModified));
        using var client = CreateClient(provider, inner, metrics);
        var uri = new Uri("https://example.com/range/ABCDE");

        await SendAsync(client, uri);
        await Task.Delay(TimeSpan.FromMilliseconds(200));
        await SendAsync(client, uri);

        var requests = capture.LongMeasurements
            .Where(m => m.Name == "hibp_range_cache.requests")
            .ToList();
        Assert.Equal(2, requests.Count);
        Assert.Equal("miss", requests[0].Tags["outcome"]);
        Assert.Equal("revalidated", requests[1].Tags["outcome"]);

        var bytesSaved = Assert.Single(
            capture.LongMeasurements,
            m => m.Name == "hibp_range_cache.bytes_saved");
        Assert.Equal(Encoding.UTF8.GetByteCount("Alpha:1"), bytesSaved.Value);
    }

    [Fact]
    public async Task SendAsync_RecordsMissThenRefreshed_WhenCachedEntryIsReplaced()
    {
        using var capture = new MetricsCapture();
        using var metrics = new HibpRangeCacheMetrics();
        await using ServiceProvider provider = CreateProvider(options =>
        {
            options.Duration = TimeSpan.FromMilliseconds(50);
            options.FailSafeMaxDuration = TimeSpan.FromMinutes(1);
        });
        var inner = new StubHttpMessageHandler((index, _) => index == 0
            ? OkWithConditionalMetadata("Alpha:1", "\"etag-a\"")
            : OkWithConditionalMetadata("Beta:22", "\"etag-b\""));
        using var client = CreateClient(provider, inner, metrics);
        var uri = new Uri("https://example.com/range/ABCDE");

        await SendAsync(client, uri);
        await Task.Delay(TimeSpan.FromMilliseconds(200));
        await SendAsync(client, uri);

        var requests = capture.LongMeasurements
            .Where(m => m.Name == "hibp_range_cache.requests")
            .ToList();
        Assert.Equal(2, requests.Count);
        Assert.Equal("miss", requests[0].Tags["outcome"]);
        Assert.Equal("refreshed", requests[1].Tags["outcome"]);
        Assert.DoesNotContain(
            capture.LongMeasurements,
            m => m.Name == "hibp_range_cache.bytes_saved");
    }

    [Fact]
    public async Task SendAsync_RecordsHit_WhenFreshCachedEntryHasConditionalMetadata()
    {
        using var capture = new MetricsCapture();
        using var metrics = new HibpRangeCacheMetrics();
        await using ServiceProvider provider = CreateProvider();
        var inner = new StubHttpMessageHandler((_, _) =>
            OkWithConditionalMetadata("Alpha:1", "\"etag-a\""));
        using var client = CreateClient(provider, inner, metrics);
        var uri = new Uri("https://example.com/range/ABCDE");

        await SendAsync(client, uri);
        await SendAsync(client, uri);

        Assert.Equal(1, inner.CallCount);
        var requests = capture.LongMeasurements
            .Where(m => m.Name == "hibp_range_cache.requests")
            .ToList();
        Assert.Equal(2, requests.Count);
        Assert.Equal("miss", requests[0].Tags["outcome"]);
        Assert.Equal("hit", requests[1].Tags["outcome"]);

        var bytesSaved = Assert.Single(
            capture.LongMeasurements,
            m => m.Name == "hibp_range_cache.bytes_saved");
        Assert.Equal(Encoding.UTF8.GetByteCount("Alpha:1"), bytesSaved.Value);
    }

    [Fact]
    public async Task SendAsync_RecordsMissThenHit_WhenSuccessfulResponseHasNoConditionalMetadata()
    {
        using var capture = new MetricsCapture();
        using var metrics = new HibpRangeCacheMetrics();
        await using ServiceProvider provider = CreateProvider();
        var inner = new StubHttpMessageHandler((_, _) => Ok("Alpha:1"));
        using var client = CreateClient(provider, inner, metrics);
        var uri = new Uri("https://example.com/range/ABCDE");

        await SendAsync(client, uri);
        await SendAsync(client, uri);

        var requests = capture.LongMeasurements
            .Where(m => m.Name == "hibp_range_cache.requests")
            .ToList();
        Assert.Equal(2, requests.Count);
        Assert.Equal("miss", requests[0].Tags["outcome"]);
        Assert.Equal("hit", requests[1].Tags["outcome"]);
        Assert.Equal(1, inner.CallCount);

        var bytesSaved = Assert.Single(
            capture.LongMeasurements,
            m => m.Name == "hibp_range_cache.bytes_saved");
        Assert.Equal(Encoding.UTF8.GetByteCount("Alpha:1"), bytesSaved.Value);
    }

    [Fact]
    public async Task SendAsync_RecordsBypass_ForNonGetAndUnsuccessfulResponses()
    {
        using var capture = new MetricsCapture();
        using var metrics = new HibpRangeCacheMetrics();
        await using ServiceProvider provider = CreateProvider();
        var inner = new StubHttpMessageHandler((_, _) =>
            new HttpResponseMessage(HttpStatusCode.ServiceUnavailable));
        using var client = CreateClient(provider, inner, metrics);
        var uri = new Uri("https://example.com/range/ABCDE");

        using (var request = new HttpRequestMessage(HttpMethod.Post, uri))
        using (await client.SendAsync(request))
        {
        }

        await SendAsync(client, uri);

        var requests = capture.LongMeasurements
            .Where(m => m.Name == "hibp_range_cache.requests")
            .ToList();
        Assert.Equal(2, requests.Count);
        Assert.All(requests, r => Assert.Equal("bypass", r.Tags["outcome"]));
    }

    [Fact]
    public async Task SendAsync_RecordsBypass_WhenNotModifiedWithoutCachedEntry()
    {
        using var capture = new MetricsCapture();
        using var metrics = new HibpRangeCacheMetrics();
        await using ServiceProvider provider = CreateProvider();
        var inner = new StubHttpMessageHandler((_, _) =>
            new HttpResponseMessage(HttpStatusCode.NotModified));
        using var client = CreateClient(provider, inner, metrics);

        await SendAsync(client, new Uri("https://example.com/range/ABCDE"));

        var request = Assert.Single(
            capture.LongMeasurements,
            m => m.Name == "hibp_range_cache.requests");
        Assert.Equal("bypass", request.Tags["outcome"]);
    }

    [Fact]
    public async Task SendAsync_RecordsStaleWithBytesSaved_WhenRequestFailsWithCachedEntry()
    {
        using var capture = new MetricsCapture();
        using var metrics = new HibpRangeCacheMetrics();
        await using ServiceProvider provider = CreateProvider(options =>
        {
            options.Duration = TimeSpan.FromMilliseconds(50);
            options.FailSafeMaxDuration = TimeSpan.FromMinutes(1);
        });
        var inner = new StubHttpMessageHandler((index, _) => index == 0
            ? OkWithConditionalMetadata("Alpha:1", "\"etag-a\"")
            : throw new HttpRequestException("HIBP unavailable"));
        using var client = CreateClient(provider, inner, metrics);
        var uri = new Uri("https://example.com/range/ABCDE");

        await SendAsync(client, uri);
        await Task.Delay(TimeSpan.FromMilliseconds(200));
        await SendAsync(client, uri);

        var requests = capture.LongMeasurements
            .Where(m => m.Name == "hibp_range_cache.requests")
            .ToList();
        Assert.Equal(2, requests.Count);
        Assert.Equal("miss", requests[0].Tags["outcome"]);
        Assert.Equal("stale", requests[1].Tags["outcome"]);

        var bytesSaved = Assert.Single(
            capture.LongMeasurements,
            m => m.Name == "hibp_range_cache.bytes_saved");
        Assert.Equal(Encoding.UTF8.GetByteCount("Alpha:1"), bytesSaved.Value);
    }

    [Fact]
    public async Task SendAsync_RecordsBypass_ForNullUriRequest()
    {
        using var capture = new MetricsCapture();
        using var metrics = new HibpRangeCacheMetrics();
        await using ServiceProvider provider = CreateProvider();
        var inner = new StubHttpMessageHandler((_, _) =>
            new HttpResponseMessage(HttpStatusCode.OK));
        var handler = new CachingHibpPrefixRangeHandler(
            provider.GetRequiredService<IFusionCacheProvider>(),
            metrics: metrics)
        {
            InnerHandler = inner
        };
        using var invoker = new HttpMessageInvoker(handler);
        using var request = new HttpRequestMessage(HttpMethod.Get, (Uri?)null);

        using HttpResponseMessage response = await invoker.SendAsync(
            request,
            CancellationToken.None);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var requestMetric = Assert.Single(
            capture.LongMeasurements,
            m => m.Name == "hibp_range_cache.requests");
        Assert.Equal("bypass", requestMetric.Tags["outcome"]);
        Assert.DoesNotContain(
            capture.LongMeasurements,
            m => m.Name == "hibp_range_cache.bytes_saved");
    }

    [Fact]
    public async Task SendAsync_RecordsBypass_WhenNotModifiedAfterEntryWithoutConditionalMetadataExpires()
    {
        using var capture = new MetricsCapture();
        using var metrics = new HibpRangeCacheMetrics();
        await using ServiceProvider provider = CreateProvider(options =>
        {
            options.Duration = TimeSpan.FromMilliseconds(50);
            options.FailSafeMaxDuration = TimeSpan.FromMinutes(1);
        });
        var inner = new StubHttpMessageHandler((index, _) => index == 0
            ? Ok("Alpha:1")
            : new HttpResponseMessage(HttpStatusCode.NotModified));
        using var client = CreateClient(provider, inner, metrics);
        var uri = new Uri("https://example.com/range/ABCDE");

        await SendAsync(client, uri);
        await Task.Delay(TimeSpan.FromMilliseconds(300));
        using (var request = new HttpRequestMessage(HttpMethod.Get, uri))
        using (HttpResponseMessage response = await client.SendAsync(request))
        {
            Assert.Equal(HttpStatusCode.NotModified, response.StatusCode);
        }

        Assert.Equal(2, inner.CallCount);
        var requests = capture.LongMeasurements
            .Where(m => m.Name == "hibp_range_cache.requests")
            .ToList();
        Assert.Equal(2, requests.Count);
        Assert.Equal("miss", requests[0].Tags["outcome"]);
        Assert.Equal("bypass", requests[1].Tags["outcome"]);
    }

    [Fact]
    public async Task SendAsync_RecordsRefreshed_WhenEntryWithoutConditionalMetadataExpiresAndRequestSucceeds()
    {
        using var capture = new MetricsCapture();
        using var metrics = new HibpRangeCacheMetrics();
        await using ServiceProvider provider = CreateProvider(options =>
        {
            options.Duration = TimeSpan.FromMilliseconds(50);
            options.FailSafeMaxDuration = TimeSpan.FromMinutes(1);
        });
        var inner = new StubHttpMessageHandler((index, _) => index == 0
            ? Ok("Alpha:1")
            : Ok("Beta:22"));
        using var client = CreateClient(provider, inner, metrics);
        var uri = new Uri("https://example.com/range/ABCDE");

        string firstBody = await SendAsync(client, uri);
        await Task.Delay(TimeSpan.FromMilliseconds(300));
        string secondBody = await SendAsync(client, uri);

        Assert.Equal("Alpha:1", firstBody);
        Assert.Equal("Beta:22", secondBody);
        Assert.Equal(2, inner.CallCount);
        var requests = capture.LongMeasurements
            .Where(m => m.Name == "hibp_range_cache.requests")
            .ToList();
        Assert.Equal(2, requests.Count);
        Assert.Equal("miss", requests[0].Tags["outcome"]);
        Assert.Equal("refreshed", requests[1].Tags["outcome"]);
    }

    private static ServiceProvider CreateProvider(
        Action<HibpRangeCacheOptions>? configure = null)
    {
        var services = new ServiceCollection();
        services.AddHibpRangeCache(configure);
        return services.BuildServiceProvider();
    }

    private static HttpClient CreateClient(
        ServiceProvider provider,
        HttpMessageHandler inner,
        HibpRangeCacheMetrics metrics)
    {
        var handler = new CachingHibpPrefixRangeHandler(
            provider.GetRequiredService<IFusionCacheProvider>(),
            metrics: metrics)
        {
            InnerHandler = inner
        };

        return new HttpClient(handler);
    }

    private static async Task<string> SendAsync(HttpClient client, Uri uri)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, uri);
        using HttpResponseMessage response = await client.SendAsync(request);
        return await response.Content.ReadAsStringAsync();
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
