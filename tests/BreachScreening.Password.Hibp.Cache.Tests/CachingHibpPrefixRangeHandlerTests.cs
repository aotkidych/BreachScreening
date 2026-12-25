using System.Net;
using System.Net.Http.Headers;
using System.Text;
using BreachScreening.Password.Hibp.Cache;
using BreachScreening.Password.Hibp.Cache.Internal;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using ZiggyCreatures.Caching.Fusion;

namespace BreachScreening.Password.Hibp.Cache.Tests;

public sealed class CachingHibpPrefixRangeHandlerTests
{
    [Fact]
    public void CachingHibpPrefixRangeHandler_ThrowsArgumentNullException_WhenCacheProviderIsNull()
    {
        Assert.Throws<ArgumentNullException>(() =>
            new CachingHibpPrefixRangeHandler(null!));
    }

    [Fact]
    public async Task SendAsync_KeysCacheByRequestUriAndAddPaddingHeader()
    {
        var services = new ServiceCollection();
        services.AddHibpRangeCache(options => options.KeyPrefix = "test:");
        await using ServiceProvider provider = services.BuildServiceProvider();
        var cacheProvider = provider.GetRequiredService<IFusionCacheProvider>();
        var cache = cacheProvider.GetCache(HibpRangeCacheOptions.CacheName);
        var inner = new StubHttpMessageHandler((index, _) => index switch
        {
            0 => OkWithConditionalMetadata("Alpha:1", "\"etag-a\""),
            1 => OkWithConditionalMetadata("Beta:2", "\"etag-b\""),
            _ => new HttpResponseMessage(HttpStatusCode.NotModified)
        });
        var handler = new CachingHibpPrefixRangeHandler(
            cacheProvider,
            Options.Create(new HibpRangeCacheOptions { KeyPrefix = "test:" }))
        {
            InnerHandler = inner
        };
        using var client = new HttpClient(handler);
        var uri = new Uri("https://example.com/range/ABCDE");

        string firstBody = await SendAsync(client, uri, addPadding: true);
        string secondBody = await SendAsync(client, uri, addPadding: false);
        string thirdBody = await SendAsync(client, uri, addPadding: true);

        Assert.Equal("Alpha:1", firstBody);
        Assert.Equal("Beta:2", secondBody);
        Assert.Equal("Alpha:1", thirdBody);
        Assert.Equal(2, inner.CallCount);
        Assert.Null(inner.IfNoneMatches[0]);
        Assert.Null(inner.IfNoneMatches[1]);
        Assert.Equal(2, inner.IfNoneMatches.Count);

        HibpRangeCacheEntry? padded = await cache.GetOrDefaultAsync<HibpRangeCacheEntry?>(
            $"test:{uri.AbsoluteUri}|true",
            defaultValue: null);
        HibpRangeCacheEntry? unpadded = await cache.GetOrDefaultAsync<HibpRangeCacheEntry?>(
            $"test:{uri.AbsoluteUri}|false",
            defaultValue: null);

        Assert.NotNull(padded);
        Assert.Equal("Alpha:1", Encoding.UTF8.GetString(padded.Body));
        Assert.NotNull(unpadded);
        Assert.Equal("Beta:2", Encoding.UTF8.GetString(unpadded.Body));
    }

    [Fact]
    public async Task SendAsync_ReturnsNotModified_WhenResponseIsNotModifiedWithoutCachedEntry()
    {
        var services = new ServiceCollection();
        services.AddHibpRangeCache();
        await using ServiceProvider provider = services.BuildServiceProvider();
        var cacheProvider = provider.GetRequiredService<IFusionCacheProvider>();
        var handler = new CachingHibpPrefixRangeHandler(cacheProvider)
        {
            InnerHandler = new StubHttpMessageHandler((_, _) =>
                new HttpResponseMessage(HttpStatusCode.NotModified))
        };
        using var client = new HttpClient(handler);

        using HttpResponseMessage response = await client.GetAsync(
            new Uri("https://example.com/range/ABCDE"));

        Assert.Equal(HttpStatusCode.NotModified, response.StatusCode);
    }

    [Fact]
    public async Task SendAsync_CachesAndSendsLastModified_WhenOnlyLastModifiedIsPresent()
    {
        var lastModified = new DateTimeOffset(2026, 1, 2, 3, 4, 5, TimeSpan.Zero);
        var services = new ServiceCollection();
        services.AddHibpRangeCache(options =>
        {
            options.Duration = TimeSpan.FromMilliseconds(50);
            options.FailSafeMaxDuration = TimeSpan.FromMinutes(1);
        });
        await using ServiceProvider provider = services.BuildServiceProvider();
        var cacheProvider = provider.GetRequiredService<IFusionCacheProvider>();
        var cache = cacheProvider.GetCache(HibpRangeCacheOptions.CacheName);
        var inner = new StubHttpMessageHandler((index, _) => index == 0
            ? OkWithLastModified("Alpha:1", lastModified)
            : new HttpResponseMessage(HttpStatusCode.NotModified));
        var handler = new CachingHibpPrefixRangeHandler(cacheProvider)
        {
            InnerHandler = inner
        };
        using var client = new HttpClient(handler);
        var uri = new Uri("https://example.com/range/ABCDE");

        string firstBody = await SendAsync(client, uri, addPadding: false);
        await Task.Delay(TimeSpan.FromMilliseconds(200));
        string secondBody = await SendAsync(client, uri, addPadding: false);

        Assert.Equal("Alpha:1", firstBody);
        Assert.Equal("Alpha:1", secondBody);
        Assert.Equal(2, inner.CallCount);
        Assert.Null(inner.IfNoneMatches[0]);
        Assert.Null(inner.IfNoneMatches[1]);
        Assert.Null(inner.IfModifiedSinces[0]);
        Assert.Equal(lastModified, inner.IfModifiedSinces[1]);

        HibpRangeCacheEntry? entry = await cache.GetOrDefaultAsync<HibpRangeCacheEntry?>(
            $"{HibpRangeCacheOptions.DefaultKeyPrefix}{uri.AbsoluteUri}|false",
            defaultValue: null);
        Assert.NotNull(entry);
        Assert.Null(entry.ETag);
        Assert.Equal(lastModified, entry.LastModified);
    }

    [Fact]
    public async Task SendAsync_PassesThroughNonGetAndNullUriRequests()
    {
        var services = new ServiceCollection();
        services.AddHibpRangeCache();
        await using ServiceProvider provider = services.BuildServiceProvider();
        var cacheProvider = provider.GetRequiredService<IFusionCacheProvider>();
        var inner = new StubHttpMessageHandler((_, _) => new HttpResponseMessage(HttpStatusCode.OK));
        var handler = new CachingHibpPrefixRangeHandler(cacheProvider)
        {
            InnerHandler = inner
        };
        using var invoker = new HttpMessageInvoker(handler);

        using var nonGetRequest = new HttpRequestMessage(
            HttpMethod.Post,
            new Uri("https://example.com/range/ABCDE"));
        using HttpResponseMessage nonGetResponse = await invoker.SendAsync(
            nonGetRequest,
            CancellationToken.None);

        using var nullUriRequest = new HttpRequestMessage(HttpMethod.Get, (Uri?)null);
        using HttpResponseMessage nullUriResponse = await invoker.SendAsync(
            nullUriRequest,
            CancellationToken.None);

        Assert.Equal(HttpStatusCode.OK, nonGetResponse.StatusCode);
        Assert.Equal(HttpStatusCode.OK, nullUriResponse.StatusCode);
        Assert.Equal(2, inner.CallCount);
    }

    [Fact]
    public async Task SendAsync_PassesThroughUnsuccessfulResponse_WithoutCaching()
    {
        var services = new ServiceCollection();
        services.AddHibpRangeCache();
        await using ServiceProvider provider = services.BuildServiceProvider();
        var cacheProvider = provider.GetRequiredService<IFusionCacheProvider>();
        var cache = cacheProvider.GetCache(HibpRangeCacheOptions.CacheName);
        var inner = new StubHttpMessageHandler((_, _) =>
            new HttpResponseMessage(HttpStatusCode.ServiceUnavailable));
        var handler = new CachingHibpPrefixRangeHandler(cacheProvider)
        {
            InnerHandler = inner
        };
        using var client = new HttpClient(handler);
        var uri = new Uri("https://example.com/range/ABCDE");

        using HttpResponseMessage response = await client.GetAsync(uri);

        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.Equal(1, inner.CallCount);
        HibpRangeCacheEntry? entry = await cache.GetOrDefaultAsync<HibpRangeCacheEntry?>(
            $"{HibpRangeCacheOptions.DefaultKeyPrefix}{uri.AbsoluteUri}|false",
            defaultValue: null);
        Assert.Null(entry);
    }

    [Fact]
    public async Task SendAsync_ThrowsHttpRequestException_WhenResponseBodyExceedsMaximumSize()
    {
        var services = new ServiceCollection();
        services.AddHibpRangeCache();
        await using ServiceProvider provider = services.BuildServiceProvider();
        var cacheProvider = provider.GetRequiredService<IFusionCacheProvider>();
        var cache = cacheProvider.GetCache(HibpRangeCacheOptions.CacheName);
        var inner = new StubHttpMessageHandler((_, _) =>
        {
            var response = new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new ByteArrayContent(
                    new byte[CachingHibpPrefixRangeHandler.MaxResponseBodyBytes + 1])
            };
            response.Headers.ETag = new EntityTagHeaderValue("\"etag\"");
            return response;
        });
        var handler = new CachingHibpPrefixRangeHandler(cacheProvider)
        {
            InnerHandler = inner
        };
        using var client = new HttpClient(handler);
        var uri = new Uri("https://example.com/range/ABCDE");

        await Assert.ThrowsAsync<HttpRequestException>(
            () => SendAsync(client, uri, addPadding: false));

        HibpRangeCacheEntry? entry = await cache.GetOrDefaultAsync<HibpRangeCacheEntry?>(
            $"{HibpRangeCacheOptions.DefaultKeyPrefix}{uri.AbsoluteUri}|false",
            defaultValue: null);
        Assert.Null(entry);
    }

    [Fact]
    public async Task SendAsync_RejectsContentLengthAboveMaximum_WithoutReadingBody()
    {
        var services = new ServiceCollection();
        services.AddHibpRangeCache();
        await using ServiceProvider provider = services.BuildServiceProvider();
        var cacheProvider = provider.GetRequiredService<IFusionCacheProvider>();
        UnreadableContent? content = null;
        var inner = new StubHttpMessageHandler((_, _) =>
        {
            content = new UnreadableContent();
            content.Headers.ContentLength = CachingHibpPrefixRangeHandler.MaxResponseBodyBytes + 1;
            var response = new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = content
            };
            response.Headers.ETag = new EntityTagHeaderValue("\"etag\"");
            return response;
        });
        var handler = new CachingHibpPrefixRangeHandler(cacheProvider)
        {
            InnerHandler = inner
        };
        using var client = new HttpClient(handler);

        await Assert.ThrowsAsync<HttpRequestException>(() =>
            SendAsync(client, new Uri("https://example.com/range/ABCDE"), addPadding: false));

        Assert.NotNull(content);
        Assert.False(content.ReadAttempted);
    }

    [Fact]
    public async Task SendAsync_AcceptsResponseBodyAtExactMaximumSize()
    {
        var services = new ServiceCollection();
        services.AddHibpRangeCache();
        await using ServiceProvider provider = services.BuildServiceProvider();
        var cacheProvider = provider.GetRequiredService<IFusionCacheProvider>();
        var inner = new StubHttpMessageHandler((_, _) =>
        {
            var response = new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new ByteArrayContent(
                    new byte[CachingHibpPrefixRangeHandler.MaxResponseBodyBytes])
            };
            response.Headers.ETag = new EntityTagHeaderValue("\"etag\"");
            return response;
        });
        var handler = new CachingHibpPrefixRangeHandler(cacheProvider)
        {
            InnerHandler = inner
        };
        using var client = new HttpClient(handler);

        using HttpResponseMessage response = await client.GetAsync(
            new Uri("https://example.com/range/ABCDE"));
        byte[] body = await response.Content.ReadAsByteArrayAsync();

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(CachingHibpPrefixRangeHandler.MaxResponseBodyBytes, body.Length);
    }

    [Fact]
    public async Task SendAsync_ThrowsHttpRequestException_WhenStreamedBodyExceedsMaximumSizeWithoutContentLength()
    {
        var services = new ServiceCollection();
        services.AddHibpRangeCache();
        await using ServiceProvider provider = services.BuildServiceProvider();
        var cacheProvider = provider.GetRequiredService<IFusionCacheProvider>();
        var inner = new StubHttpMessageHandler((_, _) =>
        {
            var response = new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new UnknownLengthOversizedContent()
            };
            response.Headers.ETag = new EntityTagHeaderValue("\"etag\"");
            return response;
        });
        var handler = new CachingHibpPrefixRangeHandler(cacheProvider)
        {
            InnerHandler = inner
        };
        using var client = new HttpClient(handler);

        await Assert.ThrowsAsync<HttpRequestException>(() =>
            SendAsync(client, new Uri("https://example.com/range/ABCDE"), addPadding: false));
    }

    [Fact]
    public async Task SendAsync_ServesCachedBody_WhenRequestThrowsHttpRequestException()
    {
        var services = new ServiceCollection();
        services.AddHibpRangeCache(options =>
        {
            options.Duration = TimeSpan.FromMilliseconds(50);
            options.FailSafeMaxDuration = TimeSpan.FromMinutes(1);
        });
        await using ServiceProvider provider = services.BuildServiceProvider();
        var cacheProvider = provider.GetRequiredService<IFusionCacheProvider>();
        var cache = cacheProvider.GetCache(HibpRangeCacheOptions.CacheName);
        var inner = new StubHttpMessageHandler((index, _) => index switch
        {
            0 => OkWithConditionalMetadata("Alpha:1", "\"etag-a\""),
            1 => throw new HttpRequestException("HIBP unavailable"),
            _ => new HttpResponseMessage(HttpStatusCode.NotModified)
        });
        var handler = new CachingHibpPrefixRangeHandler(cacheProvider)
        {
            InnerHandler = inner
        };
        using var client = new HttpClient(handler);
        var uri = new Uri("https://example.com/range/ABCDE");

        string firstBody = await SendAsync(client, uri, addPadding: false);
        await Task.Delay(TimeSpan.FromMilliseconds(200));
        string secondBody = await SendAsync(client, uri, addPadding: false);
        string thirdBody = await SendAsync(client, uri, addPadding: false);

        Assert.Equal("Alpha:1", firstBody);
        Assert.Equal("Alpha:1", secondBody);
        Assert.Equal("Alpha:1", thirdBody);
        Assert.Equal(3, inner.CallCount);
        Assert.Null(inner.IfNoneMatches[0]);
        Assert.Equal("\"etag-a\"", inner.IfNoneMatches[1]);
        Assert.Equal("\"etag-a\"", inner.IfNoneMatches[2]);

        HibpRangeCacheEntry? entry = await cache.GetOrDefaultAsync<HibpRangeCacheEntry?>(
            $"{HibpRangeCacheOptions.DefaultKeyPrefix}{uri.AbsoluteUri}|false",
            defaultValue: null);
        Assert.NotNull(entry);
        Assert.Equal("Alpha:1", Encoding.UTF8.GetString(entry.Body));
    }

    [Fact]
    public async Task SendAsync_ServesCachedBody_WhenRequestThrowsIOException()
    {
        var services = new ServiceCollection();
        services.AddHibpRangeCache(options =>
        {
            options.Duration = TimeSpan.FromMilliseconds(50);
            options.FailSafeMaxDuration = TimeSpan.FromMinutes(1);
        });
        await using ServiceProvider provider = services.BuildServiceProvider();
        var cacheProvider = provider.GetRequiredService<IFusionCacheProvider>();
        var cache = cacheProvider.GetCache(HibpRangeCacheOptions.CacheName);
        var inner = new StubHttpMessageHandler((index, _) => index switch
        {
            0 => OkWithConditionalMetadata("Alpha:1", "\"etag-a\""),
            1 => throw new IOException("connection reset"),
            _ => new HttpResponseMessage(HttpStatusCode.NotModified)
        });
        var handler = new CachingHibpPrefixRangeHandler(cacheProvider)
        {
            InnerHandler = inner
        };
        using var client = new HttpClient(handler);
        var uri = new Uri("https://example.com/range/ABCDE");

        string firstBody = await SendAsync(client, uri, addPadding: false);
        await Task.Delay(TimeSpan.FromMilliseconds(200));
        string secondBody = await SendAsync(client, uri, addPadding: false);
        string thirdBody = await SendAsync(client, uri, addPadding: false);

        Assert.Equal("Alpha:1", firstBody);
        Assert.Equal("Alpha:1", secondBody);
        Assert.Equal("Alpha:1", thirdBody);
        Assert.Equal(3, inner.CallCount);
        Assert.Null(inner.IfNoneMatches[0]);
        Assert.Equal("\"etag-a\"", inner.IfNoneMatches[1]);
        Assert.Equal("\"etag-a\"", inner.IfNoneMatches[2]);

        HibpRangeCacheEntry? entry = await cache.GetOrDefaultAsync<HibpRangeCacheEntry?>(
            $"{HibpRangeCacheOptions.DefaultKeyPrefix}{uri.AbsoluteUri}|false",
            defaultValue: null);
        Assert.NotNull(entry);
        Assert.Equal("Alpha:1", Encoding.UTF8.GetString(entry.Body));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task SendAsync_ServesCachedBody_WhenResponseBodyReadFailsMidStream(
        bool throwHttpRequestException)
    {
        var services = new ServiceCollection();
        services.AddHibpRangeCache(options =>
        {
            options.Duration = TimeSpan.FromMilliseconds(50);
            options.FailSafeMaxDuration = TimeSpan.FromMinutes(1);
        });
        await using ServiceProvider provider = services.BuildServiceProvider();
        var cacheProvider = provider.GetRequiredService<IFusionCacheProvider>();
        Exception failure = throwHttpRequestException
            ? new HttpRequestException("connection reset")
            : new IOException("connection reset");
        var inner = new StubHttpMessageHandler((index, _) => index == 0
            ? OkWithConditionalMetadata("Alpha:1", "\"etag-a\"")
            : new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StreamContent(new FailingReadStream(failure))
            });
        var handler = new CachingHibpPrefixRangeHandler(cacheProvider)
        {
            InnerHandler = inner
        };
        using var client = new HttpClient(handler);
        var uri = new Uri("https://example.com/range/ABCDE");

        string firstBody = await SendAsync(client, uri, addPadding: false);
        await Task.Delay(TimeSpan.FromMilliseconds(200));
        string secondBody = await SendAsync(client, uri, addPadding: false);

        Assert.Equal("Alpha:1", firstBody);
        Assert.Equal("Alpha:1", secondBody);
        Assert.Equal(2, inner.CallCount);
        Assert.Null(inner.IfNoneMatches[0]);
        Assert.Equal("\"etag-a\"", inner.IfNoneMatches[1]);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task SendAsync_PropagatesTransportException_WhenCancellationRequestedDuringRequest(
        bool throwIOException)
    {
        var services = new ServiceCollection();
        services.AddHibpRangeCache(options =>
        {
            options.Duration = TimeSpan.FromMilliseconds(50);
            options.FailSafeMaxDuration = TimeSpan.FromMinutes(1);
        });
        await using ServiceProvider provider = services.BuildServiceProvider();
        var cacheProvider = provider.GetRequiredService<IFusionCacheProvider>();
        using var cts = new CancellationTokenSource();
        var inner = new StubHttpMessageHandler((index, _) => index switch
        {
            0 => OkWithConditionalMetadata("Alpha:1", "\"etag-a\""),
            _ => CancelAndThrow(cts, throwIOException)
        });
        var handler = new CachingHibpPrefixRangeHandler(cacheProvider)
        {
            InnerHandler = inner
        };
        using var invoker = new HttpMessageInvoker(handler);
        var uri = new Uri("https://example.com/range/ABCDE");

        using var firstRequest = new HttpRequestMessage(HttpMethod.Get, uri);
        firstRequest.Headers.Add("Add-Padding", "false");
        using HttpResponseMessage firstResponse = await invoker.SendAsync(
            firstRequest,
            CancellationToken.None);
        Assert.Equal(HttpStatusCode.OK, firstResponse.StatusCode);
        await Task.Delay(TimeSpan.FromMilliseconds(200));

        using var secondRequest = new HttpRequestMessage(HttpMethod.Get, uri);
        secondRequest.Headers.Add("Add-Padding", "false");
        Exception exception = await Assert.ThrowsAnyAsync<Exception>(
            () => invoker.SendAsync(secondRequest, cts.Token));

        if (throwIOException)
        {
            Assert.IsType<IOException>(exception);
        }
        else
        {
            Assert.IsType<HttpRequestException>(exception);
        }

        Assert.Equal(2, inner.CallCount);
    }

    [Fact]
    public async Task SendAsync_PassesThroughUnsuccessfulResponse_WhenCachedEntryExists()
    {
        var services = new ServiceCollection();
        services.AddHibpRangeCache(options =>
        {
            options.Duration = TimeSpan.FromMilliseconds(50);
            options.FailSafeMaxDuration = TimeSpan.FromMinutes(1);
        });
        await using ServiceProvider provider = services.BuildServiceProvider();
        var cacheProvider = provider.GetRequiredService<IFusionCacheProvider>();
        var cache = cacheProvider.GetCache(HibpRangeCacheOptions.CacheName);
        var inner = new StubHttpMessageHandler((index, _) => index == 0
            ? OkWithConditionalMetadata("Alpha:1", "\"etag-a\"")
            : new HttpResponseMessage(HttpStatusCode.ServiceUnavailable));
        var handler = new CachingHibpPrefixRangeHandler(cacheProvider)
        {
            InnerHandler = inner
        };
        using var client = new HttpClient(handler);
        var uri = new Uri("https://example.com/range/ABCDE");

        string firstBody = await SendAsync(client, uri, addPadding: false);
        await Task.Delay(TimeSpan.FromMilliseconds(200));
        using HttpResponseMessage response = await client.GetAsync(uri);

        Assert.Equal("Alpha:1", firstBody);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.Equal(2, inner.CallCount);
        HibpRangeCacheEntry? entry = await cache.GetOrDefaultAsync<HibpRangeCacheEntry?>(
            $"{HibpRangeCacheOptions.DefaultKeyPrefix}{uri.AbsoluteUri}|false",
            defaultValue: null);
        Assert.NotNull(entry);
        Assert.Equal("Alpha:1", Encoding.UTF8.GetString(entry.Body));
    }

    [Fact]
    public async Task SendAsync_PropagatesHttpRequestException_WhenBodyExceedsMaximumSizeWithCachedEntry()
    {
        var services = new ServiceCollection();
        services.AddHibpRangeCache(options =>
        {
            options.Duration = TimeSpan.FromMilliseconds(50);
            options.FailSafeMaxDuration = TimeSpan.FromMinutes(1);
        });
        await using ServiceProvider provider = services.BuildServiceProvider();
        var cacheProvider = provider.GetRequiredService<IFusionCacheProvider>();
        var cache = cacheProvider.GetCache(HibpRangeCacheOptions.CacheName);
        var inner = new StubHttpMessageHandler((index, _) => index == 0
            ? OkWithConditionalMetadata("Alpha:1", "\"etag-a\"")
            : new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new ByteArrayContent(
                    new byte[CachingHibpPrefixRangeHandler.MaxResponseBodyBytes + 1])
            });
        var handler = new CachingHibpPrefixRangeHandler(cacheProvider)
        {
            InnerHandler = inner
        };
        using var client = new HttpClient(handler);
        var uri = new Uri("https://example.com/range/ABCDE");

        string firstBody = await SendAsync(client, uri, addPadding: false);
        await Task.Delay(TimeSpan.FromMilliseconds(200));
        await Assert.ThrowsAsync<HttpRequestException>(
            () => SendAsync(client, uri, addPadding: false));

        Assert.Equal("Alpha:1", firstBody);
        Assert.Equal(2, inner.CallCount);
        HibpRangeCacheEntry? entry = await cache.GetOrDefaultAsync<HibpRangeCacheEntry?>(
            $"{HibpRangeCacheOptions.DefaultKeyPrefix}{uri.AbsoluteUri}|false",
            defaultValue: null);
        Assert.NotNull(entry);
        Assert.Equal("Alpha:1", Encoding.UTF8.GetString(entry.Body));
    }

    [Fact]
    public async Task SendAsync_PropagatesHttpRequestException_WhenStreamedBodyExceedsMaximumSizeWithCachedEntry()
    {
        var services = new ServiceCollection();
        services.AddHibpRangeCache(options =>
        {
            options.Duration = TimeSpan.FromMilliseconds(50);
            options.FailSafeMaxDuration = TimeSpan.FromMinutes(1);
        });
        await using ServiceProvider provider = services.BuildServiceProvider();
        var cacheProvider = provider.GetRequiredService<IFusionCacheProvider>();
        var cache = cacheProvider.GetCache(HibpRangeCacheOptions.CacheName);
        var inner = new StubHttpMessageHandler((index, _) => index == 0
            ? OkWithConditionalMetadata("Alpha:1", "\"etag-a\"")
            : new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new UnknownLengthOversizedContent()
            });
        var handler = new CachingHibpPrefixRangeHandler(cacheProvider)
        {
            InnerHandler = inner
        };
        using var client = new HttpClient(handler);
        var uri = new Uri("https://example.com/range/ABCDE");

        string firstBody = await SendAsync(client, uri, addPadding: false);
        await Task.Delay(TimeSpan.FromMilliseconds(200));
        await Assert.ThrowsAsync<HttpRequestException>(
            () => SendAsync(client, uri, addPadding: false));

        Assert.Equal("Alpha:1", firstBody);
        Assert.Equal(2, inner.CallCount);
        HibpRangeCacheEntry? entry = await cache.GetOrDefaultAsync<HibpRangeCacheEntry?>(
            $"{HibpRangeCacheOptions.DefaultKeyPrefix}{uri.AbsoluteUri}|false",
            defaultValue: null);
        Assert.NotNull(entry);
        Assert.Equal("Alpha:1", Encoding.UTF8.GetString(entry.Body));
    }

    [Fact]
    public async Task SendAsync_PropagatesHttpRequestException_WhenRequestThrowsWithoutCachedEntry()
    {
        var services = new ServiceCollection();
        services.AddHibpRangeCache();
        await using ServiceProvider provider = services.BuildServiceProvider();
        var cacheProvider = provider.GetRequiredService<IFusionCacheProvider>();
        var inner = new StubHttpMessageHandler((_, _) =>
            throw new HttpRequestException("HIBP unavailable"));
        var handler = new CachingHibpPrefixRangeHandler(cacheProvider)
        {
            InnerHandler = inner
        };
        using var client = new HttpClient(handler);

        await Assert.ThrowsAsync<HttpRequestException>(() =>
            SendAsync(client, new Uri("https://example.com/range/ABCDE"), addPadding: false));
    }

    [Fact]
    public async Task SendAsync_ServesExpiredCachedBody_WhenRequestThrowsWithinRetentionWindow()
    {
        var services = new ServiceCollection();
        services.AddHibpRangeCache(options =>
        {
            options.Duration = TimeSpan.FromMilliseconds(50);
            options.FailSafeMaxDuration = TimeSpan.FromMinutes(1);
        });
        await using ServiceProvider provider = services.BuildServiceProvider();
        var cacheProvider = provider.GetRequiredService<IFusionCacheProvider>();
        var inner = new StubHttpMessageHandler((index, _) => index == 0
            ? OkWithConditionalMetadata("Alpha:1", "\"etag-a\"")
            : throw new HttpRequestException("HIBP unavailable"));
        var handler = new CachingHibpPrefixRangeHandler(cacheProvider)
        {
            InnerHandler = inner
        };
        using var client = new HttpClient(handler);
        var uri = new Uri("https://example.com/range/ABCDE");

        string firstBody = await SendAsync(client, uri, addPadding: false);
        await Task.Delay(TimeSpan.FromMilliseconds(300));
        string secondBody = await SendAsync(client, uri, addPadding: false);

        Assert.Equal("Alpha:1", firstBody);
        Assert.Equal("Alpha:1", secondBody);
        Assert.Equal(2, inner.CallCount);
        Assert.Null(inner.IfNoneMatches[0]);
        Assert.Equal("\"etag-a\"", inner.IfNoneMatches[1]);
    }

    [Fact]
    public async Task SendAsync_SendsBothEtagAndLastModified_WhenCachedEntryHasBothConditionalMetadata()
    {
        var lastModified = new DateTimeOffset(2026, 1, 2, 3, 4, 5, TimeSpan.Zero);
        var services = new ServiceCollection();
        services.AddHibpRangeCache(options =>
        {
            options.Duration = TimeSpan.FromMilliseconds(50);
            options.FailSafeMaxDuration = TimeSpan.FromMinutes(1);
        });
        await using ServiceProvider provider = services.BuildServiceProvider();
        var cacheProvider = provider.GetRequiredService<IFusionCacheProvider>();
        var cache = cacheProvider.GetCache(HibpRangeCacheOptions.CacheName);
        var inner = new StubHttpMessageHandler((index, _) => index == 0
            ? OkWithBothConditionalMetadata("Alpha:1", "\"etag-a\"", lastModified)
            : new HttpResponseMessage(HttpStatusCode.NotModified));
        var handler = new CachingHibpPrefixRangeHandler(cacheProvider)
        {
            InnerHandler = inner
        };
        using var client = new HttpClient(handler);
        var uri = new Uri("https://example.com/range/ABCDE");

        string firstBody = await SendAsync(client, uri, addPadding: false);
        await Task.Delay(TimeSpan.FromMilliseconds(200));
        string secondBody = await SendAsync(client, uri, addPadding: false);

        Assert.Equal("Alpha:1", firstBody);
        Assert.Equal("Alpha:1", secondBody);
        Assert.Equal(2, inner.CallCount);
        Assert.Null(inner.IfNoneMatches[0]);
        Assert.Equal("\"etag-a\"", inner.IfNoneMatches[1]);
        Assert.Null(inner.IfModifiedSinces[0]);
        Assert.Equal(lastModified, inner.IfModifiedSinces[1]);

        HibpRangeCacheEntry? entry = await cache.GetOrDefaultAsync<HibpRangeCacheEntry?>(
            $"{HibpRangeCacheOptions.DefaultKeyPrefix}{uri.AbsoluteUri}|false",
            defaultValue: null);
        Assert.NotNull(entry);
        Assert.Equal("\"etag-a\"", entry.ETag);
        Assert.Equal(lastModified, entry.LastModified);
    }

    [Fact]
    public async Task SendAsync_UsesAddPaddingHeaderValuesInCacheKey()
    {
        var services = new ServiceCollection();
        services.AddHibpRangeCache();
        await using ServiceProvider provider = services.BuildServiceProvider();
        var cacheProvider = provider.GetRequiredService<IFusionCacheProvider>();
        var cache = cacheProvider.GetCache(HibpRangeCacheOptions.CacheName);
        var inner = new StubHttpMessageHandler((index, _) => index switch
        {
            0 => OkWithConditionalMetadata("Alpha:1", "\"etag-a\""),
            _ => OkWithConditionalMetadata("Beta:2", "\"etag-b\"")
        });
        var handler = new CachingHibpPrefixRangeHandler(cacheProvider)
        {
            InnerHandler = inner
        };
        using var client = new HttpClient(handler);
        var uri = new Uri("https://example.com/range/ABCDE");

        using (var falseRequest = new HttpRequestMessage(HttpMethod.Get, uri))
        {
            falseRequest.Headers.TryAddWithoutValidation("Add-Padding", "false");
            using HttpResponseMessage response = await client.SendAsync(falseRequest);
            Assert.Equal("Alpha:1", await response.Content.ReadAsStringAsync());
        }

        using (var multiValueRequest = new HttpRequestMessage(HttpMethod.Get, uri))
        {
            multiValueRequest.Headers.TryAddWithoutValidation(
                "Add-Padding",
                new[] { "true", "false" });
            using HttpResponseMessage response = await client.SendAsync(multiValueRequest);
            Assert.Equal("Beta:2", await response.Content.ReadAsStringAsync());
        }

        Assert.Equal(2, inner.CallCount);
        HibpRangeCacheEntry? explicitFalse = await cache.GetOrDefaultAsync<HibpRangeCacheEntry?>(
            $"{HibpRangeCacheOptions.DefaultKeyPrefix}{uri.AbsoluteUri}|false",
            defaultValue: null);
        HibpRangeCacheEntry? multiValue = await cache.GetOrDefaultAsync<HibpRangeCacheEntry?>(
            $"{HibpRangeCacheOptions.DefaultKeyPrefix}{uri.AbsoluteUri}|true,false",
            defaultValue: null);
        Assert.NotNull(explicitFalse);
        Assert.Equal("Alpha:1", Encoding.UTF8.GetString(explicitFalse.Body));
        Assert.NotNull(multiValue);
        Assert.Equal("Beta:2", Encoding.UTF8.GetString(multiValue.Body));
    }

    [Fact]
    public async Task SendAsync_ServesFreshCachedBodyWithConditionalMetadata_WithoutHttpRequest()
    {
        var services = new ServiceCollection();
        services.AddHibpRangeCache();
        await using ServiceProvider provider = services.BuildServiceProvider();
        var cacheProvider = provider.GetRequiredService<IFusionCacheProvider>();
        var inner = new StubHttpMessageHandler((index, _) => index == 0
            ? OkWithConditionalMetadata("Alpha:1", "\"etag-a\"")
            : OkWithConditionalMetadata("Beta:22", "\"etag-b\""));
        var handler = new CachingHibpPrefixRangeHandler(cacheProvider)
        {
            InnerHandler = inner
        };
        using var client = new HttpClient(handler);
        var uri = new Uri("https://example.com/range/ABCDE");

        string firstBody = await SendAsync(client, uri, addPadding: false);
        string secondBody = await SendAsync(client, uri, addPadding: false);

        Assert.Equal("Alpha:1", firstBody);
        Assert.Equal("Alpha:1", secondBody);
        Assert.Equal(1, inner.CallCount);
        Assert.Null(inner.IfNoneMatches[0]);
        Assert.Single(inner.IfNoneMatches);
    }

    private static async Task<string> SendAsync(HttpClient client, Uri uri, bool addPadding)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, uri);
        if (addPadding)
        {
            request.Headers.Add("Add-Padding", "true");
        }

        using HttpResponseMessage response = await client.SendAsync(request);
        return await response.Content.ReadAsStringAsync();
    }

    private static HttpResponseMessage OkWithConditionalMetadata(string body, string etag)
    {
        var response = new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent(body, Encoding.UTF8)
        };
        response.Headers.ETag = new EntityTagHeaderValue(etag);
        return response;
    }

    private static HttpResponseMessage OkWithLastModified(string body, DateTimeOffset lastModified)
    {
        var response = new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent(body, Encoding.UTF8)
        };
        response.Content.Headers.LastModified = lastModified;
        return response;
    }

    private static HttpResponseMessage OkWithBothConditionalMetadata(
        string body,
        string etag,
        DateTimeOffset lastModified)
    {
        HttpResponseMessage response = OkWithLastModified(body, lastModified);
        response.Headers.ETag = new EntityTagHeaderValue(etag);
        return response;
    }

    private sealed class UnknownLengthOversizedContent : HttpContent
    {
        protected override async Task SerializeToStreamAsync(Stream stream, TransportContext? context)
        {
            byte[] chunk = new byte[16 * 1024];
            int remaining = CachingHibpPrefixRangeHandler.MaxResponseBodyBytes + 1;
            while (remaining > 0)
            {
                int count = Math.Min(chunk.Length, remaining);
                await stream.WriteAsync(chunk.AsMemory(0, count));
                remaining -= count;
            }
        }

        protected override bool TryComputeLength(out long length)
        {
            length = 0;
            return false;
        }
    }

    private static HttpResponseMessage CancelAndThrow(
        CancellationTokenSource cts,
        bool throwIOException = false)
    {
        cts.Cancel();
        if (throwIOException)
        {
            throw new IOException("HIBP unavailable after cancellation");
        }

        throw new HttpRequestException("HIBP unavailable after cancellation");
    }

    private sealed class UnreadableContent : HttpContent
    {
        public bool ReadAttempted { get; private set; }

        protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context)
        {
            ReadAttempted = true;
            throw new InvalidOperationException("Response body should not be read.");
        }

        protected override bool TryComputeLength(out long length)
        {
            length = 0;
            return false;
        }
    }

    private sealed class StubHttpMessageHandler : HttpMessageHandler
    {
        private readonly Func<int, HttpRequestMessage, HttpResponseMessage> _respond;

        public StubHttpMessageHandler(Func<int, HttpRequestMessage, HttpResponseMessage> respond)
        {
            _respond = respond;
        }

        public int CallCount { get; private set; }

        public List<string?> IfNoneMatches { get; } = [];

        public List<DateTimeOffset?> IfModifiedSinces { get; } = [];

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            int index = CallCount;
            CallCount++;
            IfNoneMatches.Add(
                request.Headers.TryGetValues("If-None-Match", out IEnumerable<string>? values)
                    ? string.Join(",", values)
                    : null);
            IfModifiedSinces.Add(request.Headers.IfModifiedSince);

            return Task.FromResult(_respond(index, request));
        }
    }
}
