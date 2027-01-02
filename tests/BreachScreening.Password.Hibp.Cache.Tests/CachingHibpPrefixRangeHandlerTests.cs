using System.Buffers.Binary;
using System.IO.Compression;
using System.Net;
using System.Net.Http.Headers;
using System.Text;
using BreachScreening.Password.Hibp.Cache;
using BreachScreening.Password.Hibp.Cache.Internal;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using ZiggyCreatures.Caching.Fusion;

namespace BreachScreening.Password.Hibp.Cache.Tests;

public sealed class CachingHibpPrefixRangeHandlerTests
{
    // Default SHA-1 range requests have a 5-character prefix and 35-character suffix.
    private static readonly string AlphaBody = $"{new string('A', 35)}:1";
    private static readonly string BetaBody = $"{new string('B', 35)}:2";
    private static readonly string Beta22Body = $"{new string('B', 35)}:22";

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
            0 => OkWithConditionalMetadata(AlphaBody, "\"etag-a\""),
            1 => OkWithConditionalMetadata(BetaBody, "\"etag-b\""),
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

        Assert.Equal(AlphaBody, firstBody);
        Assert.Equal(BetaBody, secondBody);
        Assert.Equal(AlphaBody, thirdBody);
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
        Assert.Equal(AlphaBody, Encoding.UTF8.GetString(HibpRangeCacheCompression.Decompress(padded.Body)));
        Assert.NotNull(unpadded);
        Assert.Equal(BetaBody, Encoding.UTF8.GetString(HibpRangeCacheCompression.Decompress(unpadded.Body)));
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
            ? OkWithLastModified(AlphaBody, lastModified)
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

        Assert.Equal(AlphaBody, firstBody);
        Assert.Equal(AlphaBody, secondBody);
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
    public async Task SendAsync_ThrowsInvalidDataException_WhenStreamEndsBeforeDeclaredContentLength()
    {
        var services = new ServiceCollection();
        services.AddHibpRangeCache();
        await using ServiceProvider provider = services.BuildServiceProvider();
        var cacheProvider = provider.GetRequiredService<IFusionCacheProvider>();
        var cache = cacheProvider.GetCache(HibpRangeCacheOptions.CacheName);
        var inner = new StubHttpMessageHandler((_, _) =>
            new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new KnownLengthContent(
                    Encoding.UTF8.GetBytes(AlphaBody),
                    declaredLength: Encoding.UTF8.GetByteCount(AlphaBody) + 10)
            });
        var handler = new CachingHibpPrefixRangeHandler(cacheProvider)
        {
            InnerHandler = inner
        };
        using var client = new HttpClient(handler);
        var uri = new Uri("https://example.com/range/ABCDE");

        await Assert.ThrowsAsync<InvalidDataException>(() =>
            SendAsync(client, uri, addPadding: false));
        Assert.Equal(1, inner.CallCount);
        HibpRangeCacheEntry? entry = await cache.GetOrDefaultAsync<HibpRangeCacheEntry?>(
            $"{HibpRangeCacheOptions.DefaultKeyPrefix}{uri.AbsoluteUri}|false",
            defaultValue: null);
        Assert.Null(entry);
    }

    [Fact]
    public async Task SendAsync_ThrowsInvalidDataException_WhenStreamExceedsDeclaredContentLength()
    {
        var services = new ServiceCollection();
        services.AddHibpRangeCache();
        await using ServiceProvider provider = services.BuildServiceProvider();
        var cacheProvider = provider.GetRequiredService<IFusionCacheProvider>();
        byte[] body = Encoding.UTF8.GetBytes($"{AlphaBody}\nextra");
        var inner = new StubHttpMessageHandler((_, _) =>
            new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new KnownLengthContent(
                    body,
                    declaredLength: Encoding.UTF8.GetByteCount(AlphaBody))
            });
        var handler = new CachingHibpPrefixRangeHandler(cacheProvider)
        {
            InnerHandler = inner
        };
        using var client = new HttpClient(handler);

        await Assert.ThrowsAsync<InvalidDataException>(() =>
            SendAsync(client, new Uri("https://example.com/range/ABCDE"), addPadding: false));
        Assert.Equal(1, inner.CallCount);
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
            0 => OkWithConditionalMetadata(AlphaBody, "\"etag-a\""),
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

        Assert.Equal(AlphaBody, firstBody);
        Assert.Equal(AlphaBody, secondBody);
        Assert.Equal(AlphaBody, thirdBody);
        Assert.Equal(3, inner.CallCount);
        Assert.Null(inner.IfNoneMatches[0]);
        Assert.Equal("\"etag-a\"", inner.IfNoneMatches[1]);
        Assert.Equal("\"etag-a\"", inner.IfNoneMatches[2]);

        HibpRangeCacheEntry? entry = await cache.GetOrDefaultAsync<HibpRangeCacheEntry?>(
            $"{HibpRangeCacheOptions.DefaultKeyPrefix}{uri.AbsoluteUri}|false",
            defaultValue: null);
        Assert.NotNull(entry);
        Assert.Equal(AlphaBody, Encoding.UTF8.GetString(HibpRangeCacheCompression.Decompress(entry.Body)));
    }

    [Fact]
    public async Task SendAsync_ServesCompressedStaleBody_WhenRequestThrowsHttpRequestException()
    {
        string body = string.Concat(
            Enumerable.Repeat($"{new string('A', 35)}:1\r\n", 1_000));
        byte[] stored = HibpRangeCacheCompression.Compress(
            Encoding.UTF8.GetBytes(body),
            HibpRangeCacheCompressionSettings.Default);
        Assert.True(HibpRangeCacheCompression.IsCompressed(stored));

        var services = new ServiceCollection();
        services.AddHibpRangeCache(options =>
        {
            options.Duration = TimeSpan.FromMilliseconds(50);
            options.FailSafeMaxDuration = TimeSpan.FromMinutes(1);
        });
        await using ServiceProvider provider = services.BuildServiceProvider();
        var cacheProvider = provider.GetRequiredService<IFusionCacheProvider>();
        var cache = cacheProvider.GetCache(HibpRangeCacheOptions.CacheName);
        Uri uri = new("https://example.com/range/ABCDE");
        await cache.SetAsync(
            $"{HibpRangeCacheOptions.DefaultKeyPrefix}{uri.AbsoluteUri}|false",
            new HibpRangeCacheEntry { Body = stored, ETag = "\"etag-a\"" });
        await Task.Delay(TimeSpan.FromMilliseconds(200));

        var inner = new StubHttpMessageHandler((_, _) =>
            throw new HttpRequestException("HIBP unavailable"));
        var handler = new CachingHibpPrefixRangeHandler(cacheProvider)
        {
            InnerHandler = inner
        };
        using var client = new HttpClient(handler);

        string responseBody = await SendAsync(client, uri, addPadding: false);

        Assert.Equal(body, responseBody);
        Assert.Equal(1, inner.CallCount);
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
            0 => OkWithConditionalMetadata(AlphaBody, "\"etag-a\""),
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

        Assert.Equal(AlphaBody, firstBody);
        Assert.Equal(AlphaBody, secondBody);
        Assert.Equal(AlphaBody, thirdBody);
        Assert.Equal(3, inner.CallCount);
        Assert.Null(inner.IfNoneMatches[0]);
        Assert.Equal("\"etag-a\"", inner.IfNoneMatches[1]);
        Assert.Equal("\"etag-a\"", inner.IfNoneMatches[2]);

        HibpRangeCacheEntry? entry = await cache.GetOrDefaultAsync<HibpRangeCacheEntry?>(
            $"{HibpRangeCacheOptions.DefaultKeyPrefix}{uri.AbsoluteUri}|false",
            defaultValue: null);
        Assert.NotNull(entry);
        Assert.Equal(AlphaBody, Encoding.UTF8.GetString(HibpRangeCacheCompression.Decompress(entry.Body)));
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
            ? OkWithConditionalMetadata(AlphaBody, "\"etag-a\"")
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

        Assert.Equal(AlphaBody, firstBody);
        Assert.Equal(AlphaBody, secondBody);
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
            0 => OkWithConditionalMetadata(AlphaBody, "\"etag-a\""),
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
            ? OkWithConditionalMetadata(AlphaBody, "\"etag-a\"")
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

        Assert.Equal(AlphaBody, firstBody);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.Equal(2, inner.CallCount);
        HibpRangeCacheEntry? entry = await cache.GetOrDefaultAsync<HibpRangeCacheEntry?>(
            $"{HibpRangeCacheOptions.DefaultKeyPrefix}{uri.AbsoluteUri}|false",
            defaultValue: null);
        Assert.NotNull(entry);
        Assert.Equal(AlphaBody, Encoding.UTF8.GetString(HibpRangeCacheCompression.Decompress(entry.Body)));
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
            ? OkWithConditionalMetadata(AlphaBody, "\"etag-a\"")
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

        Assert.Equal(AlphaBody, firstBody);
        Assert.Equal(2, inner.CallCount);
        HibpRangeCacheEntry? entry = await cache.GetOrDefaultAsync<HibpRangeCacheEntry?>(
            $"{HibpRangeCacheOptions.DefaultKeyPrefix}{uri.AbsoluteUri}|false",
            defaultValue: null);
        Assert.NotNull(entry);
        Assert.Equal(AlphaBody, Encoding.UTF8.GetString(HibpRangeCacheCompression.Decompress(entry.Body)));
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
            ? OkWithConditionalMetadata(AlphaBody, "\"etag-a\"")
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

        Assert.Equal(AlphaBody, firstBody);
        Assert.Equal(2, inner.CallCount);
        HibpRangeCacheEntry? entry = await cache.GetOrDefaultAsync<HibpRangeCacheEntry?>(
            $"{HibpRangeCacheOptions.DefaultKeyPrefix}{uri.AbsoluteUri}|false",
            defaultValue: null);
        Assert.NotNull(entry);
        Assert.Equal(AlphaBody, Encoding.UTF8.GetString(HibpRangeCacheCompression.Decompress(entry.Body)));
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
            ? OkWithConditionalMetadata(AlphaBody, "\"etag-a\"")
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

        Assert.Equal(AlphaBody, firstBody);
        Assert.Equal(AlphaBody, secondBody);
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
            ? OkWithBothConditionalMetadata(AlphaBody, "\"etag-a\"", lastModified)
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

        Assert.Equal(AlphaBody, firstBody);
        Assert.Equal(AlphaBody, secondBody);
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
            0 => OkWithConditionalMetadata(AlphaBody, "\"etag-a\""),
            _ => OkWithConditionalMetadata(BetaBody, "\"etag-b\"")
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
            Assert.Equal(AlphaBody, await response.Content.ReadAsStringAsync());
        }

        using (var multiValueRequest = new HttpRequestMessage(HttpMethod.Get, uri))
        {
            multiValueRequest.Headers.TryAddWithoutValidation(
                "Add-Padding",
                new[] { "true", "false" });
            using HttpResponseMessage response = await client.SendAsync(multiValueRequest);
            Assert.Equal(BetaBody, await response.Content.ReadAsStringAsync());
        }

        Assert.Equal(2, inner.CallCount);
        HibpRangeCacheEntry? explicitFalse = await cache.GetOrDefaultAsync<HibpRangeCacheEntry?>(
            $"{HibpRangeCacheOptions.DefaultKeyPrefix}{uri.AbsoluteUri}|false",
            defaultValue: null);
        HibpRangeCacheEntry? multiValue = await cache.GetOrDefaultAsync<HibpRangeCacheEntry?>(
            $"{HibpRangeCacheOptions.DefaultKeyPrefix}{uri.AbsoluteUri}|true,false",
            defaultValue: null);
        Assert.NotNull(explicitFalse);
        Assert.Equal(AlphaBody, Encoding.UTF8.GetString(HibpRangeCacheCompression.Decompress(explicitFalse.Body)));
        Assert.NotNull(multiValue);
        Assert.Equal(BetaBody, Encoding.UTF8.GetString(HibpRangeCacheCompression.Decompress(multiValue.Body)));
    }

    [Fact]
    public async Task SendAsync_ServesFreshCachedBodyWithConditionalMetadata_WithoutHttpRequest()
    {
        var services = new ServiceCollection();
        services.AddHibpRangeCache();
        await using ServiceProvider provider = services.BuildServiceProvider();
        var cacheProvider = provider.GetRequiredService<IFusionCacheProvider>();
        var inner = new StubHttpMessageHandler((index, _) => index == 0
            ? OkWithConditionalMetadata(AlphaBody, "\"etag-a\"")
            : OkWithConditionalMetadata(Beta22Body, "\"etag-b\""));
        var handler = new CachingHibpPrefixRangeHandler(cacheProvider)
        {
            InnerHandler = inner
        };
        using var client = new HttpClient(handler);
        var uri = new Uri("https://example.com/range/ABCDE");

        string firstBody = await SendAsync(client, uri, addPadding: false);
        string secondBody = await SendAsync(client, uri, addPadding: false);

        Assert.Equal(AlphaBody, firstBody);
        Assert.Equal(AlphaBody, secondBody);
        Assert.Equal(1, inner.CallCount);
        Assert.Null(inner.IfNoneMatches[0]);
        Assert.Single(inner.IfNoneMatches);
    }

    public static TheoryData<string> InvalidRangeBodies => new()
    {
        string.Empty,
        "<html>error</html>",
        "ABC:1",
        $"{new string('Z', 35)}:1",
        $"{new string('A', 35)}:",
        $"{new string('A', 35)}:12x",
        $"{new string('A', 35)}:-1",
        $"{new string('A', 35)}:99999999999999999999",
        $"{new string('A', 129)}:1",
    };

    [Fact]
    public async Task SendAsync_LeavesNewerCacheEntryUntouched_WhenConcurrentRefreshWinsBeforeNotModified()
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
        Uri uri = new("https://example.com/range/ABCDE");
        string cacheKey = $"{HibpRangeCacheOptions.DefaultKeyPrefix}{uri.AbsoluteUri}|false";
        await cache.SetAsync(
            cacheKey,
            new HibpRangeCacheEntry
            {
                Body = Encoding.UTF8.GetBytes(AlphaBody),
                ETag = "\"old\""
            });
        await Task.Delay(TimeSpan.FromMilliseconds(120));

        var inner = new AsyncStubHttpMessageHandler(async (_, _) =>
        {
            await cache.SetAsync(
                cacheKey,
                new HibpRangeCacheEntry
                {
                    Body = Encoding.UTF8.GetBytes(BetaBody),
                    ETag = "\"new\""
                });
            return new HttpResponseMessage(HttpStatusCode.NotModified);
        });
        var handler = new CachingHibpPrefixRangeHandler(cacheProvider)
        {
            InnerHandler = inner
        };
        using var client = new HttpClient(handler);

        string body = await SendAsync(client, uri, addPadding: false);

        Assert.Equal(AlphaBody, body);
        Assert.Equal(1, inner.CallCount);
        HibpRangeCacheEntry? entry = await cache.GetOrDefaultAsync<HibpRangeCacheEntry?>(
            cacheKey,
            defaultValue: null);
        Assert.NotNull(entry);
        Assert.Equal("\"new\"", entry.ETag);
        Assert.Equal(
            BetaBody,
            Encoding.UTF8.GetString(HibpRangeCacheCompression.Decompress(entry.Body)));
    }

    public static TheoryData<string> InvalidCachedEntryKinds => new()
    {
        "null-body",
        "empty-body",
        "oversized-raw-body",
        "truncated-gzip",
        "corrupt-gzip-crc",
        "oversized-gzip-isize",
        "wrong-suffix-length",
        "non-hex-suffix",
        "compressed-malformed-body",
        "invalid-etag",
    };

    [Theory]
    [MemberData(nameof(InvalidCachedEntryKinds))]
    public async Task SendAsync_IgnoresInvalidCachedEntry_AndRefetchesFromHibp(string kind)
    {
        var services = new ServiceCollection();
        services.AddHibpRangeCache();
        await using ServiceProvider provider = services.BuildServiceProvider();
        var cacheProvider = provider.GetRequiredService<IFusionCacheProvider>();
        var cache = cacheProvider.GetCache(HibpRangeCacheOptions.CacheName);
        Uri uri = new("https://example.com/range/ABCDE");
        string cacheKey = $"{HibpRangeCacheOptions.DefaultKeyPrefix}{uri.AbsoluteUri}|false";
        await cache.SetAsync(cacheKey, CreateInvalidCachedEntry(kind));
        var inner = new StubHttpMessageHandler((_, _) =>
            new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(AlphaBody, Encoding.UTF8)
            });
        var handler = new CachingHibpPrefixRangeHandler(cacheProvider)
        {
            InnerHandler = inner
        };
        using var client = new HttpClient(handler);

        string body = await SendAsync(client, uri, addPadding: false);

        Assert.Equal(AlphaBody, body);
        Assert.Equal(1, inner.CallCount);
        HibpRangeCacheEntry? entry = await cache.GetOrDefaultAsync<HibpRangeCacheEntry?>(
            cacheKey,
            defaultValue: null);
        Assert.NotNull(entry);
        Assert.Equal(
            AlphaBody,
            Encoding.UTF8.GetString(HibpRangeCacheCompression.Decompress(entry.Body)));
    }

    [Fact]
    public async Task SendAsync_DoesNotServeStaleInvalidCachedEntry_WhenTransportFails()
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
        Uri uri = new("https://example.com/range/ABCDE");
        string cacheKey = $"{HibpRangeCacheOptions.DefaultKeyPrefix}{uri.AbsoluteUri}|false";
        await cache.SetAsync(cacheKey, CreateInvalidCachedEntry("corrupt-gzip-crc"));
        var inner = new StubHttpMessageHandler((_, _) =>
            throw new HttpRequestException("HIBP unavailable"));
        var handler = new CachingHibpPrefixRangeHandler(cacheProvider)
        {
            InnerHandler = inner
        };
        using var client = new HttpClient(handler);
        await Task.Delay(TimeSpan.FromMilliseconds(120));

        await Assert.ThrowsAsync<HttpRequestException>(
            () => SendAsync(client, uri, addPadding: false));
        Assert.Equal(1, inner.CallCount);
    }

    [Theory]
    [InlineData("compressed-malformed-body", "Ignoring malformed cached HIBP range response.", 2002)]
    [InlineData("corrupt-gzip-crc", "Ignoring invalid cached HIBP range response.", 2003)]
    public async Task SendAsync_LogsInvalidCachedEntryWarningOnce_WhenInvalidEntryRemainsCached(
        string kind,
        string expectedMessage,
        int expectedEventId)
    {
        var services = new ServiceCollection();
        services.AddHibpRangeCache();
        await using ServiceProvider provider = services.BuildServiceProvider();
        var cacheProvider = provider.GetRequiredService<IFusionCacheProvider>();
        var cache = cacheProvider.GetCache(HibpRangeCacheOptions.CacheName);
        Uri uri = new("https://example.com/range/ABCDE");
        string cacheKey = $"{HibpRangeCacheOptions.DefaultKeyPrefix}{uri.AbsoluteUri}|false";
        await cache.SetAsync(cacheKey, CreateInvalidCachedEntry(kind));
        var inner = new StubHttpMessageHandler((_, _) =>
            new HttpResponseMessage(HttpStatusCode.ServiceUnavailable));
        var logger = new RecordingLogger<CachingHibpPrefixRangeHandler>();
        var handler = new CachingHibpPrefixRangeHandler(cacheProvider, logger: logger)
        {
            InnerHandler = inner
        };
        using var client = new HttpClient(handler);

        await SendAsync(client, uri, addPadding: false);
        await SendAsync(client, uri, addPadding: false);

        Assert.Equal(2, inner.CallCount);
        LogEntry warning = Assert.Single(logger.Entries);
        Assert.Equal(LogLevel.Warning, warning.Level);
        Assert.Equal(expectedEventId, warning.EventId.Id);
        Assert.Equal(expectedMessage, warning.Message);
    }

    [Fact]
    public async Task SendAsync_LogsInvalidStaleEntryWarningOnce_WhenInvalidEntryRemainsCached()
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
        Uri uri = new("https://example.com/range/ABCDE");
        string cacheKey = $"{HibpRangeCacheOptions.DefaultKeyPrefix}{uri.AbsoluteUri}|false";
        await cache.SetAsync(cacheKey, CreateInvalidCachedEntry("corrupt-gzip-crc"));
        var inner = new StubHttpMessageHandler((_, _) =>
            new HttpResponseMessage(HttpStatusCode.ServiceUnavailable));
        var logger = new RecordingLogger<CachingHibpPrefixRangeHandler>();
        var handler = new CachingHibpPrefixRangeHandler(cacheProvider, logger: logger)
        {
            InnerHandler = inner
        };
        using var client = new HttpClient(handler);
        await Task.Delay(TimeSpan.FromMilliseconds(200));

        await SendAsync(client, uri, addPadding: false);
        await SendAsync(client, uri, addPadding: false);

        Assert.Equal(2, inner.CallCount);
        LogEntry warning = Assert.Single(logger.Entries);
        Assert.Equal(LogLevel.Warning, warning.Level);
        Assert.Equal(2003, warning.EventId.Id);
        Assert.Equal("Ignoring invalid cached HIBP range response.", warning.Message);
    }

    [Fact]
    public async Task SendAsync_LogsWarningAgain_WhenInvalidCacheEntryIsReplaced()
    {
        var services = new ServiceCollection();
        services.AddHibpRangeCache();
        await using ServiceProvider provider = services.BuildServiceProvider();
        var cacheProvider = provider.GetRequiredService<IFusionCacheProvider>();
        var cache = cacheProvider.GetCache(HibpRangeCacheOptions.CacheName);
        Uri uri = new("https://example.com/range/ABCDE");
        string cacheKey = $"{HibpRangeCacheOptions.DefaultKeyPrefix}{uri.AbsoluteUri}|false";
        await cache.SetAsync(cacheKey, CreateInvalidCachedEntry("compressed-malformed-body"));
        var inner = new StubHttpMessageHandler((_, _) =>
            new HttpResponseMessage(HttpStatusCode.ServiceUnavailable));
        var logger = new RecordingLogger<CachingHibpPrefixRangeHandler>();
        var handler = new CachingHibpPrefixRangeHandler(cacheProvider, logger: logger)
        {
            InnerHandler = inner
        };
        using var client = new HttpClient(handler);

        await SendAsync(client, uri, addPadding: false);
        await cache.SetAsync(cacheKey, CreateInvalidCachedEntry("compressed-malformed-body"));
        await SendAsync(client, uri, addPadding: false);

        Assert.Equal(2, inner.CallCount);
        Assert.Equal(2, logger.Entries.Count);
        Assert.All(
            logger.Entries,
            entry =>
            {
                Assert.Equal(LogLevel.Warning, entry.Level);
                Assert.Equal(2002, entry.EventId.Id);
            });
    }

    private static HibpRangeCacheEntry CreateInvalidCachedEntry(string kind)
    {
        if (kind == "invalid-etag")
        {
            return new HibpRangeCacheEntry
            {
                Body = Encoding.UTF8.GetBytes(AlphaBody),
                ETag = "bad\r\nInjected: true"
            };
        }

        byte[]? body = kind switch
        {
            "null-body" => null,
            "empty-body" => [],
            "oversized-raw-body" => new byte[CachingHibpPrefixRangeHandler.MaxResponseBodyBytes + 1],
            "truncated-gzip" => [0x1F, 0x8B],
            "corrupt-gzip-crc" => CorruptGzipCrc(),
            "oversized-gzip-isize" => CreateGzipWithOversizedIsize(),
            "wrong-suffix-length" => Encoding.UTF8.GetBytes("ABC:1"),
            "non-hex-suffix" => Encoding.UTF8.GetBytes($"{new string('Z', 35)}:1"),
            "compressed-malformed-body" => HibpRangeCacheCompression.Compress(
                Encoding.UTF8.GetBytes(new string('X', 200)),
                HibpRangeCacheCompressionSettings.Default),
            _ => throw new ArgumentOutOfRangeException(nameof(kind)),
        };

        return new HibpRangeCacheEntry { Body = body! };
    }

    private static byte[] CorruptGzipCrc()
    {
        byte[] compressed = HibpRangeCacheCompression.Compress(
            Encoding.UTF8.GetBytes(AlphaBody),
            HibpRangeCacheCompressionSettings.Default);
        Assert.True(HibpRangeCacheCompression.IsCompressed(compressed));
        compressed[^8] ^= 0xFF;
        return compressed;
    }

    private static byte[] CreateGzipWithOversizedIsize()
    {
        byte[] compressed = HibpRangeCacheCompression.Compress(
            Encoding.UTF8.GetBytes(AlphaBody),
            HibpRangeCacheCompressionSettings.Default);
        Assert.True(HibpRangeCacheCompression.IsCompressed(compressed));
        BinaryPrimitives.WriteUInt32LittleEndian(
            compressed.AsSpan(compressed.Length - 4),
            (uint)CachingHibpPrefixRangeHandler.MaxResponseBodyBytes + 1);
        return compressed;
    }

    [Theory]
    [InlineData(HttpStatusCode.NoContent)]
    [InlineData(HttpStatusCode.PartialContent)]
    public async Task SendAsync_PassesThroughNonOkSuccessResponse_WithoutCaching(
        HttpStatusCode statusCode)
    {
        var services = new ServiceCollection();
        services.AddHibpRangeCache();
        await using ServiceProvider provider = services.BuildServiceProvider();
        var cacheProvider = provider.GetRequiredService<IFusionCacheProvider>();
        var cache = cacheProvider.GetCache(HibpRangeCacheOptions.CacheName);
        var inner = new StubHttpMessageHandler((_, _) =>
            new HttpResponseMessage(statusCode)
            {
                Content = new StringContent(AlphaBody, Encoding.UTF8)
            });
        var handler = new CachingHibpPrefixRangeHandler(cacheProvider)
        {
            InnerHandler = inner
        };
        using var client = new HttpClient(handler);
        var uri = new Uri("https://example.com/range/ABCDE");

        using HttpResponseMessage first = await client.GetAsync(uri);
        using HttpResponseMessage second = await client.GetAsync(uri);

        Assert.Equal(statusCode, first.StatusCode);
        Assert.Equal(statusCode, second.StatusCode);
        Assert.Equal(2, inner.CallCount);
        HibpRangeCacheEntry? entry = await cache.GetOrDefaultAsync<HibpRangeCacheEntry?>(
            $"{HibpRangeCacheOptions.DefaultKeyPrefix}{uri.AbsoluteUri}|false",
            defaultValue: null);
        Assert.Null(entry);
    }

    [Theory]
    [MemberData(nameof(InvalidRangeBodies))]
    public async Task SendAsync_PassesThroughEmptyOrMalformedOkResponse_WithoutCaching(string body)
    {
        var services = new ServiceCollection();
        services.AddHibpRangeCache();
        await using ServiceProvider provider = services.BuildServiceProvider();
        var cacheProvider = provider.GetRequiredService<IFusionCacheProvider>();
        var cache = cacheProvider.GetCache(HibpRangeCacheOptions.CacheName);
        var inner = new StubHttpMessageHandler((_, _) =>
            new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(body, Encoding.UTF8)
            });
        var handler = new CachingHibpPrefixRangeHandler(cacheProvider)
        {
            InnerHandler = inner
        };
        using var client = new HttpClient(handler);
        Uri uri = new("https://example.com/range/ABCDE");

        string firstBody = await SendAsync(client, uri, addPadding: false);
        string secondBody = await SendAsync(client, uri, addPadding: false);

        Assert.Equal(body, firstBody);
        Assert.Equal(body, secondBody);
        Assert.Equal(2, inner.CallCount);
        HibpRangeCacheEntry? entry = await cache.GetOrDefaultAsync<HibpRangeCacheEntry?>(
            $"{HibpRangeCacheOptions.DefaultKeyPrefix}{uri.AbsoluteUri}|false",
            defaultValue: null);
        Assert.Null(entry);
    }

    [Fact]
    public async Task SendAsync_CachesValidNtlmModeBody()
    {
        var services = new ServiceCollection();
        services.AddHibpRangeCache();
        await using ServiceProvider provider = services.BuildServiceProvider();
        var cacheProvider = provider.GetRequiredService<IFusionCacheProvider>();
        string ntlmBody = $"{new string('A', 27)}:1";
        var inner = new StubHttpMessageHandler((_, _) =>
            new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(ntlmBody, Encoding.UTF8)
            });
        var handler = new CachingHibpPrefixRangeHandler(cacheProvider)
        {
            InnerHandler = inner
        };
        using var client = new HttpClient(handler);
        Uri uri = new("https://example.com/range/ABCDE?mode=ntlm");

        string firstBody = await SendAsync(client, uri, addPadding: false);
        string secondBody = await SendAsync(client, uri, addPadding: false);

        Assert.Equal(ntlmBody, firstBody);
        Assert.Equal(ntlmBody, secondBody);
        Assert.Equal(1, inner.CallCount);
    }

    [Fact]
    public async Task SendAsync_RejectsWrongSuffixLengthInNtlmMode_WithoutCaching()
    {
        var services = new ServiceCollection();
        services.AddHibpRangeCache();
        await using ServiceProvider provider = services.BuildServiceProvider();
        var cacheProvider = provider.GetRequiredService<IFusionCacheProvider>();
        var cache = cacheProvider.GetCache(HibpRangeCacheOptions.CacheName);
        // SHA-1 suffix length (35) is invalid for an NTLM range response (27).
        var inner = new StubHttpMessageHandler((_, _) =>
            new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(AlphaBody, Encoding.UTF8)
            });
        var handler = new CachingHibpPrefixRangeHandler(cacheProvider)
        {
            InnerHandler = inner
        };
        using var client = new HttpClient(handler);
        Uri uri = new("https://example.com/range/ABCDE?mode=ntlm");

        string firstBody = await SendAsync(client, uri, addPadding: false);
        string secondBody = await SendAsync(client, uri, addPadding: false);

        Assert.Equal(AlphaBody, firstBody);
        Assert.Equal(AlphaBody, secondBody);
        Assert.Equal(2, inner.CallCount);
        HibpRangeCacheEntry? entry = await cache.GetOrDefaultAsync<HibpRangeCacheEntry?>(
            $"{HibpRangeCacheOptions.DefaultKeyPrefix}{uri.AbsoluteUri}|false",
            defaultValue: null);
        Assert.Null(entry);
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

    private sealed class AsyncStubHttpMessageHandler(
        Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> respond)
        : HttpMessageHandler
    {
        public int CallCount { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            CallCount++;
            return respond(request, cancellationToken);
        }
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

    private sealed class KnownLengthContent : HttpContent
    {
        private readonly byte[] _body;

        public KnownLengthContent(byte[] body, long declaredLength)
        {
            _body = body;
            Headers.ContentLength = declaredLength;
        }

        protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context) =>
            stream.WriteAsync(_body, 0, _body.Length);

        protected override Task<Stream> CreateContentReadStreamAsync() =>
            Task.FromResult<Stream>(new MemoryStream(_body, writable: false));

        protected override bool TryComputeLength(out long length)
        {
            length = 0;
            return false;
        }
    }

    private sealed class RecordingLogger<T> : ILogger<T>
    {
        private readonly object _gate = new();
        private readonly List<LogEntry> _entries = [];

        public IReadOnlyList<LogEntry> Entries
        {
            get
            {
                lock (_gate)
                {
                    return [.. _entries];
                }
            }
        }

        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => logLevel != LogLevel.None;

        public void Log<TState>(
            LogLevel logLevel,
            EventId eventId,
            TState state,
            Exception? exception,
            Func<TState, Exception?, string> formatter)
        {
            if (!IsEnabled(logLevel))
            {
                return;
            }

            lock (_gate)
            {
                _entries.Add(new LogEntry(logLevel, eventId, formatter(state, exception), exception));
            }
        }
    }

    private sealed record LogEntry(
        LogLevel Level,
        EventId EventId,
        string Message,
        Exception? Exception);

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
