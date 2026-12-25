using System.IO.Compression;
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
public sealed class HibpRangeCachePipelineIntegrationTests
{
    private const string Password = "password";
    private const string Sha1Prefix = "5BAA6";
    private const string Sha1Suffix = "1E4C9B93F3F0682250B6CF8331B7EE68FD8";

    [Fact]
    public async Task NotModifiedRevalidation_ServesCachedBodyAndRecordsMetrics()
    {
        using var capture = new MetricsCapture();
        var handler = new StubHttpMessageHandler((index, _) => index == 0
            ? OkWithConditionalMetadata($"{Sha1Suffix}:3", "\"etag-v1\"")
            : new HttpResponseMessage(HttpStatusCode.NotModified));
        await using ServiceProvider provider = CreateProvider(handler, options =>
        {
            options.Duration = TimeSpan.FromMilliseconds(50);
            options.FailSafeMaxDuration = TimeSpan.FromMinutes(1);
        });
        var service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult first = await service.ScreenAsync(new PasswordScreeningContext(Password));
        await Task.Delay(TimeSpan.FromMilliseconds(200));
        PasswordScreeningResult second = await service.ScreenAsync(new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.Breached, first.Status);
        Assert.Equal(3, first.Occurrences);
        Assert.Equal(PasswordScreeningStatus.Breached, second.Status);
        Assert.Equal(3, second.Occurrences);
        Assert.Equal(2, handler.CallCount);
        Assert.Null(handler.IfNoneMatches[0]);
        Assert.Equal("\"etag-v1\"", handler.IfNoneMatches[1]);
        Assert.Equal(["miss", "revalidated"], GetCacheOutcomes(capture));

        var bytesSaved = Assert.Single(
            capture.LongMeasurements,
            measurement => measurement.Name == "hibp_range_cache.bytes_saved");
        Assert.Equal(Encoding.UTF8.GetByteCount($"{Sha1Suffix}:3"), bytesSaved.Value);
    }

    [Fact]
    public async Task NotModifiedRevalidation_WithOnlyLastModified_SendsIfModifiedSince()
    {
        var lastModified = new DateTimeOffset(2026, 1, 2, 3, 4, 5, TimeSpan.Zero);
        var handler = new StubHttpMessageHandler((index, _) => index == 0
            ? OkWithConditionalMetadata($"{Sha1Suffix}:3", lastModified: lastModified)
            : new HttpResponseMessage(HttpStatusCode.NotModified));
        await using ServiceProvider provider = CreateProvider(handler, options =>
        {
            options.Duration = TimeSpan.FromMilliseconds(50);
            options.FailSafeMaxDuration = TimeSpan.FromMinutes(1);
        });
        var service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult first = await service.ScreenAsync(new PasswordScreeningContext(Password));
        await Task.Delay(TimeSpan.FromMilliseconds(200));
        PasswordScreeningResult second = await service.ScreenAsync(new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.Breached, first.Status);
        Assert.Equal(PasswordScreeningStatus.Breached, second.Status);
        Assert.Equal(2, handler.CallCount);
        Assert.Null(handler.IfNoneMatches[1]);
        Assert.Equal(lastModified, handler.IfModifiedSinces[1]);
    }

    [Fact]
    public async Task StaleEntry_IsRefreshed_WhenServerReturnsNewConditionalMetadata()
    {
        using var capture = new MetricsCapture();
        var handler = new StubHttpMessageHandler((index, _) => index switch
        {
            0 => OkWithConditionalMetadata($"{Sha1Suffix}:3", "\"etag-v1\""),
            1 => OkWithConditionalMetadata($"{Sha1Suffix}:0", "\"etag-v2\""),
            _ => new HttpResponseMessage(HttpStatusCode.NotModified)
        });
        await using ServiceProvider provider = CreateProvider(handler, options =>
        {
            options.Duration = TimeSpan.FromMilliseconds(50);
            options.FailSafeMaxDuration = TimeSpan.FromMinutes(1);
        });
        var service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult first = await service.ScreenAsync(new PasswordScreeningContext(Password));
        await Task.Delay(TimeSpan.FromMilliseconds(200));
        PasswordScreeningResult second = await service.ScreenAsync(new PasswordScreeningContext(Password));
        await Task.Delay(TimeSpan.FromMilliseconds(200));
        PasswordScreeningResult third = await service.ScreenAsync(new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.Breached, first.Status);
        Assert.Equal(PasswordScreeningStatus.NotBreached, second.Status);
        Assert.Equal(PasswordScreeningStatus.NotBreached, third.Status);
        Assert.Equal(3, handler.CallCount);
        Assert.Null(handler.IfNoneMatches[0]);
        Assert.Equal("\"etag-v1\"", handler.IfNoneMatches[1]);
        Assert.Equal("\"etag-v2\"", handler.IfNoneMatches[2]);
        Assert.Equal(["miss", "refreshed", "revalidated"], GetCacheOutcomes(capture));

        var bytesSaved = Assert.Single(
            capture.LongMeasurements,
            measurement => measurement.Name == "hibp_range_cache.bytes_saved");
        Assert.Equal(Encoding.UTF8.GetByteCount($"{Sha1Suffix}:0"), bytesSaved.Value);
    }

    [Fact]
    public async Task ResponseWithoutConditionalMetadata_AfterCachedEntry_IsCachedAndServedAsFreshHit()
    {
        using var capture = new MetricsCapture();
        var handler = new StubHttpMessageHandler((index, _) => index switch
        {
            0 => OkWithConditionalMetadata($"{Sha1Suffix}:3", "\"etag-v1\""),
            _ => Ok($"{Sha1Suffix}:0")
        });
        await using ServiceProvider provider = CreateProvider(handler, options =>
        {
            options.Duration = TimeSpan.FromMilliseconds(50);
            options.FailSafeMaxDuration = TimeSpan.FromMinutes(1);
        });
        var service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult first = await service.ScreenAsync(new PasswordScreeningContext(Password));
        await Task.Delay(TimeSpan.FromMilliseconds(200));
        PasswordScreeningResult second = await service.ScreenAsync(new PasswordScreeningContext(Password));
        PasswordScreeningResult third = await service.ScreenAsync(new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.Breached, first.Status);
        Assert.Equal(PasswordScreeningStatus.NotBreached, second.Status);
        Assert.Equal(PasswordScreeningStatus.NotBreached, third.Status);
        Assert.Equal(2, handler.CallCount);
        Assert.Null(handler.IfNoneMatches[0]);
        Assert.Equal("\"etag-v1\"", handler.IfNoneMatches[1]);
        Assert.Equal(["miss", "refreshed", "hit"], GetCacheOutcomes(capture));

        var bytesSaved = Assert.Single(
            capture.LongMeasurements,
            measurement => measurement.Name == "hibp_range_cache.bytes_saved");
        Assert.Equal(Encoding.UTF8.GetByteCount($"{Sha1Suffix}:0"), bytesSaved.Value);
    }

    [Fact]
    public async Task LegacyRawCachedEntry_IsMatchedAsText()
    {
        using var capture = new MetricsCapture();
        var handler = new StubHttpMessageHandler((_, _) =>
            throw new InvalidOperationException("Inner handler should not be called."));
        await using ServiceProvider provider = CreateProvider(handler);
        var cache = provider
            .GetRequiredService<IFusionCacheProvider>()
            .GetCache(HibpRangeCacheOptions.CacheName);
        byte[] rawBody = Encoding.UTF8.GetBytes($"{Sha1Suffix}:3");
        await cache.SetAsync(
            CacheKey,
            new HibpRangeCacheEntry { Body = rawBody });
        var service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult result = await service.ScreenAsync(
            new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.Breached, result.Status);
        Assert.Equal(3, result.Occurrences);
        Assert.Equal(0, handler.CallCount);
        Assert.False(HibpRangeCacheCompression.IsCompressed(rawBody));
        Assert.Equal(["hit"], GetCacheOutcomes(capture));

        var bytesSaved = Assert.Single(
            capture.LongMeasurements,
            measurement => measurement.Name == "hibp_range_cache.bytes_saved");
        Assert.Equal(rawBody.Length, bytesSaved.Value);
    }

    [Fact]
    public async Task StaleCompressedCachedBody_IsServedOnTransportFailure()
    {
        using var capture = new MetricsCapture();
        byte[] rawBody = Encoding.UTF8.GetBytes(
            string.Concat(Enumerable.Repeat($"{Sha1Suffix}:3\r\n", 500)));
        var handler = new StubHttpMessageHandler((index, _) => index == 0
            ? OkWithConditionalMetadata(Encoding.UTF8.GetString(rawBody), "\"etag-v1\"")
            : throw new HttpRequestException("HIBP unavailable"));
        await using ServiceProvider provider = CreateProvider(handler, options =>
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
        Assert.Equal(3, second.Occurrences);
        Assert.Equal(2, handler.CallCount);
        Assert.Equal(["miss", "stale"], GetCacheOutcomes(capture));

        HibpRangeCacheEntry? entry = await cache.GetOrDefaultAsync<HibpRangeCacheEntry?>(
            CacheKey,
            defaultValue: null);
        Assert.NotNull(entry);
        Assert.True(HibpRangeCacheCompression.IsCompressed(entry.Body));
        Assert.Equal(rawBody, HibpRangeCacheCompression.Decompress(entry.Body));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task StaleCachedBody_IsServedWhenResponseBodyReadFailsMidStream(
        bool throwHttpRequestException)
    {
        using var capture = new MetricsCapture();
        byte[] rawBody = Encoding.UTF8.GetBytes(
            string.Concat(Enumerable.Repeat($"{Sha1Suffix}:3\r\n", 500)));
        Exception failure = throwHttpRequestException
            ? new HttpRequestException("connection reset")
            : new IOException("connection reset");
        var handler = new StubHttpMessageHandler((index, _) => index == 0
            ? OkWithConditionalMetadata(Encoding.UTF8.GetString(rawBody), "\"etag-v1\"")
            : new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StreamContent(new FailingReadStream(failure))
            });
        await using ServiceProvider provider = CreateProvider(handler, options =>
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
        Assert.Equal(3, second.Occurrences);
        Assert.Equal(2, handler.CallCount);
        Assert.Null(handler.IfNoneMatches[0]);
        Assert.Equal("\"etag-v1\"", handler.IfNoneMatches[1]);
        Assert.Equal(["miss", "stale"], GetCacheOutcomes(capture));

        var bytesSaved = Assert.Single(
            capture.LongMeasurements,
            measurement => measurement.Name == "hibp_range_cache.bytes_saved");
        Assert.Equal(rawBody.Length, bytesSaved.Value);

        HibpRangeCacheEntry? entry = await cache.GetOrDefaultAsync<HibpRangeCacheEntry?>(
            CacheKey,
            defaultValue: null);
        Assert.NotNull(entry);
        Assert.True(HibpRangeCacheCompression.IsCompressed(entry.Body));
        Assert.Equal(rawBody, HibpRangeCacheCompression.Decompress(entry.Body));
    }

    [Theory]
    [InlineData(false, CompressionLevel.Optimal)]
    [InlineData(true, CompressionLevel.NoCompression)]
    public async Task CompressionDisabledOrNoCompression_StoresRawBodyForNewEntries(
        bool compressionEnabled,
        CompressionLevel compressionLevel)
    {
        byte[] rawBody = Encoding.UTF8.GetBytes(
            string.Concat(Enumerable.Repeat($"{Sha1Suffix}:3\r\n", 500)));
        var handler = new StubHttpMessageHandler((index, _) => index == 0
            ? OkWithConditionalMetadata(Encoding.UTF8.GetString(rawBody), "\"etag-v1\"")
            : throw new InvalidOperationException("Inner handler should not be called."));
        await using ServiceProvider provider = CreateProvider(handler, options =>
        {
            options.CompressionEnabled = compressionEnabled;
            options.CompressionLevel = compressionLevel;
        });
        var service = provider.GetRequiredService<IPasswordScreeningService>();
        var cache = provider
            .GetRequiredService<IFusionCacheProvider>()
            .GetCache(HibpRangeCacheOptions.CacheName);

        PasswordScreeningResult first = await service.ScreenAsync(
            new PasswordScreeningContext(Password));
        PasswordScreeningResult second = await service.ScreenAsync(
            new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.Breached, first.Status);
        Assert.Equal(PasswordScreeningStatus.Breached, second.Status);
        Assert.Equal(1, handler.CallCount);

        HibpRangeCacheEntry? entry = await cache.GetOrDefaultAsync<HibpRangeCacheEntry?>(
            CacheKey,
            defaultValue: null);
        Assert.NotNull(entry);
        Assert.False(HibpRangeCacheCompression.IsCompressed(entry.Body));
        Assert.Equal(rawBody, entry.Body);
    }

    [Fact]
    public async Task ExistingCompressedEntry_IsServedWhenCompressionIsDisabled()
    {
        byte[] rawBody = Encoding.UTF8.GetBytes(
            string.Concat(Enumerable.Repeat($"{Sha1Suffix}:3\r\n", 500)));
        byte[] compressedBody = HibpRangeCacheCompression.Compress(
            rawBody,
            HibpRangeCacheCompressionSettings.Default);
        var handler = new StubHttpMessageHandler((_, _) =>
            throw new InvalidOperationException("Inner handler should not be called."));
        await using ServiceProvider provider = CreateProvider(handler, options =>
        {
            options.CompressionEnabled = false;
        });
        var cache = provider
            .GetRequiredService<IFusionCacheProvider>()
            .GetCache(HibpRangeCacheOptions.CacheName);
        await cache.SetAsync(
            CacheKey,
            new HibpRangeCacheEntry { Body = compressedBody });
        var service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult result = await service.ScreenAsync(
            new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.Breached, result.Status);
        Assert.Equal(3, result.Occurrences);
        Assert.Equal(0, handler.CallCount);

        HibpRangeCacheEntry? entry = await cache.GetOrDefaultAsync<HibpRangeCacheEntry?>(
            CacheKey,
            defaultValue: null);
        Assert.NotNull(entry);
        Assert.True(HibpRangeCacheCompression.IsCompressed(entry.Body));
        Assert.Equal(rawBody, HibpRangeCacheCompression.Decompress(entry.Body));
    }

    [Fact]
    public async Task StaleCompressedEntry_RevalidationWithCompressionDisabled_KeepsCompressedBody()
    {
        byte[] rawBody = Encoding.UTF8.GetBytes(
            string.Concat(Enumerable.Repeat($"{Sha1Suffix}:3\r\n", 500)));
        byte[] compressedBody = HibpRangeCacheCompression.Compress(
            rawBody,
            HibpRangeCacheCompressionSettings.Default);
        var handler = new StubHttpMessageHandler((_, _) =>
            new HttpResponseMessage(HttpStatusCode.NotModified));
        await using ServiceProvider provider = CreateProvider(handler, options =>
        {
            options.Duration = TimeSpan.FromMilliseconds(50);
            options.FailSafeMaxDuration = TimeSpan.FromMinutes(1);
            options.CompressionEnabled = false;
        });
        var cache = provider
            .GetRequiredService<IFusionCacheProvider>()
            .GetCache(HibpRangeCacheOptions.CacheName);
        await cache.SetAsync(
            CacheKey,
            new HibpRangeCacheEntry
            {
                Body = compressedBody,
                ETag = "\"etag-v1\""
            });
        var service = provider.GetRequiredService<IPasswordScreeningService>();
        await Task.Delay(TimeSpan.FromMilliseconds(200));

        PasswordScreeningResult result = await service.ScreenAsync(
            new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.Breached, result.Status);
        Assert.Equal(3, result.Occurrences);
        Assert.Equal(1, handler.CallCount);
        Assert.Equal("\"etag-v1\"", handler.IfNoneMatches[0]);

        HibpRangeCacheEntry? entry = await cache.GetOrDefaultAsync<HibpRangeCacheEntry?>(
            CacheKey,
            defaultValue: null);
        Assert.NotNull(entry);
        Assert.True(HibpRangeCacheCompression.IsCompressed(entry.Body));
        Assert.Equal(rawBody, HibpRangeCacheCompression.Decompress(entry.Body));
        Assert.Equal("\"etag-v1\"", entry.ETag);
    }

    [Fact]
    public async Task ExistingRawEntry_AfterConditionalRefresh_IsStoredCompressed()
    {
        byte[] rawBody = Encoding.UTF8.GetBytes($"{Sha1Suffix}:3");
        byte[] refreshedBody = Encoding.UTF8.GetBytes(
            string.Concat(Enumerable.Repeat($"{Sha1Suffix}:3\r\n", 500)));
        var handler = new StubHttpMessageHandler((_, _) =>
            OkWithConditionalMetadata(Encoding.UTF8.GetString(refreshedBody), "\"etag-v2\""));
        await using ServiceProvider provider = CreateProvider(handler, options =>
        {
            options.Duration = TimeSpan.FromMilliseconds(50);
            options.FailSafeMaxDuration = TimeSpan.FromMinutes(1);
        });
        var cache = provider
            .GetRequiredService<IFusionCacheProvider>()
            .GetCache(HibpRangeCacheOptions.CacheName);
        await cache.SetAsync(
            CacheKey,
            new HibpRangeCacheEntry
            {
                Body = rawBody,
                ETag = "\"etag-v1\""
            });
        var service = provider.GetRequiredService<IPasswordScreeningService>();
        await Task.Delay(TimeSpan.FromMilliseconds(200));

        PasswordScreeningResult result = await service.ScreenAsync(
            new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.Breached, result.Status);
        Assert.Equal(3, result.Occurrences);
        Assert.Equal(1, handler.CallCount);
        Assert.Equal("\"etag-v1\"", handler.IfNoneMatches[0]);

        HibpRangeCacheEntry? entry = await cache.GetOrDefaultAsync<HibpRangeCacheEntry?>(
            CacheKey,
            defaultValue: null);
        Assert.NotNull(entry);
        Assert.True(HibpRangeCacheCompression.IsCompressed(entry.Body));
        Assert.Equal(refreshedBody, HibpRangeCacheCompression.Decompress(entry.Body));
        Assert.Equal("\"etag-v2\"", entry.ETag);
    }

    [Fact]
    public async Task FreshEntryWithConditionalMetadata_IsServedFromCacheWithoutHttpRequest()
    {
        using var capture = new MetricsCapture();
        var handler = new StubHttpMessageHandler((index, _) => index == 0
            ? OkWithConditionalMetadata($"{Sha1Suffix}:3", "\"etag-v1\"")
            : OkWithConditionalMetadata($"{Sha1Suffix}:0", "\"etag-v2\""));
        await using ServiceProvider provider = CreateProvider(handler);
        var service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult first = await service.ScreenAsync(new PasswordScreeningContext(Password));
        PasswordScreeningResult second = await service.ScreenAsync(new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.Breached, first.Status);
        Assert.Equal(PasswordScreeningStatus.Breached, second.Status);
        Assert.Equal(3, second.Occurrences);
        Assert.Equal(1, handler.CallCount);
        Assert.Null(handler.IfNoneMatches[0]);
        Assert.Equal(["miss", "hit"], GetCacheOutcomes(capture));
    }

    [Fact]
    public async Task ResponseWithoutConditionalMetadata_IsCachedAndServedAsFreshHit()
    {
        var handler = new StubHttpMessageHandler((_, _) => Ok($"{Sha1Suffix}:3"));
        await using ServiceProvider provider = CreateProvider(handler);
        var service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult first = await service.ScreenAsync(new PasswordScreeningContext(Password));
        PasswordScreeningResult second = await service.ScreenAsync(new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.Breached, first.Status);
        Assert.Equal(PasswordScreeningStatus.Breached, second.Status);
        Assert.Equal(3, second.Occurrences);
        Assert.Equal(1, handler.CallCount);
        Assert.Null(handler.IfNoneMatches[0]);
    }

    [Fact]
    public async Task ResponseWithoutConditionalMetadata_IsRefetchedAfterDurationExpires()
    {
        var handler = new StubHttpMessageHandler((index, _) => index == 0
            ? Ok($"{Sha1Suffix}:3")
            : Ok($"{Sha1Suffix}:0"));
        await using ServiceProvider provider = CreateProvider(handler, options =>
        {
            options.Duration = TimeSpan.FromMilliseconds(50);
            options.FailSafeMaxDuration = TimeSpan.FromMinutes(1);
        });
        var service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult first = await service.ScreenAsync(new PasswordScreeningContext(Password));
        PasswordScreeningResult second = await service.ScreenAsync(new PasswordScreeningContext(Password));
        await Task.Delay(TimeSpan.FromMilliseconds(200));
        PasswordScreeningResult third = await service.ScreenAsync(new PasswordScreeningContext(Password));
        PasswordScreeningResult fourth = await service.ScreenAsync(new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.Breached, first.Status);
        Assert.Equal(PasswordScreeningStatus.Breached, second.Status);
        Assert.Equal(PasswordScreeningStatus.NotBreached, third.Status);
        Assert.Equal(PasswordScreeningStatus.NotBreached, fourth.Status);
        Assert.Equal(2, handler.CallCount);
    }

    [Fact]
    public async Task ResponseWithoutConditionalMetadata_ServesStaleCachedBody_WhenRequestFails()
    {
        var handler = new StubHttpMessageHandler((index, _) => index == 0
            ? Ok($"{Sha1Suffix}:3")
            : throw new HttpRequestException("HIBP unavailable"));
        await using ServiceProvider provider = CreateProvider(handler, options =>
        {
            options.Duration = TimeSpan.FromMilliseconds(50);
            options.FailSafeMaxDuration = TimeSpan.FromMinutes(1);
        });
        var service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult first = await service.ScreenAsync(new PasswordScreeningContext(Password));
        await Task.Delay(TimeSpan.FromMilliseconds(200));
        PasswordScreeningResult second = await service.ScreenAsync(new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.Breached, first.Status);
        Assert.Equal(PasswordScreeningStatus.Breached, second.Status);
        Assert.Equal(3, second.Occurrences);
        Assert.Equal(2, handler.CallCount);
    }

    [Fact]
    public async Task ResponseWithoutConditionalMetadata_ServesStaleCachedBody_WhenRequestThrowsIOException()
    {
        using var capture = new MetricsCapture();
        var handler = new StubHttpMessageHandler((index, _) => index == 0
            ? Ok($"{Sha1Suffix}:3")
            : throw new IOException("connection reset"));
        await using ServiceProvider provider = CreateProvider(handler, options =>
        {
            options.Duration = TimeSpan.FromMilliseconds(50);
            options.FailSafeMaxDuration = TimeSpan.FromMinutes(1);
        });
        var service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult first = await service.ScreenAsync(new PasswordScreeningContext(Password));
        await Task.Delay(TimeSpan.FromMilliseconds(200));
        PasswordScreeningResult second = await service.ScreenAsync(new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.Breached, first.Status);
        Assert.Equal(PasswordScreeningStatus.Breached, second.Status);
        Assert.Equal(3, second.Occurrences);
        Assert.Equal(2, handler.CallCount);
        Assert.Equal(["miss", "stale"], GetCacheOutcomes(capture));
    }

    [Fact]
    public async Task NotModifiedWithoutCachedEntry_ReturnsUnavailable()
    {
        using var capture = new MetricsCapture();
        var handler = new StubHttpMessageHandler((_, _) =>
            new HttpResponseMessage(HttpStatusCode.NotModified));
        await using ServiceProvider provider = CreateProvider(handler);
        var service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult result = await service.ScreenAsync(
            new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.NotVerified, result.Status);
        Assert.Equal(PasswordScreeningFailureReasons.Unavailable, result.FailureReason);
        Assert.Equal(1, handler.CallCount);
        Assert.Equal(["bypass"], GetCacheOutcomes(capture));
    }

    [Fact]
    public async Task StaleRetention_StopsAtTotalFailSafeMaxDurationLifetimeFromWrite()
    {
        using var capture = new MetricsCapture();
        var handler = new StubHttpMessageHandler((index, _) => index == 0
            ? OkWithConditionalMetadata($"{Sha1Suffix}:3", "\"etag-v1\"")
            : throw new HttpRequestException("HIBP unavailable"));
        await using ServiceProvider provider = CreateProvider(handler, options =>
        {
            // Total lifetime is FailSafeMaxDuration (4000 ms) from the write, not
            // Duration + FailSafeMaxDuration (6000 ms). Sampling at ~3000 ms leaves
            // 1000 ms of headroom on both edges of the stale window, and sampling at
            // ~5000 ms is still stale under the old Duration + FailSafeMaxDuration
            // behavior while leaving 1000 ms of headroom on both expiry edges.
            options.Duration = TimeSpan.FromMilliseconds(2000);
            options.FailSafeMaxDuration = TimeSpan.FromMilliseconds(4000);
        });
        var service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult first = await service.ScreenAsync(new PasswordScreeningContext(Password));
        await Task.Delay(TimeSpan.FromMilliseconds(3000));
        PasswordScreeningResult second = await service.ScreenAsync(new PasswordScreeningContext(Password));
        await Task.Delay(TimeSpan.FromMilliseconds(2000));
        PasswordScreeningResult third = await service.ScreenAsync(new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.Breached, first.Status);
        Assert.Equal(PasswordScreeningStatus.Breached, second.Status);
        Assert.Equal(PasswordScreeningStatus.NotVerified, third.Status);
        Assert.Equal(PasswordScreeningFailureReasons.Unavailable, third.FailureReason);
        Assert.Equal(3, handler.CallCount);
        Assert.Equal("\"etag-v1\"", handler.IfNoneMatches[1]);
        Assert.Null(handler.IfNoneMatches[2]);
        Assert.Equal(["miss", "stale"], GetCacheOutcomes(capture));

        var bytesSaved = Assert.Single(
            capture.LongMeasurements,
            measurement => measurement.Name == "hibp_range_cache.bytes_saved");
        Assert.Equal(Encoding.UTF8.GetByteCount($"{Sha1Suffix}:3"), bytesSaved.Value);
    }

    [Fact]
    public async Task OversizedResponse_WithCachedEntry_ReturnsUnavailableAndKeepsEntry()
    {
        var handler = new StubHttpMessageHandler((index, _) => index == 0
            ? OkWithConditionalMetadata($"{Sha1Suffix}:3", "\"etag-v1\"")
            : OkWithConditionalMetadata(
                new string('A', CachingHibpPrefixRangeHandler.MaxResponseBodyBytes + 1),
                "\"etag-v2\""));
        await using ServiceProvider provider = CreateProvider(handler, options =>
        {
            options.Duration = TimeSpan.FromMilliseconds(50);
            options.FailSafeMaxDuration = TimeSpan.FromMinutes(1);
        });
        var service = provider.GetRequiredService<IPasswordScreeningService>();
        var cache = provider
            .GetRequiredService<IFusionCacheProvider>()
            .GetCache(HibpRangeCacheOptions.CacheName);

        PasswordScreeningResult first = await service.ScreenAsync(new PasswordScreeningContext(Password));
        await Task.Delay(TimeSpan.FromMilliseconds(200));
        PasswordScreeningResult second = await service.ScreenAsync(new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.Breached, first.Status);
        Assert.Equal(PasswordScreeningStatus.NotVerified, second.Status);
        Assert.Equal(PasswordScreeningFailureReasons.Unavailable, second.FailureReason);
        Assert.Equal(2, handler.CallCount);
        Assert.Equal("\"etag-v1\"", handler.IfNoneMatches[1]);

        HibpRangeCacheEntry? entry = await cache.GetOrDefaultAsync<HibpRangeCacheEntry?>(
            CacheKey,
            defaultValue: null);
        Assert.NotNull(entry);
        Assert.Equal(Encoding.UTF8.GetBytes($"{Sha1Suffix}:3"), HibpRangeCacheCompression.Decompress(entry.Body));
        Assert.Equal("\"etag-v1\"", entry.ETag);
    }

    [Theory]
    [InlineData(HttpStatusCode.BadRequest)]
    [InlineData(HttpStatusCode.TooManyRequests)]
    [InlineData(HttpStatusCode.InternalServerError)]
    [InlineData(HttpStatusCode.ServiceUnavailable)]
    public async Task NonSuccessResponse_WithCachedEntry_DoesNotServeStale(HttpStatusCode statusCode)
    {
        var handler = new StubHttpMessageHandler((index, _) => index == 0
            ? OkWithConditionalMetadata($"{Sha1Suffix}:3", "\"etag-v1\"")
            : new HttpResponseMessage(statusCode));
        await using ServiceProvider provider = CreateProvider(handler, options =>
        {
            options.Duration = TimeSpan.FromMilliseconds(50);
            options.FailSafeMaxDuration = TimeSpan.FromMinutes(1);
        });
        var service = provider.GetRequiredService<IPasswordScreeningService>();
        var cache = provider
            .GetRequiredService<IFusionCacheProvider>()
            .GetCache(HibpRangeCacheOptions.CacheName);

        PasswordScreeningResult first = await service.ScreenAsync(new PasswordScreeningContext(Password));
        await Task.Delay(TimeSpan.FromMilliseconds(200));
        PasswordScreeningResult second = await service.ScreenAsync(new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.Breached, first.Status);
        Assert.Equal(PasswordScreeningStatus.NotVerified, second.Status);
        Assert.Equal(PasswordScreeningFailureReasons.Unavailable, second.FailureReason);
        Assert.Equal(2, handler.CallCount);
        Assert.Equal("\"etag-v1\"", handler.IfNoneMatches[1]);

        HibpRangeCacheEntry? entry = await cache.GetOrDefaultAsync<HibpRangeCacheEntry?>(
            CacheKey,
            defaultValue: null);
        Assert.NotNull(entry);
        Assert.Equal(Encoding.UTF8.GetBytes($"{Sha1Suffix}:3"), HibpRangeCacheCompression.Decompress(entry.Body));
    }

    [Fact]
    public async Task ConcurrentSamePrefixRequests_CompleteWithCoherentCacheAndMetrics()
    {
        using var capture = new MetricsCapture();
        var handler = new GatedStubHttpMessageHandler(
            (_, _) => OkWithConditionalMetadata($"{Sha1Suffix}:3", "\"etag-v1\""),
            gateFromIndex: 0,
            gateCount: 8);
        await using ServiceProvider provider = CreateProvider(handler);
        var service = provider.GetRequiredService<IPasswordScreeningService>();
        var cache = provider
            .GetRequiredService<IFusionCacheProvider>()
            .GetCache(HibpRangeCacheOptions.CacheName);

        Task<PasswordScreeningResult>[] tasks = Enumerable.Range(0, 8)
            .Select(_ => service.ScreenAsync(new PasswordScreeningContext(Password)))
            .ToArray();
        await handler.WaitForAllEnteredAsync().WaitAsync(TimeSpan.FromSeconds(5));
        handler.Release();
        PasswordScreeningResult[] results = await Task.WhenAll(tasks);

        Assert.All(results, result =>
        {
            Assert.Equal(PasswordScreeningStatus.Breached, result.Status);
            Assert.Equal(3, result.Occurrences);
        });
        Assert.Equal(8, handler.CallCount);

        List<string> outcomes = GetCacheOutcomes(capture);
        Assert.Equal(8, outcomes.Count);
        Assert.All(outcomes, outcome => Assert.Equal("miss", outcome));

        HibpRangeCacheEntry? entry = await cache.GetOrDefaultAsync<HibpRangeCacheEntry?>(
            CacheKey,
            defaultValue: null);
        Assert.NotNull(entry);
        Assert.Equal(Encoding.UTF8.GetBytes($"{Sha1Suffix}:3"), HibpRangeCacheCompression.Decompress(entry.Body));
    }

    [Fact]
    public async Task ConcurrentMixedResponses_KeepCacheCoherentAndMetricsExact()
    {
        using var capture = new MetricsCapture();
        var handler = new GatedStubHttpMessageHandler((index, _) => index switch
        {
            0 => OkWithConditionalMetadata($"{Sha1Suffix}:3", "\"etag-v1\""),
            1 => throw new HttpRequestException("HIBP unavailable"),
            2 => new HttpResponseMessage(HttpStatusCode.NotModified),
            3 => OkWithConditionalMetadata($"{Sha1Suffix}:3", "\"etag-v2\""),
            4 => new HttpResponseMessage(HttpStatusCode.NotModified),
            5 => throw new HttpRequestException("HIBP unavailable"),
            _ => new HttpResponseMessage(HttpStatusCode.NotModified)
        }, gateFromIndex: 1, gateCount: 6);
        await using ServiceProvider provider = CreateProvider(handler, options =>
        {
            options.Duration = TimeSpan.FromMilliseconds(50);
            options.FailSafeMaxDuration = TimeSpan.FromMinutes(1);
        });
        var service = provider.GetRequiredService<IPasswordScreeningService>();
        var cache = provider
            .GetRequiredService<IFusionCacheProvider>()
            .GetCache(HibpRangeCacheOptions.CacheName);

        PasswordScreeningResult warm = await service.ScreenAsync(
            new PasswordScreeningContext(Password));
        Assert.Equal(PasswordScreeningStatus.Breached, warm.Status);
        capture.LongMeasurements.Clear();
        capture.DoubleMeasurements.Clear();
        await Task.Delay(TimeSpan.FromMilliseconds(200));

        Task<PasswordScreeningResult>[] tasks = Enumerable.Range(0, 6)
            .Select(_ => service.ScreenAsync(new PasswordScreeningContext(Password)))
            .ToArray();
        await handler.WaitForAllEnteredAsync().WaitAsync(TimeSpan.FromSeconds(5));
        handler.Release();
        PasswordScreeningResult[] results = await Task.WhenAll(tasks);

        Assert.All(results, result =>
        {
            Assert.Equal(PasswordScreeningStatus.Breached, result.Status);
            Assert.Equal(3, result.Occurrences);
        });
        Assert.Equal(7, handler.CallCount);

        List<string> outcomes = GetCacheOutcomes(capture);
        Assert.Equal(6, outcomes.Count);
        Assert.Equal(2, outcomes.Count(outcome => outcome == "stale"));
        Assert.Equal(1, outcomes.Count(outcome => outcome == "refreshed"));
        Assert.Equal(3, outcomes.Count(outcome => outcome == "revalidated"));

        long bodyLength = Encoding.UTF8.GetByteCount($"{Sha1Suffix}:3");
        List<(string Name, long Value, IReadOnlyDictionary<string, object?> Tags)> bytesSaved =
            capture.LongMeasurements
                .Where(measurement => measurement.Name == "hibp_range_cache.bytes_saved")
                .ToList();
        Assert.Equal(5, bytesSaved.Count);
        Assert.All(bytesSaved, measurement => Assert.Equal(bodyLength, measurement.Value));

        HibpRangeCacheEntry? entry = await cache.GetOrDefaultAsync<HibpRangeCacheEntry?>(
            CacheKey,
            defaultValue: null);
        Assert.NotNull(entry);
        Assert.Equal(bodyLength, HibpRangeCacheCompression.Decompress(entry.Body).Length);
        Assert.Contains(entry.ETag, new[] { "\"etag-v1\"", "\"etag-v2\"" });
    }

    [Fact]
    public async Task RevalidationAfterNotModified_RefreshesRetentionWindow()
    {
        var responses = new StubHttpMessageHandler((index, _) => index == 0
            ? OkWithConditionalMetadata($"{Sha1Suffix}:3", "\"etag-v1\"")
            : new HttpResponseMessage(HttpStatusCode.NotModified));
        await using ServiceProvider provider = CreateProvider(responses, options =>
        {
            options.Duration = TimeSpan.FromMilliseconds(100);
            options.FailSafeMaxDuration = TimeSpan.FromMilliseconds(1000);
        });
        var service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult first = await service.ScreenAsync(new PasswordScreeningContext(Password));
        await Task.Delay(TimeSpan.FromMilliseconds(500));
        PasswordScreeningResult second = await service.ScreenAsync(new PasswordScreeningContext(Password));
        await Task.Delay(TimeSpan.FromMilliseconds(750));
        PasswordScreeningResult third = await service.ScreenAsync(new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.Breached, first.Status);
        Assert.Equal(PasswordScreeningStatus.Breached, second.Status);
        Assert.Equal(PasswordScreeningStatus.Breached, third.Status);
        Assert.Equal(3, responses.CallCount);
        Assert.Null(responses.IfNoneMatches[0]);
        Assert.Equal("\"etag-v1\"", responses.IfNoneMatches[1]);
        Assert.Equal("\"etag-v1\"", responses.IfNoneMatches[2]);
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
        Action<HibpRangeCacheOptions>? configureOptions = null)
    {
        var services = new ServiceCollection();
        services
            .AddHibpPasswordScreening(options =>
            {
                options.BaseAddress = new Uri("https://api.pwnedpasswords.com/");
                options.UserAgent = "BreachScreening.Tests/1.0";
            })
            .ConfigurePrimaryHttpMessageHandler(() => handler);
        services.AddHibpRangeCache(configureOptions);

        return services.BuildServiceProvider();
    }

    private static HttpResponseMessage Ok(string body) =>
        new(HttpStatusCode.OK)
        {
            Content = new StringContent(body, Encoding.UTF8)
        };

    private static HttpResponseMessage OkWithConditionalMetadata(
        string body,
        string? etag = null,
        DateTimeOffset? lastModified = null)
    {
        HttpResponseMessage response = Ok(body);
        if (etag is not null)
        {
            response.Headers.ETag = new EntityTagHeaderValue(etag);
        }

        if (lastModified is not null)
        {
            response.Content.Headers.LastModified = lastModified;
        }

        return response;
    }

    private sealed class GatedStubHttpMessageHandler : HttpMessageHandler
    {
        private readonly Func<int, HttpRequestMessage, HttpResponseMessage> _respond;
        private readonly int _gateFromIndex;
        private readonly int _gateCount;
        private readonly object _gate = new();
        private readonly TaskCompletionSource _allEntered =
            new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly TaskCompletionSource _release =
            new(TaskCreationOptions.RunContinuationsAsynchronously);
        private int _callCount;
        private int _enteredCount;

        public GatedStubHttpMessageHandler(
            Func<int, HttpRequestMessage, HttpResponseMessage> respond,
            int gateFromIndex,
            int gateCount)
        {
            _respond = respond;
            _gateFromIndex = gateFromIndex;
            _gateCount = gateCount;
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

        public Task WaitForAllEnteredAsync() => _allEntered.Task;

        public void Release() => _release.TrySetResult();

        protected override async Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            int index;
            bool shouldWait;
            lock (_gate)
            {
                index = _callCount++;
                shouldWait = index >= _gateFromIndex;
            }

            if (shouldWait)
            {
                if (Interlocked.Increment(ref _enteredCount) == _gateCount)
                {
                    _allEntered.TrySetResult();
                }

                await _release.Task.WaitAsync(cancellationToken);
            }

            return _respond(index, request);
        }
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

        public List<DateTimeOffset?> IfModifiedSinces { get; } = [];

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            int index;
            lock (_gate)
            {
                index = _callCount;
                _callCount++;
                IfNoneMatches.Add(GetHeader(request, "If-None-Match"));
                IfModifiedSinces.Add(request.Headers.IfModifiedSince);
            }

            return Task.FromResult(_respond(index, request));
        }

        private static string? GetHeader(HttpRequestMessage request, string name) =>
            request.Headers.TryGetValues(name, out IEnumerable<string>? values)
                ? string.Join(",", values)
                : null;
    }
}
