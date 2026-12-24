using System.Net;
using System.Net.Http.Headers;
using System.Text;
using BreachScreening.Password;
using BreachScreening.Password.Hibp;
using BreachScreening.Password.Hibp.Cache;
using BreachScreening.Password.Hibp.Cache.Internal;
using Microsoft.Extensions.DependencyInjection;
using ZiggyCreatures.Caching.Fusion;

namespace BreachScreening.Password.Hibp.Cache.Tests;

public sealed class HibpRangeCacheIntegrationTests
{
    private const string Password = "password";
    private const string Sha1Prefix = "5BAA6";
    private const string Sha1Suffix = "1E4C9B93F3F0682250B6CF8331B7EE68FD8";

    [Fact]
    public async Task AddHibpRangeCache_SendsConditionalMetadataAndReusesCachedBodyOnNotModified()
    {
        var lastModified = new DateTimeOffset(2026, 1, 2, 3, 4, 5, TimeSpan.Zero);
        var handler = new StubHttpMessageHandler((index, _) => index == 0
            ? OkWithConditionalMetadata($"{Sha1Suffix}:3", "\"etag-v1\"", lastModified)
            : new HttpResponseMessage(HttpStatusCode.NotModified));

        await using ServiceProvider provider = CreateProvider(handler, options =>
        {
            options.Duration = TimeSpan.FromMilliseconds(50);
            options.FailSafeMaxDuration = TimeSpan.FromMinutes(1);
        });
        var service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult first = await service.ScreenAsync(
            new PasswordScreeningContext(Password));
        PasswordScreeningResult second = await service.ScreenAsync(
            new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.Breached, first.Status);
        Assert.Equal(3, first.Occurrences);
        Assert.Equal(PasswordScreeningStatus.Breached, second.Status);
        Assert.Equal(3, second.Occurrences);
        Assert.Equal(1, handler.CallCount);
        Assert.Null(handler.IfNoneMatches[0]);
        Assert.Null(handler.IfModifiedSinces[0]);

        await Task.Delay(TimeSpan.FromMilliseconds(200));
        PasswordScreeningResult third = await service.ScreenAsync(
            new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.Breached, third.Status);
        Assert.Equal(3, third.Occurrences);
        Assert.Equal(2, handler.CallCount);
        Assert.Equal("\"etag-v1\"", handler.IfNoneMatches[1]);
        Assert.Equal(lastModified, handler.IfModifiedSinces[1]);
    }

    [Fact]
    public async Task AddHibpRangeCache_UpdatesCachedEntry_WhenServerReturnsNewResponse()
    {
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
        Assert.Equal("\"etag-v1\"", handler.IfNoneMatches[1]);
        Assert.Equal("\"etag-v2\"", handler.IfNoneMatches[2]);
    }

    [Fact]
    public async Task AddHibpRangeCache_CachesResponseWithoutConditionalMetadataAndServesFreshHit()
    {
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
        var cache = provider
            .GetRequiredService<IFusionCacheProvider>()
            .GetCache(HibpRangeCacheOptions.CacheName);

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
        Assert.Null(handler.IfModifiedSinces[1]);
        HibpRangeCacheEntry? entry = await cache.GetOrDefaultAsync<HibpRangeCacheEntry?>(
            $"{HibpRangeCacheOptions.DefaultKeyPrefix}https://api.pwnedpasswords.com/range/{Sha1Prefix}|true",
            defaultValue: null);
        Assert.NotNull(entry);
        Assert.Null(entry.ETag);
        Assert.Null(entry.LastModified);
        Assert.Equal(Encoding.UTF8.GetBytes($"{Sha1Suffix}:0"), HibpRangeCacheCompression.Decompress(entry.Body));
    }

    [Fact]
    public async Task AddHibpRangeCache_UsesConfiguredKeyPrefixAndPaddingInCacheKey()
    {
        var handler = new StubHttpMessageHandler((_, _) =>
            OkWithConditionalMetadata($"{Sha1Suffix}:3", "\"etag-v1\""));

        await using ServiceProvider provider = CreateProvider(
            handler,
            options => options.KeyPrefix = "custom:");
        var service = provider.GetRequiredService<IPasswordScreeningService>();
        var cache = provider
            .GetRequiredService<IFusionCacheProvider>()
            .GetCache(HibpRangeCacheOptions.CacheName);

        await service.ScreenAsync(new PasswordScreeningContext(Password));

        HibpRangeCacheEntry? entry = await cache.GetOrDefaultAsync<HibpRangeCacheEntry?>(
            $"custom:https://api.pwnedpasswords.com/range/{Sha1Prefix}|true",
            defaultValue: null);
        HibpRangeCacheEntry? unprefixed = await cache.GetOrDefaultAsync<HibpRangeCacheEntry?>(
            $"https://api.pwnedpasswords.com/range/{Sha1Prefix}|true",
            defaultValue: null);

        Assert.NotNull(entry);
        Assert.Equal(Encoding.UTF8.GetBytes($"{Sha1Suffix}:3"), HibpRangeCacheCompression.Decompress(entry.Body));
        Assert.Equal("\"etag-v1\"", entry.ETag);
        Assert.Null(unprefixed);
    }

    [Fact]
    public async Task AddHibpRangeCache_Works_WhenRegisteredBeforeAddHibpPasswordScreening()
    {
        var lastModified = new DateTimeOffset(2026, 1, 2, 3, 4, 5, TimeSpan.Zero);
        var handler = new StubHttpMessageHandler((index, _) => index == 0
            ? OkWithConditionalMetadata($"{Sha1Suffix}:3", "\"etag-v1\"", lastModified)
            : new HttpResponseMessage(HttpStatusCode.NotModified));
        var services = new ServiceCollection();
        services.AddHibpRangeCache(options =>
        {
            options.Duration = TimeSpan.FromMilliseconds(50);
            options.FailSafeMaxDuration = TimeSpan.FromMinutes(1);
        });
        services
            .AddHibpPasswordScreening(options =>
            {
                options.BaseAddress = new Uri("https://api.pwnedpasswords.com/");
                options.UserAgent = "BreachScreening.Tests/1.0";
            })
            .ConfigurePrimaryHttpMessageHandler(() => handler);

        await using ServiceProvider provider = services.BuildServiceProvider();
        var service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult first = await service.ScreenAsync(new PasswordScreeningContext(Password));
        await Task.Delay(TimeSpan.FromMilliseconds(200));
        PasswordScreeningResult second = await service.ScreenAsync(new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.Breached, first.Status);
        Assert.Equal(PasswordScreeningStatus.Breached, second.Status);
        Assert.Equal("\"etag-v1\"", handler.IfNoneMatches[1]);
    }

    [Fact]
    public async Task AddHibpRangeCache_StoresEntriesInDedicatedCache_NotHostDefaultFusionCache()
    {
        var handler = new StubHttpMessageHandler((_, _) =>
            OkWithConditionalMetadata($"{Sha1Suffix}:3", "\"etag-v1\""));
        var services = new ServiceCollection();
        services.AddMemoryCache();
        services.AddFusionCache()
            .WithDefaultEntryOptions(options => options.Duration = TimeSpan.FromMinutes(5));
        services
            .AddHibpPasswordScreening(options =>
            {
                options.BaseAddress = new Uri("https://api.pwnedpasswords.com/");
                options.UserAgent = "BreachScreening.Tests/1.0";
            })
            .ConfigurePrimaryHttpMessageHandler(() => handler);
        services.AddHibpRangeCache(options => options.KeyPrefix = "dedicated:");

        await using ServiceProvider provider = services.BuildServiceProvider();
        var service = provider.GetRequiredService<IPasswordScreeningService>();
        await service.ScreenAsync(new PasswordScreeningContext(Password));

        const string cacheKey =
            $"dedicated:https://api.pwnedpasswords.com/range/{Sha1Prefix}|true";
        IFusionCache hibpCache = provider
            .GetRequiredService<IFusionCacheProvider>()
            .GetCache(HibpRangeCacheOptions.CacheName);
        IFusionCache hostCache = provider.GetRequiredService<IFusionCache>();

        Assert.NotNull(await hibpCache.GetOrDefaultAsync<HibpRangeCacheEntry?>(
            cacheKey,
            defaultValue: null));
        Assert.Null(await hostCache.GetOrDefaultAsync<HibpRangeCacheEntry?>(
            cacheKey,
            defaultValue: null));
    }

    [Fact]
    public async Task AddHibpRangeCache_ReturnsFusionCacheBuilder_ForClientSideConfiguration()
    {
        var services = new ServiceCollection();
        services.AddHibpRangeCache()
            .WithDefaultEntryOptions(options => options.Duration = TimeSpan.FromHours(12));

        await using ServiceProvider provider = services.BuildServiceProvider();
        var cache = provider
            .GetRequiredService<IFusionCacheProvider>()
            .GetCache(HibpRangeCacheOptions.CacheName);

        Assert.Equal(TimeSpan.FromHours(12), cache.DefaultEntryOptions.Duration);
    }

    [Fact]
    public void AddHibpRangeCache_ThrowsArgumentNullException_WhenServicesIsNull()
    {
        IServiceCollection? services = null;

        Assert.Throws<ArgumentNullException>(() => services!.AddHibpRangeCache());
    }

    [Fact]
    public async Task AddHibpRangeCache_ReturnsUnavailable_WhenResponseExceedsMaximumBodySize()
    {
        var handler = new StubHttpMessageHandler((_, _) =>
            OkWithConditionalMetadata(
                new string('A', CachingHibpPrefixRangeHandler.MaxResponseBodyBytes + 1),
                "\"etag-v1\""));

        await using ServiceProvider provider = CreateProvider(handler);
        var service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult result = await service.ScreenAsync(
            new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.NotVerified, result.Status);
        Assert.Equal(PasswordScreeningFailureReasons.Unavailable, result.FailureReason);
    }

    [Fact]
    public async Task AddHibpRangeCache_ServesCachedResult_WhenHibpIsUnavailable()
    {
        var handler = new StubHttpMessageHandler((index, _) => index == 0
            ? OkWithConditionalMetadata($"{Sha1Suffix}:3", "\"etag-v1\"")
            : throw new HttpRequestException("HIBP unavailable"));

        await using ServiceProvider provider = CreateProvider(handler, options =>
        {
            options.Duration = TimeSpan.FromMilliseconds(50);
            options.FailSafeMaxDuration = TimeSpan.FromMinutes(1);
        });
        var service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult first = await service.ScreenAsync(
            new PasswordScreeningContext(Password));
        await Task.Delay(TimeSpan.FromMilliseconds(200));
        PasswordScreeningResult second = await service.ScreenAsync(
            new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.Breached, first.Status);
        Assert.Equal(3, first.Occurrences);
        Assert.Equal(PasswordScreeningStatus.Breached, second.Status);
        Assert.Equal(3, second.Occurrences);
        Assert.Equal(2, handler.CallCount);
        Assert.Equal("\"etag-v1\"", handler.IfNoneMatches[1]);
    }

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

    private static string? GetHeader(HttpRequestMessage request, string name) =>
        request.Headers.TryGetValues(name, out IEnumerable<string>? values)
            ? string.Join(",", values)
            : null;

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
            IfNoneMatches.Add(GetHeader(request, "If-None-Match"));
            IfModifiedSinces.Add(request.Headers.IfModifiedSince);

            return Task.FromResult(_respond(index, request));
        }
    }
}
