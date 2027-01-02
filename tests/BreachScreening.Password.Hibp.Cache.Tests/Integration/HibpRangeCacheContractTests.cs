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
public sealed class HibpRangeCacheContractTests
{
    private const string Password = "password";
    private const string Sha1Prefix = "5BAA6";

    [Fact]
    public async Task PaddedFixture_IsCachedAndRevalidatedUsingExactRecordedBody()
    {
        byte[] fixture = LoadFixture("5BAA6-padded.txt");
        byte[] notModifiedBody = LoadFixture("304.txt");
        var handler = new StubHttpMessageHandler((index, _) => index == 0
            ? OkBytes(fixture, "\"fixture-etag\"")
            : new HttpResponseMessage(HttpStatusCode.NotModified)
            {
                Content = new ByteArrayContent(notModifiedBody)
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
        Assert.Equal(first.Occurrences, second.Occurrences);
        Assert.Equal(2, handler.CallCount);
        Assert.Null(handler.IfNoneMatches[0]);
        Assert.Equal("\"fixture-etag\"", handler.IfNoneMatches[1]);

        HibpRangeCacheEntry? entry = await cache.GetOrDefaultAsync<HibpRangeCacheEntry?>(
            $"{HibpRangeCacheOptions.DefaultKeyPrefix}https://api.pwnedpasswords.com/range/{Sha1Prefix}|true",
            defaultValue: null);
        Assert.NotNull(entry);
        Assert.True(HibpRangeCacheCompression.IsCompressed(entry.Body));
        Assert.True(entry.Body.Length < fixture.Length);
        Assert.Equal(fixture, HibpRangeCacheCompression.Decompress(entry.Body));
        Assert.Equal("\"fixture-etag\"", entry.ETag);
    }

    [Fact]
    public async Task PaddedFixtureWithoutConditionalMetadata_IsCachedAndServedAsFreshHit()
    {
        byte[] fixture = LoadFixture("5BAA6-padded.txt");
        var handler = new StubHttpMessageHandler((_, _) => OkBytes(fixture));
        await using ServiceProvider provider = CreateProvider(handler);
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
        Assert.Equal(first.Occurrences, second.Occurrences);
        Assert.Equal(1, handler.CallCount);

        HibpRangeCacheEntry? entry = await cache.GetOrDefaultAsync<HibpRangeCacheEntry?>(
            $"{HibpRangeCacheOptions.DefaultKeyPrefix}https://api.pwnedpasswords.com/range/{Sha1Prefix}|true",
            defaultValue: null);
        Assert.NotNull(entry);
        Assert.True(HibpRangeCacheCompression.IsCompressed(entry.Body));
        Assert.True(entry.Body.Length < fixture.Length);
        Assert.Equal(fixture, HibpRangeCacheCompression.Decompress(entry.Body));
        Assert.Null(entry.ETag);
        Assert.Null(entry.LastModified);
    }

    [Theory]
    [InlineData(HttpStatusCode.TooManyRequests, "429.txt")]
    [InlineData(HttpStatusCode.ServiceUnavailable, "503.txt")]
    public async Task RecordedErrorResponses_ReturnUnavailableAndDoNotCache(
        HttpStatusCode statusCode,
        string fixtureName)
    {
        byte[] fixture = LoadFixture(fixtureName);
        var handler = new StubHttpMessageHandler((_, _) =>
            new HttpResponseMessage(statusCode)
            {
                Content = new ByteArrayContent(fixture)
            });
        await using ServiceProvider provider = CreateProvider(handler);
        var service = provider.GetRequiredService<IPasswordScreeningService>();
        var cache = provider
            .GetRequiredService<IFusionCacheProvider>()
            .GetCache(HibpRangeCacheOptions.CacheName);

        PasswordScreeningResult result = await service.ScreenAsync(
            new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.NotVerified, result.Status);
        Assert.Equal(PasswordScreeningFailureReasons.Unavailable, result.FailureReason);
        Assert.Equal(1, handler.CallCount);

        HibpRangeCacheEntry? entry = await cache.GetOrDefaultAsync<HibpRangeCacheEntry?>(
            $"{HibpRangeCacheOptions.DefaultKeyPrefix}https://api.pwnedpasswords.com/range/{Sha1Prefix}|true",
            defaultValue: null);
        Assert.Null(entry);
    }

    [Fact]
    public async Task RecordedNotModifiedResponse_WithoutCachedEntry_ReturnsUnavailable()
    {
        byte[] fixture = LoadFixture("304.txt");
        var handler = new StubHttpMessageHandler((_, _) =>
            new HttpResponseMessage(HttpStatusCode.NotModified)
            {
                Content = new ByteArrayContent(fixture)
            });
        await using ServiceProvider provider = CreateProvider(handler);
        var service = provider.GetRequiredService<IPasswordScreeningService>();
        var cache = provider
            .GetRequiredService<IFusionCacheProvider>()
            .GetCache(HibpRangeCacheOptions.CacheName);

        PasswordScreeningResult result = await service.ScreenAsync(
            new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.NotVerified, result.Status);
        Assert.Equal(PasswordScreeningFailureReasons.Unavailable, result.FailureReason);
        Assert.Equal(1, handler.CallCount);

        HibpRangeCacheEntry? entry = await cache.GetOrDefaultAsync<HibpRangeCacheEntry?>(
            $"{HibpRangeCacheOptions.DefaultKeyPrefix}https://api.pwnedpasswords.com/range/{Sha1Prefix}|true",
            defaultValue: null);
        Assert.Null(entry);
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

    private static HttpResponseMessage OkBytes(byte[] body, string? etag = null)
    {
        var response = new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new ByteArrayContent(body)
        };
        response.Content.Headers.ContentType = new MediaTypeHeaderValue("text/plain")
        {
            CharSet = "utf-8"
        };
        if (etag is not null)
        {
            response.Headers.ETag = new EntityTagHeaderValue(etag);
        }

        return response;
    }

    private static byte[] LoadFixture(string fileName) =>
        File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, "Fixtures", "Hibp", fileName));

    private sealed class StubHttpMessageHandler : HttpMessageHandler
    {
        private readonly Func<int, HttpRequestMessage, HttpResponseMessage> _respond;

        public StubHttpMessageHandler(Func<int, HttpRequestMessage, HttpResponseMessage> respond)
        {
            _respond = respond;
        }

        public int CallCount { get; private set; }

        public List<string?> IfNoneMatches { get; } = [];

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
            return Task.FromResult(_respond(index, request));
        }
    }
}
