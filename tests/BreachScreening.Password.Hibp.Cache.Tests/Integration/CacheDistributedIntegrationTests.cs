using System.Net;
using System.Net.Http.Headers;
using System.Text;
using BreachScreening.Password;
using BreachScreening.Password.Hibp;
using BreachScreening.Password.Hibp.Cache;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.DependencyInjection;
using ZiggyCreatures.Caching.Fusion;
using ZiggyCreatures.Caching.Fusion.Serialization.SystemTextJson;

namespace BreachScreening.Password.Hibp.Cache.Tests.Integration;

[Collection("HibpRangeCacheMetrics")]
public sealed class CacheDistributedIntegrationTests
{
    private const string Password = "password";
    private const string Sha1Suffix = "1E4C9B93F3F0682250B6CF8331B7EE68FD8";

    [Fact]
    public async Task AddHibpRangeCache_WithDistributedCache_RoundTripsEntryForRevalidation()
    {
        var distributedCache = new InMemoryDistributedCache();

        var firstHandler = new StubHttpMessageHandler((index, _) => index == 0
            ? OkWithConditionalMetadata($"{Sha1Suffix}:3", "\"etag-v1\"")
            : new HttpResponseMessage(HttpStatusCode.NotModified));
        await using (ServiceProvider firstProvider = CreateProvider(firstHandler, distributedCache))
        {
            var firstService = firstProvider.GetRequiredService<IPasswordScreeningService>();

            PasswordScreeningResult first = await firstService.ScreenAsync(
                new PasswordScreeningContext(Password));

            Assert.Equal(PasswordScreeningStatus.Breached, first.Status);
            Assert.Equal(1, firstHandler.CallCount);
        }

        Assert.NotEmpty(distributedCache.Entries);

        await Task.Delay(TimeSpan.FromMilliseconds(200));

        var secondHandler = new StubHttpMessageHandler((_, _) =>
            new HttpResponseMessage(HttpStatusCode.NotModified));
        await using (ServiceProvider secondProvider = CreateProvider(secondHandler, distributedCache))
        {
            var secondService = secondProvider.GetRequiredService<IPasswordScreeningService>();

            PasswordScreeningResult second = await secondService.ScreenAsync(
                new PasswordScreeningContext(Password));

            Assert.Equal(PasswordScreeningStatus.Breached, second.Status);
            Assert.Equal(3, second.Occurrences);
            Assert.Equal(1, secondHandler.CallCount);
            Assert.Equal("\"etag-v1\"", secondHandler.IfNoneMatches[0]);
        }
    }

    private static ServiceProvider CreateProvider(
        HttpMessageHandler handler,
        IDistributedCache distributedCache)
    {
        var services = new ServiceCollection();
        services
            .AddHibpPasswordScreening(options =>
            {
                options.BaseAddress = new Uri("https://api.pwnedpasswords.com/");
                options.UserAgent = "BreachScreening.Tests/1.0";
            })
            .ConfigurePrimaryHttpMessageHandler(() => handler);
        services
            .AddHibpRangeCache(options =>
            {
                options.Duration = TimeSpan.FromMilliseconds(50);
                options.FailSafeMaxDuration = TimeSpan.FromMinutes(1);
            })
            .WithDistributedCache(distributedCache, new FusionCacheSystemTextJsonSerializer());

        return services.BuildServiceProvider();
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

    private sealed class InMemoryDistributedCache : IDistributedCache
    {
        private readonly object _gate = new();
        private readonly Dictionary<string, byte[]> _entries = new(StringComparer.Ordinal);

        public IReadOnlyDictionary<string, byte[]> Entries
        {
            get
            {
                lock (_gate)
                {
                    return _entries.ToDictionary(
                        pair => pair.Key,
                        pair => pair.Value.ToArray(),
                        StringComparer.Ordinal);
                }
            }
        }

        public byte[]? Get(string key)
        {
            lock (_gate)
            {
                return _entries.TryGetValue(key, out byte[]? value) ? value.ToArray() : null;
            }
        }

        public Task<byte[]?> GetAsync(string key, CancellationToken token = default) =>
            Task.FromResult(Get(key));

        public void Set(string key, byte[] value, DistributedCacheEntryOptions options)
        {
            lock (_gate)
            {
                _entries[key] = value.ToArray();
            }
        }

        public Task SetAsync(
            string key,
            byte[] value,
            DistributedCacheEntryOptions options,
            CancellationToken token = default)
        {
            Set(key, value, options);
            return Task.CompletedTask;
        }

        public void Refresh(string key)
        {
        }

        public Task RefreshAsync(string key, CancellationToken token = default) =>
            Task.CompletedTask;

        public void Remove(string key)
        {
            lock (_gate)
            {
                _entries.Remove(key);
            }
        }

        public Task RemoveAsync(string key, CancellationToken token = default)
        {
            Remove(key);
            return Task.CompletedTask;
        }
    }
}
