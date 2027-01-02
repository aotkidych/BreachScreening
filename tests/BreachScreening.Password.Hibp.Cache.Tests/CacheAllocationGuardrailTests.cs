using System.Net;
using System.Text;
using BreachScreening.Password.Hibp.Cache;
using BreachScreening.Password.Hibp.Cache.Internal;
using Microsoft.Extensions.DependencyInjection;
using Xunit.Abstractions;
using ZiggyCreatures.Caching.Fusion;

namespace BreachScreening.Password.Hibp.Cache.Tests;

[CollectionDefinition("HibpCacheAllocations", DisableParallelization = true)]
public sealed class HibpCacheAllocationsCollection;

[Collection("HibpCacheAllocations")]
public sealed class CacheAllocationGuardrailTests(ITestOutputHelper output)
{
    private const string RangeUri = "https://example.com/range/ABCDE";
    private const long CompressedHitAllocationBound = 128 * 1024;
    private const long UncompressedHitAllocationBound = 64 * 1024;
    private const long MissAllocationBound = 512 * 1024;

    [Fact]
    public async Task CompressedFreshHit_AllocatesUnderBound()
    {
        byte[] body = BuildRangeBody();
        byte[] stored = HibpRangeCacheCompression.Compress(
            body,
            HibpRangeCacheCompressionSettings.Default);
        Assert.True(HibpRangeCacheCompression.IsCompressed(stored));

        await using ServiceProvider provider = CreateProvider();
        IFusionCache cache = provider
            .GetRequiredService<IFusionCacheProvider>()
            .GetCache(HibpRangeCacheOptions.CacheName);
        await cache.SetAsync(CacheKey(RangeUri), new HibpRangeCacheEntry { Body = stored });
        using HttpClient client = CreateClient(provider, new ThrowingHandler());

        long allocated = await MeasureAsync(() => SendAndConsumeAsync(client, RangeUri));

        output.WriteLine($"Compressed fresh hit allocated {allocated} bytes.");
        Assert.True(
            allocated < CompressedHitAllocationBound,
            $"Compressed fresh hit allocated {allocated} bytes, exceeding {CompressedHitAllocationBound}.");
    }

    [Fact]
    public async Task UncompressedFreshHit_AllocatesUnderBound()
    {
        byte[] body = BuildRangeBody();

        await using ServiceProvider provider = CreateProvider();
        IFusionCache cache = provider
            .GetRequiredService<IFusionCacheProvider>()
            .GetCache(HibpRangeCacheOptions.CacheName);
        await cache.SetAsync(CacheKey(RangeUri), new HibpRangeCacheEntry { Body = body });
        using HttpClient client = CreateClient(provider, new ThrowingHandler());

        long allocated = await MeasureAsync(() => SendAndConsumeAsync(client, RangeUri));

        output.WriteLine($"Uncompressed fresh hit allocated {allocated} bytes.");
        Assert.True(
            allocated < UncompressedHitAllocationBound,
            $"Uncompressed fresh hit allocated {allocated} bytes, exceeding {UncompressedHitAllocationBound}.");
    }

    [Fact]
    public async Task CacheMiss_AllocatesUnderBound()
    {
        byte[] body = BuildRangeBody();
        var inner = new UnknownLengthResponseHandler(body);

        await using ServiceProvider provider = CreateProvider();
        using HttpClient client = CreateClient(provider, inner);
        int requestIndex = 0;

        long allocated = await MeasureAsync(() =>
        {
            string prefix = (++requestIndex).ToString("X5");
            return SendAndConsumeAsync(client, $"https://example.com/range/{prefix}");
        });

        output.WriteLine($"Cache miss allocated {allocated} bytes.");
        Assert.True(
            allocated < MissAllocationBound,
            $"Cache miss allocated {allocated} bytes, exceeding {MissAllocationBound}.");
    }

    private static ServiceProvider CreateProvider()
    {
        var services = new ServiceCollection();
        services.AddHibpRangeCache();
        return services.BuildServiceProvider();
    }

    private static HttpClient CreateClient(
        ServiceProvider provider,
        HttpMessageHandler inner)
    {
        IFusionCacheProvider cacheProvider =
            provider.GetRequiredService<IFusionCacheProvider>();
        var handler = new CachingHibpPrefixRangeHandler(cacheProvider)
        {
            InnerHandler = inner
        };
        return new HttpClient(handler);
    }

    private static async Task<long> MeasureAsync(Func<Task> action)
    {
        await action();
        await action();

        long before = GC.GetTotalAllocatedBytes(precise: true);
        await action();
        return GC.GetTotalAllocatedBytes(precise: true) - before;
    }

    private static async Task SendAndConsumeAsync(HttpClient client, string uri)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, uri);
        using HttpResponseMessage response = await client.SendAsync(
            request,
            HttpCompletionOption.ResponseHeadersRead);
        await using Stream stream = await response.Content.ReadAsStreamAsync();
        await stream.CopyToAsync(Stream.Null);
    }

    private static string CacheKey(string uri) =>
        $"{HibpRangeCacheOptions.DefaultKeyPrefix}{uri}|false";

    private static byte[] BuildRangeBody()
    {
        var builder = new StringBuilder(256 * 1024);
        string line = $"{new string('A', 35)}:0\n";
        while (builder.Length + line.Length <= 256 * 1024)
        {
            builder.Append(line);
        }

        return Encoding.UTF8.GetBytes(builder.ToString());
    }

    private sealed class ThrowingHandler : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken) =>
            throw new InvalidOperationException("Inner handler should not be called.");
    }

    private sealed class UnknownLengthResponseHandler(byte[] body) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            var response = new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new UnknownLengthContent(body)
            };
            return Task.FromResult(response);
        }
    }

    private sealed class UnknownLengthContent(byte[] body) : HttpContent
    {
        protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context) =>
            stream.WriteAsync(body, 0, body.Length);

        protected override Task<Stream> CreateContentReadStreamAsync() =>
            Task.FromResult<Stream>(new MemoryStream(body, writable: false));

        protected override bool TryComputeLength(out long length)
        {
            length = 0;
            return false;
        }
    }
}
