using System.Net;
using System.Reflection;
using System.Text;
using BreachScreening.Password.Hibp.Cache;
using BreachScreening.Password.Hibp.Cache.Internal;
using ZiggyCreatures.Caching.Fusion;

namespace BreachScreening.Password.Hibp.Cache.Tests;

public sealed class CachingHibpPrefixRangeHandlerRaceTests
{
    // Default SHA-1 range requests use a 5-character prefix, leaving a 35-character suffix.
    private static readonly string AlphaBody = $"{new string('A', 35)}:1";
    private static readonly string BetaBody = $"{new string('B', 35)}:22";

    [Fact]
    public async Task SendAsync_UsesFreshEntry_WhenSecondReadReturnsNewerEntryWithoutConditionalMetadata()
    {
        var proxy = DispatchProxy.Create<IFusionCache, ScriptedFusionCacheProxy>();
        var fake = (ScriptedFusionCacheProxy)(object)proxy;
        fake.FirstEntry = Entry(AlphaBody);
        fake.SecondEntry = Entry(BetaBody);
        var inner = new StubHttpMessageHandler(
            (_, _) => throw new InvalidOperationException("Inner handler should not be called."));
        var handler = new CachingHibpPrefixRangeHandler(new FakeFusionCacheProvider(proxy))
        {
            InnerHandler = inner
        };
        using var client = new HttpClient(handler);

        string body = await SendAsync(client);

        Assert.Equal(BetaBody, body);
        Assert.Equal(0, inner.CallCount);
        Assert.Equal(2, fake.GetCallCount);
    }

    [Fact]
    public async Task SendAsync_UsesFreshEntry_WhenSecondReadReturnsEntryWithConditionalMetadata()
    {
        var proxy = DispatchProxy.Create<IFusionCache, ScriptedFusionCacheProxy>();
        var fake = (ScriptedFusionCacheProxy)(object)proxy;
        fake.FirstEntry = Entry(AlphaBody);
        fake.SecondEntry = new HibpRangeCacheEntry
        {
            Body = Encoding.UTF8.GetBytes(BetaBody),
            ETag = "\"etag-b\""
        };
        var inner = new StubHttpMessageHandler(
            (_, _) => throw new InvalidOperationException("Inner handler should not be called."));
        var handler = new CachingHibpPrefixRangeHandler(new FakeFusionCacheProvider(proxy))
        {
            InnerHandler = inner
        };
        using var client = new HttpClient(handler);

        string body = await SendAsync(client);

        Assert.Equal(BetaBody, body);
        Assert.Equal(0, inner.CallCount);
        Assert.Equal(2, fake.GetCallCount);
    }

    private static HibpRangeCacheEntry Entry(string body) =>
        new() { Body = Encoding.UTF8.GetBytes(body) };

    private static async Task<string> SendAsync(HttpClient client)
    {
        using var request = new HttpRequestMessage(
            HttpMethod.Get,
            new Uri("https://example.com/range/ABCDE"));
        using HttpResponseMessage response = await client.SendAsync(request);
        return await response.Content.ReadAsStringAsync();
    }

    private sealed class FakeFusionCacheProvider(IFusionCache cache) : IFusionCacheProvider
    {
        public IFusionCache GetCache(string cacheName) => cache;

        public IFusionCache? GetCacheOrNull(string cacheName) => cache;
    }

    private class ScriptedFusionCacheProxy : DispatchProxy
    {
        private int _getCallCount;

        public HibpRangeCacheEntry? FirstEntry { get; set; }

        public HibpRangeCacheEntry? SecondEntry { get; set; }

        public int GetCallCount => Volatile.Read(ref _getCallCount);

        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args)
        {
            string methodName = targetMethod?.Name
                ?? throw new InvalidOperationException("Target method was null.");

            if (methodName == nameof(IFusionCache.GetOrDefaultAsync))
            {
                int callNumber = Interlocked.Increment(ref _getCallCount);
                object? value = callNumber == 1 ? FirstEntry : SecondEntry;
                return CreateAsyncResult(targetMethod.ReturnType, targetMethod.GetGenericArguments()[0], value);
            }

            if (methodName == nameof(IFusionCache.SetAsync))
            {
                return CreateAsyncResult(targetMethod!.ReturnType, valueType: null, value: null);
            }

            throw new NotSupportedException($"Unexpected IFusionCache call '{methodName}'.");
        }

        private static object CreateAsyncResult(Type returnType, Type? valueType, object? value)
        {
            if (returnType == typeof(ValueTask))
            {
                return ValueTask.CompletedTask;
            }

            if (returnType == typeof(Task))
            {
                return Task.CompletedTask;
            }

            if (returnType.IsGenericType
                && returnType.GetGenericTypeDefinition() == typeof(ValueTask<>))
            {
                Type resultType = returnType.GetGenericArguments()[0];
                object? result = valueType == resultType
                    ? value
                    : resultType.IsValueType ? Activator.CreateInstance(resultType) : null;
                return Activator.CreateInstance(returnType, new object?[] { result })!;
            }

            if (returnType.IsGenericType
                && returnType.GetGenericTypeDefinition() == typeof(Task<>))
            {
                Type resultType = returnType.GetGenericArguments()[0];
                object? result = valueType == resultType
                    ? value
                    : resultType.IsValueType ? Activator.CreateInstance(resultType) : null;
                return typeof(Task)
                    .GetMethod(nameof(Task.FromResult))!
                    .MakeGenericMethod(resultType)
                    .Invoke(null, [result])!;
            }

            throw new NotSupportedException($"Unsupported return type '{returnType}'.");
        }
    }

    private sealed class StubHttpMessageHandler(
        Func<HttpRequestMessage, CancellationToken, HttpResponseMessage> respond)
        : HttpMessageHandler
    {
        public int CallCount { get; private set; }

        public string? IfNoneMatch { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            CallCount++;
            IfNoneMatch = request.Headers.TryGetValues("If-None-Match", out IEnumerable<string>? values)
                ? values.Single()
                : null;

            return Task.FromResult(respond(request, cancellationToken));
        }
    }
}
