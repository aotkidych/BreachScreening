using BreachScreening.Password.Hibp;
using BreachScreening.Password.Hibp.Cache;
using BreachScreening.Password.Hibp.Cache.Internal;
using Microsoft.Extensions.Http;
using ZiggyCreatures.Caching.Fusion;

namespace BreachScreening.Password.Hibp.Cache.Tests;

public sealed class CachingHibpPrefixRangeHandlerOrderingFilterTests
{
    [Fact]
    public void Filter_Configure_ThrowsArgumentNullException_WhenNextIsNull()
    {
        var filter = new CachingHibpPrefixRangeHandlerOrderingFilter();

        var exception = Assert.Throws<ArgumentNullException>(() => filter.Configure(null!));

        Assert.Equal("next", exception.ParamName);
    }

    [Fact]
    public void Filter_Configure_MovesCacheHandlerToFront_ForMatchingClient()
    {
        var filter = new CachingHibpPrefixRangeHandlerOrderingFilter();
        var first = new MarkerHandler();
        var cacheHandler = CreateCacheHandler();
        var last = new MarkerHandler();
        var builder = new TestHandlerBuilder
        {
            Name = HibpPasswordScreeningServiceCollectionExtensions.HttpClientName
        };
        Action<HttpMessageHandlerBuilder> configure = filter.Configure(b =>
        {
            b.AdditionalHandlers.Add(first);
            b.AdditionalHandlers.Add(cacheHandler);
            b.AdditionalHandlers.Add(last);
        });

        configure(builder);

        Assert.Equal(3, builder.AdditionalHandlers.Count);
        Assert.Same(cacheHandler, builder.AdditionalHandlers[0]);
        Assert.Same(first, builder.AdditionalHandlers[1]);
        Assert.Same(last, builder.AdditionalHandlers[2]);
    }

    [Theory]
    [InlineData("OtherClient")]
    [InlineData("breachscreening.password.hibp")]
    public void Filter_Configure_DoesNotReorderHandlers_ForNonMatchingClient(string clientName)
    {
        var filter = new CachingHibpPrefixRangeHandlerOrderingFilter();
        var first = new MarkerHandler();
        var cacheHandler = CreateCacheHandler();
        var last = new MarkerHandler();
        var builder = new TestHandlerBuilder { Name = clientName };
        Action<HttpMessageHandlerBuilder> configure = filter.Configure(b =>
        {
            b.AdditionalHandlers.Add(first);
            b.AdditionalHandlers.Add(cacheHandler);
            b.AdditionalHandlers.Add(last);
        });

        configure(builder);

        Assert.Equal(3, builder.AdditionalHandlers.Count);
        Assert.Same(first, builder.AdditionalHandlers[0]);
        Assert.Same(cacheHandler, builder.AdditionalHandlers[1]);
        Assert.Same(last, builder.AdditionalHandlers[2]);
    }

    private static CachingHibpPrefixRangeHandler CreateCacheHandler() =>
        new(new FakeFusionCacheProvider());

    private sealed class FakeFusionCacheProvider : IFusionCacheProvider
    {
        private readonly IFusionCache _cache = new FusionCache(
            Microsoft.Extensions.Options.Options.Create(new FusionCacheOptions()));

        public IFusionCache GetCache(string cacheName) => _cache;

        public IFusionCache? GetCacheOrNull(string cacheName) => _cache;
    }

    private sealed class TestHandlerBuilder : HttpMessageHandlerBuilder
    {
        public override string Name { get; set; } = string.Empty;

        public override IServiceProvider Services { get; } = new EmptyServiceProvider();

        public override HttpMessageHandler PrimaryHandler { get; set; } = new MarkerHandler();

        public override IList<DelegatingHandler> AdditionalHandlers { get; } =
            new List<DelegatingHandler>();

        public override HttpMessageHandler Build() => throw new NotSupportedException();
    }

    private sealed class MarkerHandler : DelegatingHandler;

    private sealed class EmptyServiceProvider : IServiceProvider
    {
        public object? GetService(Type serviceType) => null;
    }
}
