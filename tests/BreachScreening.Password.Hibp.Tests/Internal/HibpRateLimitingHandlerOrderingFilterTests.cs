using BreachScreening.Password.Hibp.Internal;
using BreachScreening.Password.Hibp.Internal.RateLimiting;
using Microsoft.Extensions.Http;

namespace BreachScreening.Password.Hibp.Tests.Internal;

public sealed class HibpRateLimitingHandlerOrderingFilterTests
{
    [Fact]
    public void Filter_Configure_ThrowsArgumentNullException_WhenNextIsNull()
    {
        var filter = new HibpRateLimitingHandlerOrderingFilter();

        var exception = Assert.Throws<ArgumentNullException>(() => filter.Configure(null!));

        Assert.Equal("next", exception.ParamName);
    }

    [Fact]
    public void Filter_Configure_MovesRateLimitingHandlerToEnd_ForMatchingClient()
    {
        var filter = new HibpRateLimitingHandlerOrderingFilter();
        var first = new MarkerHandler();
        var rateLimiting = CreateRateLimitingHandler();
        var last = new MarkerHandler();
        var builder = new TestHandlerBuilder
        {
            Name = HibpPasswordScreeningServiceCollectionExtensions.HttpClientName
        };
        Action<HttpMessageHandlerBuilder> configure = filter.Configure(b =>
        {
            b.AdditionalHandlers.Add(first);
            b.AdditionalHandlers.Add(rateLimiting);
            b.AdditionalHandlers.Add(last);
        });

        configure(builder);

        Assert.Equal(3, builder.AdditionalHandlers.Count);
        Assert.Same(first, builder.AdditionalHandlers[0]);
        Assert.Same(last, builder.AdditionalHandlers[1]);
        Assert.Same(rateLimiting, builder.AdditionalHandlers[2]);
    }

    [Theory]
    [InlineData("OtherClient")]
    [InlineData("breachscreening.password.hibp")]
    public void Filter_Configure_DoesNotReorderHandlers_ForNonMatchingClient(string clientName)
    {
        var filter = new HibpRateLimitingHandlerOrderingFilter();
        var first = new MarkerHandler();
        var rateLimiting = CreateRateLimitingHandler();
        var last = new MarkerHandler();
        var builder = new TestHandlerBuilder { Name = clientName };
        Action<HttpMessageHandlerBuilder> configure = filter.Configure(b =>
        {
            b.AdditionalHandlers.Add(first);
            b.AdditionalHandlers.Add(rateLimiting);
            b.AdditionalHandlers.Add(last);
        });

        configure(builder);

        Assert.Equal(3, builder.AdditionalHandlers.Count);
        Assert.Same(first, builder.AdditionalHandlers[0]);
        Assert.Same(rateLimiting, builder.AdditionalHandlers[1]);
        Assert.Same(last, builder.AdditionalHandlers[2]);
    }

    private static HibpRateLimitingHandler CreateRateLimitingHandler()
    {
        var options = new HibpPasswordScreeningOptions
        {
            BaseAddress = new Uri("https://api.pwnedpasswords.com/"),
            UserAgent = "BreachScreening.Tests/1.0",
            RateLimiting = new HibpRateLimitingOptions { Enabled = false }
        };

        return new HibpRateLimitingHandler(new HibpOutboundRateLimiter(options));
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
