using System.Net;
using System.Reflection;
using System.Runtime.ExceptionServices;
using BreachScreening.Password.Hibp.Internal;
using Microsoft.Extensions.Http;

namespace BreachScreening.Password.Hibp.Tests.Internal;

public sealed class HibpHttpMetricsEnrichmentTests
{
    [Fact]
    public void Filter_Configure_ThrowsArgumentNullException_WhenNextIsNull()
    {
        var filter = new HibpHttpMetricsEnrichmentFilter();

        var exception = Assert.Throws<ArgumentNullException>(() => filter.Configure(null!));

        Assert.Equal("next", exception.ParamName);
    }

    [Fact]
    public void Filter_Configure_InvokesNextThenAppendsEnrichmentHandler_ForMatchingClient()
    {
        var filter = new HibpHttpMetricsEnrichmentFilter();
        var marker = new MarkerHandler();
        var builder = new TestHandlerBuilder
        {
            Name = HibpPasswordScreeningServiceCollectionExtensions.HttpClientName
        };
        bool nextCalled = false;
        Action<HttpMessageHandlerBuilder> configure = filter.Configure(b =>
        {
            nextCalled = true;
            b.AdditionalHandlers.Add(marker);
        });

        Assert.False(nextCalled);
        configure(builder);

        Assert.True(nextCalled);
        Assert.Equal(2, builder.AdditionalHandlers.Count);
        Assert.Same(marker, builder.AdditionalHandlers[0]);
        Assert.IsType<HibpHttpMetricsEnrichmentHandler>(builder.AdditionalHandlers[1]);
    }

    [Theory]
    [InlineData("OtherClient")]
    [InlineData("breachscreening.password.hibp")]
    public void Filter_Configure_DoesNotAppendEnrichmentHandler_ForNonMatchingClient(string clientName)
    {
        var filter = new HibpHttpMetricsEnrichmentFilter();
        var builder = new TestHandlerBuilder { Name = clientName };
        bool nextCalled = false;
        Action<HttpMessageHandlerBuilder> configure = filter.Configure(b =>
        {
            nextCalled = true;
            b.AdditionalHandlers.Add(new MarkerHandler());
        });

        configure(builder);

        Assert.True(nextCalled);
        Assert.Single(builder.AdditionalHandlers);
        Assert.IsType<MarkerHandler>(builder.AdditionalHandlers[0]);
    }

    [Fact]
    public async Task Handler_SendAsync_ThrowsArgumentNullException_WhenRequestIsNull()
    {
        var handler = new HibpHttpMetricsEnrichmentHandler
        {
            InnerHandler = new StubHttpMessageHandler()
        };

        var exception = await Assert.ThrowsAsync<ArgumentNullException>(
            () => InvokeSendAsync(handler, null));

        Assert.Equal("request", exception.ParamName);
    }

    [Fact]
    public async Task Handler_SendAsync_ForwardsRequestToInnerHandler()
    {
        var inner = new StubHttpMessageHandler();
        var handler = new HibpHttpMetricsEnrichmentHandler
        {
            InnerHandler = inner
        };
        using var request = new HttpRequestMessage(
            HttpMethod.Get,
            new Uri("https://api.pwnedpasswords.com/range/ABCDE"));

        using HttpResponseMessage response = await InvokeSendAsync(handler, request);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(1, inner.CallCount);
    }

    private static async Task<HttpResponseMessage> InvokeSendAsync(
        DelegatingHandler handler,
        HttpRequestMessage? request)
    {
        MethodInfo method = typeof(DelegatingHandler).GetMethod(
            "SendAsync",
            BindingFlags.Instance | BindingFlags.NonPublic,
            binder: null,
            types: [typeof(HttpRequestMessage), typeof(CancellationToken)],
            modifiers: null)
            ?? throw new InvalidOperationException("DelegatingHandler.SendAsync not found.");

        try
        {
            var task = (Task<HttpResponseMessage>)method.Invoke(
                handler,
                [request!, CancellationToken.None])!;
            return await task;
        }
        catch (TargetInvocationException ex) when (ex.InnerException is not null)
        {
            ExceptionDispatchInfo.Capture(ex.InnerException).Throw();
            throw;
        }
    }

    private sealed class TestHandlerBuilder : HttpMessageHandlerBuilder
    {
        public override string Name { get; set; } = string.Empty;

        public override IServiceProvider Services { get; } = new EmptyServiceProvider();

        public override HttpMessageHandler PrimaryHandler { get; set; } = new StubHttpMessageHandler();

        public override IList<DelegatingHandler> AdditionalHandlers { get; } =
            new List<DelegatingHandler>();

        public override HttpMessageHandler Build() => throw new NotSupportedException();
    }

    private sealed class MarkerHandler : DelegatingHandler;

    private sealed class EmptyServiceProvider : IServiceProvider
    {
        public object? GetService(Type serviceType) => null;
    }

    private sealed class StubHttpMessageHandler : HttpMessageHandler
    {
        public int CallCount { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            CallCount++;
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK));
        }
    }
}
