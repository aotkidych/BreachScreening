using System.Net;
using System.Text;
using BreachScreening.Password.Hibp;
using Microsoft.Extensions.DependencyInjection;

namespace BreachScreening.Password.Hibp.Tests.Integration;

public sealed class NoDecisionCompositionIntegrationTests
{
    private const string Password = "password";
    private const string Sha1Suffix = "1E4C9B93F3F0682250B6CF8331B7EE68FD8";

    [Fact]
    public async Task ScreenAsync_ContinuesFromNoDecisionProvider_ToHibpProvider()
    {
        var noDecisionProvider = new StubProvider(PasswordScreeningResult.NoDecision);
        var handler = new StubHttpMessageHandler(() => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent($"{Sha1Suffix}:3", Encoding.UTF8)
        });
        var services = new ServiceCollection();
        services.AddSingleton<IPasswordScreeningProvider>(noDecisionProvider);
        services
            .AddHibpPasswordScreening(options =>
            {
                options.BaseAddress = new Uri("https://api.pwnedpasswords.com/");
                options.UserAgent = "BreachScreening.Tests/1.0";
            })
            .ConfigurePrimaryHttpMessageHandler(() => handler);

        await using ServiceProvider provider = services.BuildServiceProvider();
        PasswordScreeningResult result = await provider
            .GetRequiredService<IPasswordScreeningService>()
            .ScreenAsync(new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.Breached, result.Status);
        Assert.Equal(3, result.Occurrences);
        Assert.Equal(1, noDecisionProvider.CallCount);
        Assert.Equal(1, handler.CallCount);
    }

    [Fact]
    public async Task ScreenAsync_ReturnsNotBreached_WhenOnlyProviderReturnsNoDecision()
    {
        var noDecisionProvider = new StubProvider(PasswordScreeningResult.NoDecision);
        var services = new ServiceCollection();
        services.AddSingleton<IPasswordScreeningProvider>(noDecisionProvider);
        services.AddPasswordScreening();

        await using ServiceProvider provider = services.BuildServiceProvider();
        PasswordScreeningResult result = await provider
            .GetRequiredService<IPasswordScreeningService>()
            .ScreenAsync(new PasswordScreeningContext(Password));

        Assert.Same(PasswordScreeningResult.NotBreached, result);
        Assert.Equal(1, noDecisionProvider.CallCount);
    }

    [Fact]
    public async Task ScreenAsync_PreservesLaterNotVerified_WhenEarlierProviderReturnsNoDecision()
    {
        PasswordScreeningResult timeout =
            PasswordScreeningResult.NotVerified(PasswordScreeningFailureReasons.Timeout);
        var noDecisionProvider = new StubProvider(PasswordScreeningResult.NoDecision);
        var failingProvider = new StubProvider(timeout);
        var services = new ServiceCollection();
        services.AddSingleton<IPasswordScreeningProvider>(noDecisionProvider);
        services.AddSingleton<IPasswordScreeningProvider>(failingProvider);
        services.AddPasswordScreening();

        await using ServiceProvider provider = services.BuildServiceProvider();
        PasswordScreeningResult result = await provider
            .GetRequiredService<IPasswordScreeningService>()
            .ScreenAsync(new PasswordScreeningContext(Password));

        Assert.Same(timeout, result);
        Assert.Equal(1, noDecisionProvider.CallCount);
        Assert.Equal(1, failingProvider.CallCount);
    }

    private sealed class StubProvider(PasswordScreeningResult result) : IPasswordScreeningProvider
    {
        public int CallCount { get; private set; }

        public Task<PasswordScreeningResult> ScreenAsync(
            PasswordScreeningContext context,
            CancellationToken cancellationToken = default)
        {
            CallCount++;
            return Task.FromResult(result);
        }
    }

    private sealed class StubHttpMessageHandler(
        Func<HttpResponseMessage> respond) : HttpMessageHandler
    {
        public int CallCount { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            CallCount++;
            return Task.FromResult(respond());
        }
    }
}
