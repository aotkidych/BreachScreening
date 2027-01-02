using System.Net;
using System.Text;
using BreachScreening.Password.Hibp;
using Microsoft.Extensions.DependencyInjection;

namespace BreachScreening.Password.Blacklist.Tests.Integration;

public sealed class BlacklistHibpIntegrationTests
{
    private const string BlockedPassword = "password";
    private const string SafePassword = "BreachScreening-Safe-Not-In-Top-1000-2026!";
    private const string Sha1Suffix = "1E4C9B93F3F0682250B6CF8331B7EE68FD8";
    private const string SafeSha1Prefix = "F484C";
    private const string SafeSha1Suffix = "01874E70543181FCC7549A11F5E531A38E8";

    [Fact]
    public async Task ScreenAsync_BlocksCommonPassword_WithoutCallingHibp()
    {
        var handler = new StubHttpMessageHandler(() => Ok($"{Sha1Suffix}:3"));
        await using ServiceProvider provider = CreateProvider(handler);
        IPasswordScreeningService service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult result = await service.ScreenAsync(
            new PasswordScreeningContext(BlockedPassword));

        Assert.Equal(PasswordScreeningStatus.Breached, result.Status);
        Assert.Equal(1, result.Occurrences);
        Assert.Equal(0, handler.CallCount);
    }

    [Fact]
    public async Task ScreenAsync_BlocksCommonPassword_WhenBlacklistRegisteredAfterHibp()
    {
        var handler = new StubHttpMessageHandler(() => Ok($"{Sha1Suffix}:3"));
        await using ServiceProvider provider = CreateProvider(handler, blacklistFirst: false);
        IPasswordScreeningService service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult result = await service.ScreenAsync(
            new PasswordScreeningContext(BlockedPassword));

        Assert.Equal(PasswordScreeningStatus.Breached, result.Status);
        Assert.Equal(1, result.Occurrences);
        Assert.Equal(0, handler.CallCount);
    }

    [Fact]
    public async Task ScreenAsync_BlocksConfiguredAdditionalPassword_WithoutCallingHibp()
    {
        var handler = new StubHttpMessageHandler(() => Ok($"{Sha1Suffix}:3"));
        await using ServiceProvider provider = CreateProvider(
            handler,
            options => options.AdditionalPasswords = new[] { SafePassword });
        IPasswordScreeningService service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult result = await service.ScreenAsync(
            new PasswordScreeningContext(SafePassword));

        Assert.Equal(PasswordScreeningStatus.Breached, result.Status);
        Assert.Equal(1, result.Occurrences);
        Assert.Equal(0, handler.CallCount);
    }

    [Fact]
    public async Task ScreenAsync_ContinuesToHibpAndReturnsBreach_WhenPasswordIsNotInBlacklist()
    {
        var handler = new StubHttpMessageHandler(() => Ok($"{SafeSha1Suffix}:7"));
        await using ServiceProvider provider = CreateProvider(handler);
        IPasswordScreeningService service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult result = await service.ScreenAsync(
            new PasswordScreeningContext(SafePassword));

        Assert.Equal(PasswordScreeningStatus.Breached, result.Status);
        Assert.Equal(7, result.Occurrences);
        Assert.Null(result.FailureReason);
        Assert.Equal(1, handler.CallCount);
        Uri requestUri = Assert.Single(handler.RequestUris)!;
        Assert.Equal(
            $"https://api.pwnedpasswords.com/range/{SafeSha1Prefix}",
            requestUri.AbsoluteUri);
    }

    [Fact]
    public async Task ScreenAsync_ReturnsNotBreached_WhenPasswordIsNotInBlacklistAndHibpHasNoMatch()
    {
        var handler = new StubHttpMessageHandler(() => Ok($"{Sha1Suffix}:3"));
        await using ServiceProvider provider = CreateProvider(handler);
        IPasswordScreeningService service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult result = await service.ScreenAsync(
            new PasswordScreeningContext(SafePassword));

        Assert.Equal(PasswordScreeningStatus.NotBreached, result.Status);
        Assert.Equal(1, handler.CallCount);
        Uri requestUri = Assert.Single(handler.RequestUris)!;
        Assert.Equal(
            $"https://api.pwnedpasswords.com/range/{SafeSha1Prefix}",
            requestUri.AbsoluteUri);
    }

    [Fact]
    public async Task ScreenAsync_PreservesHibpNotVerified_WhenBlacklistMisses()
    {
        var handler = new StubHttpMessageHandler(
            () => new HttpResponseMessage(HttpStatusCode.ServiceUnavailable));
        await using ServiceProvider provider = CreateProvider(handler);
        IPasswordScreeningService service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult result = await service.ScreenAsync(
            new PasswordScreeningContext(SafePassword));

        Assert.Equal(PasswordScreeningStatus.NotVerified, result.Status);
        Assert.Equal(PasswordScreeningFailureReasons.Unavailable, result.FailureReason);
        Assert.Equal(1, handler.CallCount);
    }

    private static ServiceProvider CreateProvider(
        HttpMessageHandler handler,
        Action<BlacklistPasswordScreeningOptions>? configureBlacklist = null,
        bool blacklistFirst = true)
    {
        var services = new ServiceCollection();
        if (!blacklistFirst)
        {
            AddHibp();
        }

        if (configureBlacklist is null)
        {
            services.AddBlacklistPasswordScreening();
        }
        else
        {
            services.AddBlacklistPasswordScreening(configureBlacklist);
        }

        if (blacklistFirst)
        {
            AddHibp();
        }

        return services.BuildServiceProvider();

        void AddHibp()
        {
            services
                .AddHibpPasswordScreening(options =>
                {
                    options.BaseAddress = new Uri("https://api.pwnedpasswords.com/");
                    options.UserAgent = "BreachScreening.Tests/1.0";
                })
                .ConfigurePrimaryHttpMessageHandler(() => handler);
        }
    }

    private static HttpResponseMessage Ok(string body) =>
        new(HttpStatusCode.OK)
        {
            Content = new StringContent(body, Encoding.UTF8)
        };

    private sealed class StubHttpMessageHandler(
        Func<HttpResponseMessage> respond) : HttpMessageHandler
    {
        public int CallCount { get; private set; }

        public List<Uri?> RequestUris { get; } = [];

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            CallCount++;
            RequestUris.Add(request.RequestUri);
            return Task.FromResult(respond());
        }
    }
}
