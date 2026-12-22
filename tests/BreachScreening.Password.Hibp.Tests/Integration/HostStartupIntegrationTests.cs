using System.Net;
using System.Text;
using BreachScreening.Password;
using BreachScreening.Password.Hibp;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace BreachScreening.Password.Hibp.Tests.Integration;

public sealed class HostStartupIntegrationTests
{
    private const string Password = "password";
    private const string Sha1Suffix = "1E4C9B93F3F0682250B6CF8331B7EE68FD8";

    [Fact]
    public async Task StartAsync_StartsHostAndUsesBoundConfiguration()
    {
        var handler = new StubHttpMessageHandler(_ => Ok($"{Sha1Suffix}:1"));
        HostApplicationBuilder builder = CreateBuilder(
            ("Hibp:BaseAddress", "https://api.pwnedpasswords.com/"),
            ("Hibp:UserAgent", "HostTests/1.0"));
        builder.Services
            .AddHibpPasswordScreening(options => builder.Configuration.GetSection("Hibp").Bind(options))
            .ConfigurePrimaryHttpMessageHandler(() => handler);
        using IHost host = builder.Build();

        await host.StartAsync();
        try
        {
            var service = host.Services.GetRequiredService<IPasswordScreeningService>();

            PasswordScreeningResult result = await service.ScreenAsync(
                new PasswordScreeningContext(Password));

            Assert.Equal(PasswordScreeningStatus.Breached, result.Status);
            Assert.Equal("HostTests/1.0", handler.LastUserAgent);
        }
        finally
        {
            await host.StopAsync();
        }
    }

    [Theory]
    [InlineData("http://api.pwnedpasswords.com/", "HostTests/1.0", null, "AllowInsecureHttp")]
    [InlineData("https://api.pwnedpasswords.com/", "HostTests/1.0\r\nInjected: value", null, "control characters")]
    [InlineData("https://api.pwnedpasswords.com/", "HostTests/1.0", "00:00:00", "Timeout")]
    public async Task StartAsync_FailsWithOptionsValidationException_WhenConfigurationIsInvalid(
        string baseAddress,
        string userAgent,
        string? timeout,
        string expectedMessage)
    {
        HostApplicationBuilder builder = CreateBuilder(
            ("Hibp:BaseAddress", baseAddress),
            ("Hibp:UserAgent", userAgent),
            ("Hibp:Timeout", timeout));
        builder.Services.AddHibpPasswordScreening(
            options => builder.Configuration.GetSection("Hibp").Bind(options));
        using IHost host = builder.Build();

        var exception = await Assert.ThrowsAsync<OptionsValidationException>(
            async () => await host.StartAsync());
        Assert.Contains(expectedMessage, exception.Message);
    }

    [Fact]
    public async Task ResolveScreeningService_IgnoresLaterMutationOfIOptionsValue()
    {
        var handler = new StubHttpMessageHandler(_ => Ok($"{Sha1Suffix}:1"));
        HostApplicationBuilder builder = CreateBuilder(
            ("Hibp:BaseAddress", "https://api.pwnedpasswords.com/"),
            ("Hibp:UserAgent", "Original/1.0"));
        builder.Services
            .AddHibpPasswordScreening(options => builder.Configuration.GetSection("Hibp").Bind(options))
            .ConfigurePrimaryHttpMessageHandler(() => handler);
        using IHost host = builder.Build();
        await host.StartAsync();
        try
        {
            var service = host.Services.GetRequiredService<IPasswordScreeningService>();
            var options = host.Services
                .GetRequiredService<IOptions<HibpPasswordScreeningOptions>>()
                .Value;
            options.UserAgent = "Mutated/1.0";
            options.AddPadding = false;

            PasswordScreeningResult result = await service.ScreenAsync(
                new PasswordScreeningContext(Password));

            Assert.Equal(PasswordScreeningStatus.Breached, result.Status);
            Assert.Equal("Original/1.0", handler.LastUserAgent);
            Assert.Equal("true", handler.LastAddPadding);
        }
        finally
        {
            await host.StopAsync();
        }
    }

    [Fact]
    public async Task ResolveScreeningServiceAcrossParallelScopes_AllowsConcurrentScreening()
    {
        var handler = new StubHttpMessageHandler(_ => Ok($"{Sha1Suffix}:1"));
        HostApplicationBuilder builder = CreateBuilder(
            ("Hibp:BaseAddress", "https://api.pwnedpasswords.com/"),
            ("Hibp:UserAgent", "HostTests/1.0"));
        builder.Services
            .AddHibpPasswordScreening(options => builder.Configuration.GetSection("Hibp").Bind(options))
            .ConfigurePrimaryHttpMessageHandler(() => handler);
        using IHost host = builder.Build();
        await host.StartAsync();
        try
        {
            Task<PasswordScreeningStatus[]>[] tasks = Enumerable.Range(0, 4)
                .Select(async _ =>
                {
                    using var scope = host.Services.CreateScope();
                    var service = scope.ServiceProvider
                        .GetRequiredService<IPasswordScreeningService>();
                    PasswordScreeningResult first = await service.ScreenAsync(
                        new PasswordScreeningContext(Password));
                    PasswordScreeningResult second = await service.ScreenAsync(
                        new PasswordScreeningContext(Password));
                    return new[] { first.Status, second.Status };
                })
                .ToArray();

            PasswordScreeningStatus[][] results = await Task.WhenAll(tasks);

            Assert.All(results, statuses =>
                Assert.All(statuses, status => Assert.Equal(PasswordScreeningStatus.Breached, status)));
            Assert.Equal(8, handler.CallCount);
        }
        finally
        {
            await host.StopAsync();
        }
    }

    private static HostApplicationBuilder CreateBuilder(params (string Key, string? Value)[] values)
    {
        HostApplicationBuilder builder = Host.CreateApplicationBuilder();
        builder.Logging.ClearProviders();
        builder.Configuration.AddInMemoryCollection(
            values
                .Where(value => value.Value is not null)
                .Select(value => new KeyValuePair<string, string?>(value.Key, value.Value)));
        return builder;
    }

    private static HttpResponseMessage Ok(string body) =>
        new(HttpStatusCode.OK)
        {
            Content = new StringContent(body, Encoding.UTF8)
        };

    private sealed class StubHttpMessageHandler : HttpMessageHandler
    {
        private readonly object _gate = new();
        private readonly Func<HttpRequestMessage, HttpResponseMessage> _respond;
        private int _callCount;

        public StubHttpMessageHandler(Func<HttpRequestMessage, HttpResponseMessage> respond)
        {
            _respond = respond;
        }

        public int CallCount
        {
            get
            {
                lock (_gate)
                {
                    return _callCount;
                }
            }
        }

        public string? LastUserAgent { get; private set; }

        public string? LastAddPadding { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            lock (_gate)
            {
                _callCount++;
                LastUserAgent = request.Headers.TryGetValues(HibpHeaderNames.UserAgent, out IEnumerable<string>? userAgent)
                    ? string.Join(",", userAgent)
                    : null;
                LastAddPadding = request.Headers.TryGetValues(HibpHeaderNames.AddPadding, out IEnumerable<string>? addPadding)
                    ? string.Join(",", addPadding)
                    : null;
            }

            return Task.FromResult(_respond(request));
        }
    }
}
