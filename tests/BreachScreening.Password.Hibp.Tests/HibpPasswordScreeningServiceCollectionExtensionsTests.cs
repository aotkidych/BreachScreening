using System.Net;
using System.Text;
using BreachScreening.Password;
using BreachScreening.Password.Hibp;
using BreachScreening.Password.Hibp.Internal;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Http;
using Microsoft.Extensions.Options;

namespace BreachScreening.Password.Hibp.Tests;

public sealed class HibpPasswordScreeningServiceCollectionExtensionsTests
{
    private const string Password = "password";
    private const string Sha1Prefix = "5BAA6";
    private const string Sha1Suffix = "1E4C9B93F3F0682250B6CF8331B7EE68FD8";

    [Fact]
    public void AddHibpPasswordScreening_ThrowsArgumentNullException_WhenServicesIsNull()
    {
        IServiceCollection? services = null;

        Assert.Throws<ArgumentNullException>(() =>
            services!.AddHibpPasswordScreening(options =>
            {
                options.BaseAddress = new Uri("https://api.pwnedpasswords.com/");
                options.UserAgent = "MyApp/1.0";
            }));
    }

    [Fact]
    public void AddHibpPasswordScreening_ThrowsArgumentNullException_WhenConfigureOptionsIsNull()
    {
        var services = new ServiceCollection();

        Assert.Throws<ArgumentNullException>(() =>
            services.AddHibpPasswordScreening(null!));
    }

    [Fact]
    public async Task AddHibpPasswordScreening_RegistersWorkingService_UsingReadmeConfiguration()
    {
        var handler = new StubHttpMessageHandler(
            _ => new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent($"{Sha1Suffix}:1", Encoding.UTF8)
            });
        var services = new ServiceCollection();

        services.AddHibpPasswordScreening(options =>
        {
            options.BaseAddress = new Uri("https://api.pwnedpasswords.com/");
            options.UserAgent = "MyApp/1.0";
        }).ConfigurePrimaryHttpMessageHandler(() => handler);

        await using ServiceProvider provider = services.BuildServiceProvider();
        var service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult result = await service.ScreenAsync(
            new PasswordScreeningContext(Password));

        Assert.Equal(PasswordScreeningStatus.Breached, result.Status);
        Assert.Equal(1, result.Occurrences);
        Assert.Equal(1, handler.CallCount);
        Assert.Equal(
            $"https://api.pwnedpasswords.com/range/{Sha1Prefix}",
            handler.RequestUri!.AbsoluteUri);
        Assert.Equal("MyApp/1.0", handler.UserAgent);
    }

    [Fact]
    public void AddHibpPasswordScreening_ConfiguresOptionsAndRegistersOptionsSingleton()
    {
        var services = new ServiceCollection();
        services.AddHibpPasswordScreening(options =>
        {
            options.BaseAddress = new Uri("https://api.pwnedpasswords.com/");
            options.UserAgent = "MyApp/1.0";
        });

        using ServiceProvider provider = services.BuildServiceProvider();

        var configured = provider.GetRequiredService<IOptions<HibpPasswordScreeningOptions>>().Value;
        HibpPasswordScreeningOptions singleton = provider.GetRequiredService<HibpPasswordScreeningOptions>();

        Assert.Same(configured, singleton);
        Assert.Equal(new Uri("https://api.pwnedpasswords.com/"), configured.BaseAddress);
        Assert.Equal("MyApp/1.0", configured.UserAgent);
        Assert.Equal(HibpHashAlgorithm.Sha1, configured.HashAlgorithm);
        Assert.Equal(5, configured.PrefixLength);
        Assert.True(configured.AddPadding);
        Assert.Equal(TimeSpan.FromSeconds(5), configured.Timeout);
        Assert.True(configured.EnableMetrics);
        Assert.NotNull(configured.RateLimiting);
        Assert.True(configured.RateLimiting.Enabled);
    }

    [Fact]
    public void AddHibpPasswordScreening_ReturnsHttpClientBuilderForTypedClient()
    {
        var services = new ServiceCollection();

        IHttpClientBuilder builder = services.AddHibpPasswordScreening(options =>
        {
            options.BaseAddress = new Uri("https://api.pwnedpasswords.com/");
            options.UserAgent = "MyApp/1.0";
        });

        Assert.NotNull(builder);
        Assert.NotNull(builder.Services);
        Assert.Equal(HibpPasswordScreeningServiceCollectionExtensions.HttpClientName, builder.Name);
    }

    [Fact]
    public void AddHibpPasswordScreening_RegistersOptionsValidator()
    {
        var services = new ServiceCollection();
        services.AddHibpPasswordScreening(options =>
        {
            options.BaseAddress = new Uri("https://api.pwnedpasswords.com/");
            options.UserAgent = "MyApp/1.0";
        });

        using ServiceProvider provider = services.BuildServiceProvider();

        Assert.Contains(
            provider.GetServices<IValidateOptions<HibpPasswordScreeningOptions>>(),
            validator => validator is HibpPasswordScreeningOptionsValidator);
    }

    [Fact]
    public async Task AddHibpPasswordScreening_ValidatesOptionsOnStart_WhenOptionsAreValid()
    {
        var services = new ServiceCollection();
        services.AddHibpPasswordScreening(options =>
        {
            options.BaseAddress = new Uri("https://api.pwnedpasswords.com/");
            options.UserAgent = "MyApp/1.0";
        });

        using ServiceProvider provider = services.BuildServiceProvider();
        var startupValidator = provider.GetRequiredService<IAsyncStartupValidator>();

        await startupValidator.ValidateAsync(CancellationToken.None);
    }

    [Fact]
    public async Task AddHibpPasswordScreening_ValidatesOptionsOnStart_WhenOptionsAreInvalid()
    {
        var services = new ServiceCollection();
        services.AddHibpPasswordScreening(options =>
        {
            options.BaseAddress = new Uri("https://api.pwnedpasswords.com/");
            options.UserAgent = " ";
        });

        using ServiceProvider provider = services.BuildServiceProvider();
        var startupValidator = provider.GetRequiredService<IAsyncStartupValidator>();

        var exception = await Assert.ThrowsAsync<OptionsValidationException>(
            async () => await startupValidator.ValidateAsync(CancellationToken.None));
        Assert.Contains("UserAgent", exception.Message);
    }

    [Fact]
    public async Task AddHibpPasswordScreening_UsesDefaultUserAgent_WhenNotConfigured()
    {
        var services = new ServiceCollection();
        services.AddHibpPasswordScreening(options =>
        {
            options.BaseAddress = new Uri("https://api.pwnedpasswords.com/");
        });

        using ServiceProvider provider = services.BuildServiceProvider();
        var configured = provider.GetRequiredService<IOptions<HibpPasswordScreeningOptions>>().Value;

        Assert.StartsWith("BreachScreening.Password.Hibp/", configured.UserAgent);

        var startupValidator = provider.GetRequiredService<IAsyncStartupValidator>();
        await startupValidator.ValidateAsync(CancellationToken.None);
    }

    [Fact]
    public void AddHibpPasswordScreening_ConfiguresGzipAndDeflateDecompressionByDefault()
    {
        var filter = new CapturePrimaryHandlerFilter();
        var services = new ServiceCollection();
        services.AddSingleton<IHttpMessageHandlerBuilderFilter>(filter);
        services.AddHibpPasswordScreening(options =>
        {
            options.BaseAddress = new Uri("https://api.pwnedpasswords.com/");
        });

        using ServiceProvider provider = services.BuildServiceProvider();
        _ = provider.GetRequiredService<IPasswordScreeningService>();

        var handler = Assert.IsType<SocketsHttpHandler>(filter.PrimaryHandler);
        Assert.Equal(
            DecompressionMethods.GZip | DecompressionMethods.Deflate,
            handler.AutomaticDecompression);
    }

    [Fact]
    public void AddHibpPasswordScreening_RegistersMetricsAsSingleton()
    {
        var services = new ServiceCollection();
        services.AddHibpPasswordScreening(options =>
        {
            options.BaseAddress = new Uri("https://api.pwnedpasswords.com/");
            options.UserAgent = "MyApp/1.0";
        });

        using ServiceProvider provider = services.BuildServiceProvider();

        HibpPasswordScreeningMetrics first = provider.GetRequiredService<HibpPasswordScreeningMetrics>();
        HibpPasswordScreeningMetrics second = provider.GetRequiredService<HibpPasswordScreeningMetrics>();

        Assert.Same(first, second);
    }

    private sealed class CapturePrimaryHandlerFilter : IHttpMessageHandlerBuilderFilter
    {
        public HttpMessageHandler? PrimaryHandler { get; private set; }

        public Action<HttpMessageHandlerBuilder> Configure(Action<HttpMessageHandlerBuilder> next) =>
            builder =>
            {
                next(builder);
                PrimaryHandler = builder.PrimaryHandler;
            };
    }

    private sealed class StubHttpMessageHandler : HttpMessageHandler
    {
        private readonly Func<HttpRequestMessage, HttpResponseMessage> _respond;

        public StubHttpMessageHandler(Func<HttpRequestMessage, HttpResponseMessage> respond)
        {
            _respond = respond;
        }

        public int CallCount { get; private set; }

        public Uri? RequestUri { get; private set; }

        public string? UserAgent { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            CallCount++;
            RequestUri = request.RequestUri;
            UserAgent = request.Headers.TryGetValues(HibpHeaderNames.UserAgent, out IEnumerable<string>? values)
                ? string.Join(",", values)
                : null;

            return Task.FromResult(_respond(request));
        }
    }
}
