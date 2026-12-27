using System.Net;
using BreachScreening.Password.Hibp.Internal;
using BreachScreening.Password.Hibp.Internal.RateLimiting;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Http;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace BreachScreening.Password.Hibp;

public static class HibpPasswordScreeningServiceCollectionExtensions
{
    /// <summary>
    /// Name of the named <see cref="HttpClient"/> used by the HIBP password screening service.
    /// </summary>
    public const string HttpClientName = "BreachScreening.Password.Hibp";

    public static IHttpClientBuilder AddHibpPasswordScreening(
        this IServiceCollection services,
        Action<HibpPasswordScreeningOptions> configureOptions)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configureOptions);

        services.AddOptions<HibpPasswordScreeningOptions>()
            .Configure(configureOptions)
            .ValidateOnStart();

        services.AddSingleton<
            IValidateOptions<HibpPasswordScreeningOptions>,
            HibpPasswordScreeningOptionsValidator>();

        services.TryAddSingleton<HibpPasswordScreeningMetrics>();
        services.TryAddSingleton<HibpOutboundRateLimiter>(static provider =>
            new HibpOutboundRateLimiter(
                provider.GetRequiredService<IOptionsFactory<HibpPasswordScreeningOptions>>()
                    .Create(Options.DefaultName)));
        services.TryAddTransient(static provider =>
            new HibpRateLimitingHandler(
                provider.GetRequiredService<HibpOutboundRateLimiter>(),
                provider.GetService<ILogger<HibpRateLimitingHandler>>()));

        IHttpClientBuilder httpClientBuilder = services
            .AddHttpClient(HttpClientName)
            // Default loggers record full request URIs (including the hash prefix). Remove them;
            // hosts may add a redacting IHttpClientLogger explicitly.
            .RemoveAllLoggers()
            // HibpPasswordScreeningOptions.Timeout is the single timeout; avoid HttpClient's 100s default.
            .ConfigureHttpClient(static client => client.Timeout = Timeout.InfiniteTimeSpan)
            .AddHttpMessageHandler<HibpRateLimitingHandler>()
            .ConfigurePrimaryHttpMessageHandler(static () => new SocketsHttpHandler
            {
                AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate,
                // Do not follow redirects (HTTPS downgrade / cross-host prefix leak) or store cookies.
                AllowAutoRedirect = false,
                UseCookies = false
            });

        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<IHttpMessageHandlerBuilderFilter, HibpHttpMetricsEnrichmentFilter>());
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<IHttpMessageHandlerBuilderFilter, HibpRateLimitingHandlerOrderingFilter>());

        services.AddTransient<HibpPasswordScreeningService>(static provider =>
            new HibpPasswordScreeningService(
                provider.GetRequiredService<IHttpClientFactory>().CreateClient(HttpClientName),
                provider.GetRequiredService<IOptionsFactory<HibpPasswordScreeningOptions>>()
                    .Create(Options.DefaultName),
                provider.GetRequiredService<HibpPasswordScreeningMetrics>(),
                provider.GetService<ILogger<HibpPasswordScreeningService>>(),
                validateOptions: false));
        services.AddTransient<IPasswordScreeningProvider>(static provider =>
            new LazyHibpPasswordScreeningProvider(provider));

        services.AddPasswordScreening();

        return httpClientBuilder;
    }
}
