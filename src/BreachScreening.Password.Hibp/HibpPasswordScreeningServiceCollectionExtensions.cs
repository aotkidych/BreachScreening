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
            // Microsoft.Extensions.Http's default loggers record the full request URI, which
            // includes the HIBP hash prefix (k-anonymity metadata). Remove them so prefixes are
            // never logged by default; hosts may add a redacting IHttpClientLogger explicitly.
            .RemoveAllLoggers()
            // HibpPasswordScreeningOptions.Timeout is the single request timeout; avoid the
            // HttpClient default 100-second timeout truncating configured/infinite values.
            .ConfigureHttpClient(static client => client.Timeout = Timeout.InfiniteTimeSpan)
            .AddHttpMessageHandler<HibpRateLimitingHandler>()
            .ConfigurePrimaryHttpMessageHandler(static () => new SocketsHttpHandler
            {
                AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate,
                // Do not follow redirects (which could downgrade HTTPS to HTTP or send the
                // hash prefix to another host) or store cookies.
                AllowAutoRedirect = false,
                UseCookies = false
            });

        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<IHttpMessageHandlerBuilderFilter, HibpHttpMetricsEnrichmentFilter>());
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<IHttpMessageHandlerBuilderFilter, HibpRateLimitingHandlerOrderingFilter>());

        services.AddTransient<IPasswordScreeningProvider>(static provider =>
            new HibpPasswordScreeningService(
                provider.GetRequiredService<IHttpClientFactory>().CreateClient(HttpClientName),
                provider.GetRequiredService<IOptionsFactory<HibpPasswordScreeningOptions>>()
                    .Create(Options.DefaultName),
                provider.GetRequiredService<HibpPasswordScreeningMetrics>(),
                provider.GetService<ILogger<HibpPasswordScreeningService>>()));

        services.AddPasswordScreening();

        return httpClientBuilder;
    }
}
