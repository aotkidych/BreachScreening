using System.Net;
using BreachScreening.Password.Hibp.Internal;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;

namespace BreachScreening.Password.Hibp;

public static class HibpPasswordScreeningServiceCollectionExtensions
{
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

        // The internal service takes the options object directly rather than IOptions<T>.
        services.AddSingleton(static provider =>
            provider.GetRequiredService<IOptions<HibpPasswordScreeningOptions>>().Value);

        services.TryAddSingleton<HibpPasswordScreeningMetrics>();

        return services
            .AddHttpClient<IPasswordScreeningService, HibpPasswordScreeningService>()
            .ConfigurePrimaryHttpMessageHandler(static () => new SocketsHttpHandler
            {
                AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate
            });
    }
}
