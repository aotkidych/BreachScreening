using BreachScreening.Password.Hibp;
using BreachScreening.Password.Hibp.Cache.Internal;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using ZiggyCreatures.Caching.Fusion;

namespace BreachScreening.Password.Hibp.Cache;

public static class HibpRangeCacheServiceCollectionExtensions
{
    public static IFusionCacheBuilder AddHibpRangeCache(
        this IServiceCollection services,
        Action<HibpRangeCacheOptions>? configureOptions = null)
    {
        ArgumentNullException.ThrowIfNull(services);

        services.AddOptions();
        if (configureOptions is not null)
        {
            services.Configure(configureOptions);
        }

        services.TryAddTransient<CachingHibpRangeHandler>();
        services
            .AddHttpClient(HibpPasswordScreeningServiceCollectionExtensions.HttpClientName)
            .AddHttpMessageHandler<CachingHibpRangeHandler>();

        return services.AddFusionCache();
    }
}
