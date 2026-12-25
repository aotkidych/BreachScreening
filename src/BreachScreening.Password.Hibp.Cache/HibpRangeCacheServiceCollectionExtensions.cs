using BreachScreening.Password.Hibp.Cache.Internal;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Http;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using ZiggyCreatures.Caching.Fusion;

namespace BreachScreening.Password.Hibp.Cache;

public static class HibpRangeCacheServiceCollectionExtensions
{
    private const double MemoryCacheCompactionPercentage = 0.05;
    private static readonly object MemoryCacheKey = new();

    internal static long CalculateMemoryCacheSizeLimit(int maxEntries) =>
        (long)Math.Ceiling(maxEntries / (1d - MemoryCacheCompactionPercentage));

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

        services.AddOptions<HibpRangeCacheOptions>()
            .ValidateOnStart();

        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<
                IValidateOptions<HibpRangeCacheOptions>,
                HibpRangeCacheOptionsValidator>());

        // Use a dedicated memory cache so the host's IMemoryCache and MemoryCacheOptions
        // remain isolated. Size is measured in entries (Size = 1 per cached range). With
        // Add-Padding enabled, each response body is larger, so actual memory is roughly
        // sizeLimit * body size. MemoryCache's default compaction removes ~5% of SizeLimit,
        // so add headroom to keep the post-compaction watermark at or above MaxEntries.
        services.AddKeyedSingleton<IMemoryCache>(
            MemoryCacheKey,
            (provider, _) =>
            {
                HibpRangeCacheOptions cacheOptions =
                    provider.GetRequiredService<IOptions<HibpRangeCacheOptions>>().Value;

                return new MemoryCache(new MemoryCacheOptions
                {
                    SizeLimit = CalculateMemoryCacheSizeLimit(cacheOptions.MaxEntries)
                });
            });

        services.TryAddSingleton<HibpRangeCacheMetrics>();
        services.TryAddTransient(static provider =>
            new CachingHibpPrefixRangeHandler(
                provider.GetRequiredService<IFusionCacheProvider>(),
                provider.GetService<IOptions<HibpRangeCacheOptions>>(),
                provider.GetService<HibpRangeCacheMetrics>(),
                provider.GetService<ILogger<CachingHibpPrefixRangeHandler>>()));
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<
                IHttpMessageHandlerBuilderFilter,
                CachingHibpPrefixRangeHandlerOrderingFilter>());
        services
            .AddHttpClient(HibpPasswordScreeningServiceCollectionExtensions.HttpClientName)
            .AddHttpMessageHandler<CachingHibpPrefixRangeHandler>();

        return services.AddFusionCache(HibpRangeCacheOptions.CacheName)
            .WithMemoryCache(
                provider => provider.GetRequiredKeyedService<IMemoryCache>(MemoryCacheKey))
            .WithOptions((provider, options) =>
            {
                HibpRangeCacheOptions cacheOptions =
                    provider.GetRequiredService<IOptions<HibpRangeCacheOptions>>().Value;

                options.DefaultEntryOptions.Duration = cacheOptions.Duration;
                options.DefaultEntryOptions.Size = 1;

                // Keep logically expired entries retained until the total FailSafeMaxDuration
                // lifetime from write/revalidation elapses, so the handler can explicitly serve
                // the cached body when HIBP is unreachable.
                options.DefaultEntryOptions.IsFailSafeEnabled = true;
                options.DefaultEntryOptions.FailSafeMaxDuration = cacheOptions.FailSafeMaxDuration;
                options.DefaultEntryOptions.AllowStaleOnReadOnly = true;
            });
    }
}
