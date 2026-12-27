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

        // Dedicated cache isolates the host's IMemoryCache. Size = 1 per entry, so body bytes
        // dominate memory; ~5% headroom offsets MemoryCache's default compaction watermark.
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

                // Retain expired entries for the full FailSafeMaxDuration so the handler can
                // explicitly serve stale bodies on transport failures.
                options.DefaultEntryOptions.IsFailSafeEnabled = true;
                options.DefaultEntryOptions.FailSafeMaxDuration = cacheOptions.FailSafeMaxDuration;
                options.DefaultEntryOptions.AllowStaleOnReadOnly = true;
            });
    }
}
