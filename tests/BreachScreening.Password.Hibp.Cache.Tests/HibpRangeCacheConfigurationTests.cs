using System.IO.Compression;
using BreachScreening.Password.Hibp.Cache;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using ZiggyCreatures.Caching.Fusion;

namespace BreachScreening.Password.Hibp.Cache.Tests;

public sealed class HibpRangeCacheConfigurationTests
{
    [Fact]
    public async Task AddHibpRangeCache_BindsDefaultsFromConfiguration()
    {
        var services = new ServiceCollection();
        AddHibpRangeCache(services);

        await using ServiceProvider provider = services.BuildServiceProvider();

        HibpRangeCacheOptions settings =
            provider.GetRequiredService<IOptions<HibpRangeCacheOptions>>().Value;
        IFusionCache cache = provider
            .GetRequiredService<IFusionCacheProvider>()
            .GetCache(HibpRangeCacheOptions.CacheName);

        Assert.Equal(HibpRangeCacheOptions.DefaultKeyPrefix, settings.KeyPrefix);
        Assert.Equal(1024, settings.MaxEntries);
        Assert.Equal(TimeSpan.FromHours(72), settings.Duration);
        Assert.Equal(TimeSpan.FromDays(7), settings.FailSafeMaxDuration);
        Assert.True(settings.CompressionEnabled);
        Assert.Equal(CompressionLevel.Optimal, settings.CompressionLevel);
        Assert.Equal(TimeSpan.FromHours(72), cache.DefaultEntryOptions.Duration);
        Assert.Equal(1L, cache.DefaultEntryOptions.Size ?? 0L);
        Assert.True(cache.DefaultEntryOptions.IsFailSafeEnabled);
        Assert.Equal(TimeSpan.FromDays(7), cache.DefaultEntryOptions.FailSafeMaxDuration);
        Assert.True(cache.DefaultEntryOptions.AllowStaleOnReadOnly);
        Assert.Equal("Hibp:RangeCache", HibpRangeCacheOptions.SectionName);
        Assert.Equal("BreachScreening.Password.Hibp.RangeCache", HibpRangeCacheOptions.CacheName);
        Assert.Equal(1_000_000, HibpRangeCacheOptions.MaxAllowedEntries);
        Assert.Equal(TimeSpan.FromDays(365), HibpRangeCacheOptions.MaxAllowedDuration);
        Assert.Null(provider.GetService<IFusionCache>());
        Assert.Null(provider.GetService<IMemoryCache>());
    }

    [Fact]
    public async Task AddHibpRangeCache_BindsConfiguredValuesFromConfiguration()
    {
        var services = new ServiceCollection();
        AddHibpRangeCache(
            services,
            ("Hibp:RangeCache:KeyPrefix", "custom:"),
            ("Hibp:RangeCache:MaxEntries", "42"),
            ("Hibp:RangeCache:Duration", "00:05:00"),
            ("Hibp:RangeCache:FailSafeMaxDuration", "2.00:00:00"),
            ("Hibp:RangeCache:CompressionEnabled", "false"),
            ("Hibp:RangeCache:CompressionLevel", "Fastest"));

        await using ServiceProvider provider = services.BuildServiceProvider();

        HibpRangeCacheOptions cacheOptions =
            provider.GetRequiredService<IOptions<HibpRangeCacheOptions>>().Value;
        IFusionCache cache = provider
            .GetRequiredService<IFusionCacheProvider>()
            .GetCache(HibpRangeCacheOptions.CacheName);

        Assert.Equal("custom:", cacheOptions.KeyPrefix);
        Assert.Equal(TimeSpan.FromMinutes(5), cache.DefaultEntryOptions.Duration);
        Assert.Equal(TimeSpan.FromDays(2), cache.DefaultEntryOptions.FailSafeMaxDuration);
        Assert.False(cacheOptions.CompressionEnabled);
        Assert.Equal(CompressionLevel.Fastest, cacheOptions.CompressionLevel);
        Assert.Equal(1L, cache.DefaultEntryOptions.Size ?? 0L);
    }

    [Fact]
    public async Task AddHibpRangeCache_BindsCustomSectionName()
    {
        var services = new ServiceCollection();
        services.AddHibpRangeCache(options =>
        {
            CreateConfiguration(
                    ("Custom:Cache:KeyPrefix", "custom-section:"),
                    ("Custom:Cache:MaxEntries", "7"),
                    ("Custom:Cache:Duration", "00:03:00"))
                .GetSection("Custom:Cache")
                .Bind(options);
        });

        await using ServiceProvider provider = services.BuildServiceProvider();

        HibpRangeCacheOptions cacheOptions =
            provider.GetRequiredService<IOptions<HibpRangeCacheOptions>>().Value;
        IFusionCache cache = provider
            .GetRequiredService<IFusionCacheProvider>()
            .GetCache(HibpRangeCacheOptions.CacheName);

        Assert.Equal("custom-section:", cacheOptions.KeyPrefix);
        Assert.Equal(7, cacheOptions.MaxEntries);
        Assert.Equal(TimeSpan.FromMinutes(3), cacheOptions.Duration);
        Assert.Equal(TimeSpan.FromMinutes(3), cache.DefaultEntryOptions.Duration);
    }

    [Fact]
    public async Task AddHibpRangeCache_DoesNotAffectHostMemoryCacheOrDefaultFusionCache()
    {
        var services = new ServiceCollection();
        services.AddMemoryCache();
        services.AddFusionCache()
            .WithDefaultEntryOptions(options => options.Duration = TimeSpan.FromMinutes(5));
        services.AddHibpRangeCache(options =>
        {
            options.MaxEntries = 42;
            options.Duration = TimeSpan.FromHours(2);
        });

        await using ServiceProvider provider = services.BuildServiceProvider();

        MemoryCacheOptions hostMemoryOptions =
            provider.GetRequiredService<IOptions<MemoryCacheOptions>>().Value;
        var hostMemoryCache = provider.GetRequiredService<IMemoryCache>();
        hostMemoryCache.Set("host-key", "host-value");

        IFusionCache defaultCache = provider.GetRequiredService<IFusionCache>();
        IFusionCache hibpCache = provider
            .GetRequiredService<IFusionCacheProvider>()
            .GetCache(HibpRangeCacheOptions.CacheName);

        Assert.Null(hostMemoryOptions.SizeLimit);
        Assert.True(hostMemoryCache.TryGetValue("host-key", out string? hostValue));
        Assert.Equal("host-value", hostValue);
        Assert.Equal(TimeSpan.FromMinutes(5), defaultCache.DefaultEntryOptions.Duration);
        Assert.Equal(TimeSpan.FromHours(2), hibpCache.DefaultEntryOptions.Duration);
        Assert.NotSame(defaultCache, hibpCache);
    }

    [Fact]
    public async Task AddHibpRangeCache_PreservesHostFusionCacheConfigurationRegisteredAfter()
    {
        var services = new ServiceCollection();
        services.AddHibpRangeCache(options =>
        {
            options.Duration = TimeSpan.FromHours(2);
            options.MaxEntries = 42;
        });
        services.AddFusionCache()
            .WithDefaultEntryOptions(options =>
            {
                options.Duration = TimeSpan.FromMinutes(5);
                options.Size = 2;
            });

        await using ServiceProvider provider = services.BuildServiceProvider();

        IFusionCache hostCache = provider.GetRequiredService<IFusionCache>();
        IFusionCache hibpCache = provider
            .GetRequiredService<IFusionCacheProvider>()
            .GetCache(HibpRangeCacheOptions.CacheName);

        Assert.Equal(TimeSpan.FromMinutes(5), hostCache.DefaultEntryOptions.Duration);
        Assert.Equal(2L, hostCache.DefaultEntryOptions.Size ?? 0L);
        Assert.Equal(TimeSpan.FromHours(2), hibpCache.DefaultEntryOptions.Duration);
        Assert.Equal(1L, hibpCache.DefaultEntryOptions.Size ?? 0L);
        Assert.NotSame(hostCache, hibpCache);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task AddHibpRangeCache_PreservesHostMemoryCacheSizeLimit(bool registerHostCacheFirst)
    {
        var services = new ServiceCollection();

        if (registerHostCacheFirst)
        {
            services.AddMemoryCache(options => options.SizeLimit = 7);
            services.AddHibpRangeCache(options => options.MaxEntries = 42);
        }
        else
        {
            services.AddHibpRangeCache(options => options.MaxEntries = 42);
            services.AddMemoryCache(options => options.SizeLimit = 7);
        }

        await using ServiceProvider provider = services.BuildServiceProvider();

        MemoryCacheOptions hostMemoryOptions =
            provider.GetRequiredService<IOptions<MemoryCacheOptions>>().Value;
        var hostMemoryCache = provider.GetRequiredService<IMemoryCache>();
        hostMemoryCache.Set("host-key", "host-value", new MemoryCacheEntryOptions { Size = 1 });

        Assert.Equal(7L, hostMemoryOptions.SizeLimit);
        Assert.True(hostMemoryCache.TryGetValue("host-key", out string? hostValue));
        Assert.Equal("host-value", hostValue);
    }

    [Fact]
    public async Task AddHibpRangeCache_AppliesMaxEntriesWithCompactionHeadroomToDedicatedMemoryCache()
    {
        var services = new ServiceCollection();
        services.AddHibpRangeCache(options => options.MaxEntries = 1);

        await using ServiceProvider provider = services.BuildServiceProvider();
        IFusionCache cache = provider
            .GetRequiredService<IFusionCacheProvider>()
            .GetCache(HibpRangeCacheOptions.CacheName);

        await cache.SetAsync("first", 1);
        await cache.SetAsync("second", 2);
        await cache.SetAsync("third", 3);

        int? first = await cache.GetOrDefaultAsync<int?>("first", defaultValue: null);
        int? second = await cache.GetOrDefaultAsync<int?>("second", defaultValue: null);
        int? third = await cache.GetOrDefaultAsync<int?>("third", defaultValue: null);
        Assert.True(first.HasValue);
        Assert.True(second.HasValue);
        Assert.False(third.HasValue);
    }

    [Theory]
    [InlineData(1, 2L)]
    [InlineData(19, 20L)]
    [InlineData(20, 22L)]
    [InlineData(1024, 1078L)]
    [InlineData(1_000_000, 1_052_632L)]
    public void CalculateMemoryCacheSizeLimit_AddsCompactionHeadroom(
        int maxEntries,
        long expectedSizeLimit)
    {
        Assert.Equal(
            expectedSizeLimit,
            HibpRangeCacheServiceCollectionExtensions.CalculateMemoryCacheSizeLimit(maxEntries));
    }

    [Fact]
    public void CalculateMemoryCacheSizeLimit_DefaultCompactionLowWatermarkNeverDropsBelowMaxEntries()
    {
        for (int maxEntries = 1; maxEntries <= HibpRangeCacheOptions.MaxAllowedEntries; maxEntries++)
        {
            long sizeLimit =
                HibpRangeCacheServiceCollectionExtensions.CalculateMemoryCacheSizeLimit(maxEntries);
            long lowWatermark = sizeLimit - (long)(sizeLimit * 0.05);

            if (lowWatermark < maxEntries)
            {
                Assert.True(
                    lowWatermark >= maxEntries,
                    $"MaxEntries={maxEntries} produced SizeLimit={sizeLimit} and low watermark={lowWatermark}.");
            }
        }
    }

    [Theory]
    [InlineData("Hibp:RangeCache:KeyPrefix", " ", "KeyPrefix must be provided.")]
    [InlineData("Hibp:RangeCache:MaxEntries", "0", "MaxEntries must be between 1 and 1000000.")]
    [InlineData("Hibp:RangeCache:Duration", "00:00:00", "Duration must be positive and no longer than 365 days.")]
    [InlineData(
        "Hibp:RangeCache:FailSafeMaxDuration",
        "00:00:00",
        "FailSafeMaxDuration must be greater than or equal to Duration and no longer than 365 days.")]
    [InlineData(
        "Hibp:RangeCache:CompressionLevel",
        "99",
        "CompressionLevel must be a defined CompressionLevel value.")]
    public void AddHibpRangeCache_InvalidConfigurationFailsStartupValidation(
        string key,
        string value,
        string expectedMessage)
    {
        var services = new ServiceCollection();
        AddHibpRangeCache(services, (key, value));

        using ServiceProvider provider = services.BuildServiceProvider();
        var startupValidator = provider.GetRequiredService<IStartupValidator>();

        var exception = Assert.Throws<OptionsValidationException>(
            () => startupValidator.Validate());
        Assert.Contains(expectedMessage, exception.Message);
    }

    [Theory]
    [InlineData("Hibp:RangeCache:MaxEntries", "not-a-number", "MaxEntries")]
    [InlineData("Hibp:RangeCache:Duration", "not-a-timespan", "Duration")]
    [InlineData("Hibp:RangeCache:CompressionLevel", "not-a-level", "CompressionLevel")]
    public void AddHibpRangeCache_InvalidConfigurationFormatFailsOptionsResolution(
        string key,
        string value,
        string expectedPropertyName)
    {
        var services = new ServiceCollection();
        AddHibpRangeCache(services, (key, value));

        using ServiceProvider provider = services.BuildServiceProvider();
        var startupValidator = provider.GetRequiredService<IStartupValidator>();

        Exception exception = Assert.ThrowsAny<Exception>(
            () => startupValidator.Validate());
        Assert.Contains(expectedPropertyName, exception.Message);
    }

    private static void AddHibpRangeCache(
        IServiceCollection services,
        params (string Key, string? Value)[] values)
    {
        IConfiguration configuration = CreateConfiguration(values);
        services.AddHibpRangeCache(options =>
            configuration.GetSection(HibpRangeCacheOptions.SectionName).Bind(options));
    }

    private static IConfiguration CreateConfiguration(
        params (string Key, string? Value)[] values) =>
        new ConfigurationBuilder()
            .AddInMemoryCollection(values.Select(
                value => new KeyValuePair<string, string?>(value.Key, value.Value)))
            .Build();
}
