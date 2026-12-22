using BreachScreening.Password.Hibp.Cache;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using ZiggyCreatures.Caching.Fusion;

namespace BreachScreening.Password.Hibp.Cache.Tests.Integration;

public sealed class HostStartupIntegrationTests
{
    [Fact]
    public async Task StartAsync_StartsHostAndBindsCacheConfigurationFromIConfiguration()
    {
        HostApplicationBuilder builder = CreateBuilder(
            ("Hibp:RangeCache:KeyPrefix", "host-custom:"),
            ("Hibp:RangeCache:MaxEntries", "7"),
            ("Hibp:RangeCache:Duration", "00:03:00"),
            ("Hibp:RangeCache:FailSafeMaxDuration", "2.00:00:00"));
        builder.Services.AddHibpRangeCache(
            options => builder.Configuration.GetSection(HibpRangeCacheOptions.SectionName).Bind(options));
        using IHost host = builder.Build();

        await host.StartAsync();
        try
        {
            IFusionCache cache = host.Services
                .GetRequiredService<IFusionCacheProvider>()
                .GetCache(HibpRangeCacheOptions.CacheName);
            HibpRangeCacheOptions configured = host.Services
                .GetRequiredService<IOptions<HibpRangeCacheOptions>>()
                .Value;

            Assert.Equal("host-custom:", configured.KeyPrefix);
            Assert.Equal(7, configured.MaxEntries);
            Assert.Equal(TimeSpan.FromMinutes(3), cache.DefaultEntryOptions.Duration);
            Assert.Equal(TimeSpan.FromDays(2), cache.DefaultEntryOptions.FailSafeMaxDuration);
            Assert.True(cache.DefaultEntryOptions.IsFailSafeEnabled);
            Assert.True(cache.DefaultEntryOptions.AllowStaleOnReadOnly);
            Assert.Equal(1L, cache.DefaultEntryOptions.Size ?? 0L);
        }
        finally
        {
            await host.StopAsync();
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
    public async Task StartAsync_FailsWithOptionsValidationException_WhenCacheConfigurationIsInvalid(
        string key,
        string value,
        string expectedMessage)
    {
        HostApplicationBuilder builder = CreateBuilder((key, value));
        builder.Services.AddHibpRangeCache(
            options => builder.Configuration.GetSection(HibpRangeCacheOptions.SectionName).Bind(options));
        using IHost host = builder.Build();

        var exception = await Assert.ThrowsAsync<OptionsValidationException>(
            async () => await host.StartAsync());
        Assert.Contains(expectedMessage, exception.Message);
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
}
