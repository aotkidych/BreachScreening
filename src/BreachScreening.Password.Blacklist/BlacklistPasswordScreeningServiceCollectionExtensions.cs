using BreachScreening.Password.Blacklist.Internal;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;

namespace BreachScreening.Password.Blacklist;

/// <summary>
/// Dependency injection registrations for the local common-password blacklist provider.
/// </summary>
public static class BlacklistPasswordScreeningServiceCollectionExtensions
{
    /// <summary>
    /// Registers the local common-password blacklist provider using the embedded hashed list
    /// and ensures the composite <see cref="IPasswordScreeningService"/> is available.
    /// Register the blacklist before other providers so blocked passwords avoid their lookups.
    /// </summary>
    /// <param name="services">The service collection to configure.</param>
    /// <returns>The service collection for chaining.</returns>
    public static IServiceCollection AddBlacklistPasswordScreening(
        this IServiceCollection services)
    {
        ArgumentNullException.ThrowIfNull(services);

        return AddCore(services, configureOptions: null);
    }

    /// <summary>
    /// Registers the local common-password blacklist provider configured through
    /// <see cref="BlacklistPasswordScreeningOptions"/> and ensures the composite
    /// <see cref="IPasswordScreeningService"/> is available. Options are validated at startup
    /// and when the provider is resolved.
    /// </summary>
    /// <param name="services">The service collection to configure.</param>
    /// <param name="configureOptions">Callback that configures the blacklist provider options.</param>
    /// <returns>The service collection for chaining.</returns>
    public static IServiceCollection AddBlacklistPasswordScreening(
        this IServiceCollection services,
        Action<BlacklistPasswordScreeningOptions> configureOptions)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configureOptions);

        return AddCore(services, configureOptions);
    }

    private static IServiceCollection AddCore(
        IServiceCollection services,
        Action<BlacklistPasswordScreeningOptions>? configureOptions)
    {
        OptionsBuilder<BlacklistPasswordScreeningOptions> optionsBuilder =
            services.AddOptions<BlacklistPasswordScreeningOptions>();
        if (configureOptions is not null)
        {
            optionsBuilder.Configure(configureOptions);
        }

        optionsBuilder.ValidateOnStart();

        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<
                IValidateOptions<BlacklistPasswordScreeningOptions>,
                BlacklistPasswordScreeningOptionsValidator>());

        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<
                IPasswordScreeningProvider,
                BlacklistPasswordScreeningProvider>());

        services.AddPasswordScreening();
        return services;
    }
}
