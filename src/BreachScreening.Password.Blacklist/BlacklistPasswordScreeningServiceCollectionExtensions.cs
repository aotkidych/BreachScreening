using BreachScreening.Password.Blacklist.Internal;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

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

        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<
                IPasswordScreeningProvider,
                BlacklistPasswordScreeningProvider>());
        services.AddPasswordScreening();

        return services;
    }
}
