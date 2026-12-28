using BreachScreening.Password.Internal;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace BreachScreening.Password;

/// <summary>
/// Dependency injection registrations for password screening services.
/// </summary>
public static class PasswordScreeningServiceCollectionExtensions
{
    /// <summary>
    /// Registers the built-in composite <see cref="IPasswordScreeningService"/> implementation
    /// if no implementation is already registered.
    /// </summary>
    /// <param name="services">The service collection to configure.</param>
    /// <returns>The service collection for chaining.</returns>
    public static IServiceCollection AddPasswordScreening(this IServiceCollection services)
    {
        ArgumentNullException.ThrowIfNull(services);

        services.TryAddSingleton<PasswordScreeningMetrics>();
        services.TryAddTransient<IPasswordScreeningService, CompositePasswordScreeningService>();
        return services;
    }
}
