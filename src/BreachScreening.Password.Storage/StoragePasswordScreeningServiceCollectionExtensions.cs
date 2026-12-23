using BreachScreening.Password.Storage.Internal;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace BreachScreening.Password.Storage;

/// <summary>
/// Dependency injection registrations for the storage password screening provider.
/// </summary>
public static class StoragePasswordScreeningServiceCollectionExtensions
{
    /// <summary>
    /// Registers the storage password screening provider with default SHA-256 hashing and
    /// ensures the composite <see cref="IPasswordScreeningService"/> is available. Register
    /// an <see cref="IPasswordDataSource"/> in the service collection separately.
    /// </summary>
    /// <param name="services">The service collection to configure.</param>
    /// <returns>The service collection for chaining.</returns>
    public static IServiceCollection AddStoragePasswordScreening(
        this IServiceCollection services)
    {
        ArgumentNullException.ThrowIfNull(services);

        services.TryAddSingleton(new StoragePasswordScreeningOptions());
        return AddStoragePasswordScreeningCore(services);
    }

    /// <summary>
    /// Registers the storage password screening provider with the supplied hash options and
    /// ensures the composite <see cref="IPasswordScreeningService"/> is available. Register
    /// an <see cref="IPasswordDataSource"/> in the service collection separately.
    /// </summary>
    /// <param name="services">The service collection to configure.</param>
    /// <param name="configureOptions">Configures the storage hashing options.</param>
    /// <returns>The service collection for chaining.</returns>
    public static IServiceCollection AddStoragePasswordScreening(
        this IServiceCollection services,
        Action<StoragePasswordScreeningOptions> configureOptions)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configureOptions);

        var options = new StoragePasswordScreeningOptions();
        configureOptions(options);
        ValidateOptions(options);

        services.RemoveAll<StoragePasswordScreeningOptions>();
        services.AddSingleton(options);
        return AddStoragePasswordScreeningCore(services);
    }

    /// <summary>
    /// Registers the storage password screening provider with the supplied data source and
    /// ensures the composite <see cref="IPasswordScreeningService"/> is available.
    /// </summary>
    /// <param name="services">The service collection to configure.</param>
    /// <param name="dataSource">The storage data source to query.</param>
    /// <returns>The service collection for chaining.</returns>
    public static IServiceCollection AddStoragePasswordScreening(
        this IServiceCollection services,
        IPasswordDataSource dataSource)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(dataSource);

        services.AddSingleton<IPasswordDataSource>(dataSource);
        return services.AddStoragePasswordScreening();
    }

    /// <summary>
    /// Registers the storage password screening provider with the supplied data source and
    /// hash options, and ensures the composite <see cref="IPasswordScreeningService"/> is available.
    /// </summary>
    /// <param name="services">The service collection to configure.</param>
    /// <param name="dataSource">The storage data source to query.</param>
    /// <param name="configureOptions">Configures the storage hashing options.</param>
    /// <returns>The service collection for chaining.</returns>
    public static IServiceCollection AddStoragePasswordScreening(
        this IServiceCollection services,
        IPasswordDataSource dataSource,
        Action<StoragePasswordScreeningOptions> configureOptions)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(dataSource);
        ArgumentNullException.ThrowIfNull(configureOptions);

        services.AddSingleton<IPasswordDataSource>(dataSource);
        return services.AddStoragePasswordScreening(configureOptions);
    }

    private static IServiceCollection AddStoragePasswordScreeningCore(IServiceCollection services)
    {
        services.TryAddEnumerable(
            ServiceDescriptor.Transient<
                IPasswordScreeningProvider,
                StoragePasswordScreeningService>());
        services.AddPasswordScreening();

        return services;
    }

    private static void ValidateOptions(StoragePasswordScreeningOptions options)
    {
        if (!Enum.IsDefined(options.HashAlgorithm))
        {
            throw new ArgumentOutOfRangeException(
                nameof(options),
                options.HashAlgorithm,
                "HashAlgorithm must be a defined PasswordHashAlgorithm value.");
        }
    }
}
