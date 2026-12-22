using BreachScreening.Password.AspNetCore.Identity.Internal;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;

namespace BreachScreening.Password.AspNetCore.Identity;

public static class PasswordScreeningValidatorServiceCollectionExtensions
{
    public static IServiceCollection AddPasswordScreeningValidator<TUser>(
        this IServiceCollection services)
        where TUser : class
    {
        ArgumentNullException.ThrowIfNull(services);

        AddPasswordScreeningValidatorCore<TUser>(services);
        return services;
    }

    public static IServiceCollection AddPasswordScreeningValidator<TUser>(
        this IServiceCollection services,
        Action<PasswordScreeningValidatorOptions> configureOptions)
        where TUser : class
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configureOptions);

        services.Configure(configureOptions);
        AddPasswordScreeningValidatorCore<TUser>(services);
        return services;
    }

    private static void AddPasswordScreeningValidatorCore<TUser>(IServiceCollection services)
        where TUser : class
    {
        services.AddOptions<PasswordScreeningValidatorOptions>()
            .ValidateOnStart();

        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<
                IValidateOptions<PasswordScreeningValidatorOptions>,
                PasswordScreeningValidatorOptionsValidator>());

        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<
                IValidateOptions<PasswordScreeningValidatorOptions>,
                PasswordScreeningUserStateValidator<TUser>>());

        services.TryAddEnumerable(
            ServiceDescriptor.Scoped<IPasswordValidator<TUser>, PasswordScreeningValidator<TUser>>());
    }
}
