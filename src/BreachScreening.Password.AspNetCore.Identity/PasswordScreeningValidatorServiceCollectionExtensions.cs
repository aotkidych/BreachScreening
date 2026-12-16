using BreachScreening.Password.AspNetCore.Identity.Internal;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace BreachScreening.Password.AspNetCore.Identity;

public static class PasswordScreeningValidatorServiceCollectionExtensions
{
    public static IServiceCollection AddPasswordScreeningValidator<TUser>(
        this IServiceCollection services)
        where TUser : class
    {
        ArgumentNullException.ThrowIfNull(services);

        services.TryAddEnumerable(
            ServiceDescriptor.Scoped<IPasswordValidator<TUser>, PasswordScreeningValidator<TUser>>());

        return services;
    }
}
