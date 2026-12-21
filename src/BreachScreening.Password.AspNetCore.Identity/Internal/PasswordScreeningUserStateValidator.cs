using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace BreachScreening.Password.AspNetCore.Identity.Internal;

internal sealed class PasswordScreeningUserStateValidator<TUser>(
    IServiceProvider services)
    : IValidateOptions<PasswordScreeningValidatorOptions>
    where TUser : class
{
    public ValidateOptionsResult Validate(string? name, PasswordScreeningValidatorOptions options)
    {
        if (options is null)
        {
            return ValidateOptionsResult.Fail(
                $"{nameof(PasswordScreeningValidatorOptions)} must not be null.");
        }

        if (options.NotVerifiedBehavior != PasswordScreeningNotVerifiedBehavior.AllowAndRequireChange)
        {
            return ValidateOptionsResult.Success;
        }

        bool isRegistered;
        if (services.GetService<IServiceProviderIsService>() is { } isService)
        {
            isRegistered = isService.IsService(typeof(IPasswordScreeningUserState<TUser>));
        }
        else
        {
            using IServiceScope scope = services.CreateScope();
            isRegistered = scope.ServiceProvider.GetService<IPasswordScreeningUserState<TUser>>() is not null;
        }

        return isRegistered
            ? ValidateOptionsResult.Success
            : ValidateOptionsResult.Fail(
                $"Register an {typeof(IPasswordScreeningUserState<TUser>).Name} implementation when " +
                $"{nameof(PasswordScreeningValidatorOptions.NotVerifiedBehavior)} is " +
                $"{nameof(PasswordScreeningNotVerifiedBehavior.AllowAndRequireChange)}.");
    }
}
