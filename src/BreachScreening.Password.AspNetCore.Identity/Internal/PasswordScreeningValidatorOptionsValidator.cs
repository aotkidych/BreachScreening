using Microsoft.Extensions.Options;

namespace BreachScreening.Password.AspNetCore.Identity.Internal;

internal sealed class PasswordScreeningValidatorOptionsValidator
    : IValidateOptions<PasswordScreeningValidatorOptions>
{
    public ValidateOptionsResult Validate(string? name, PasswordScreeningValidatorOptions options)
    {
        if (options is null)
        {
            return ValidateOptionsResult.Fail(
                $"{nameof(PasswordScreeningValidatorOptions)} must not be null.");
        }

        if (!Enum.IsDefined(options.NotVerifiedBehavior))
        {
            return ValidateOptionsResult.Fail(
                $"{nameof(PasswordScreeningValidatorOptions)}.{nameof(PasswordScreeningValidatorOptions.NotVerifiedBehavior)} " +
                $"must be a defined {nameof(PasswordScreeningNotVerifiedBehavior)} value.");
        }

        return ValidateOptionsResult.Success;
    }

    public static void Validate(PasswordScreeningValidatorOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);

        if (!Enum.IsDefined(options.NotVerifiedBehavior))
        {
            throw new ArgumentOutOfRangeException(
                nameof(PasswordScreeningValidatorOptions.NotVerifiedBehavior),
                "NotVerifiedBehavior must be a defined PasswordScreeningNotVerifiedBehavior value.");
        }
    }
}
