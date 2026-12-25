using Microsoft.Extensions.Options;

namespace BreachScreening.Password.Blacklist.Internal;

internal sealed class BlacklistPasswordScreeningOptionsValidator
    : IValidateOptions<BlacklistPasswordScreeningOptions>
{
    public ValidateOptionsResult Validate(
        string? name,
        BlacklistPasswordScreeningOptions options)
    {
        if (options is null)
        {
            return ValidateOptionsResult.Fail(
                $"{nameof(BlacklistPasswordScreeningOptions)} must not be null.");
        }

        try
        {
            Validate(options);

            return ValidateOptionsResult.Success;
        }
        catch (ArgumentException ex)
        {
            return ValidateOptionsResult.Fail(ex.Message);
        }
    }

    public static void Validate(BlacklistPasswordScreeningOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        ValidateAdditionalPasswords(options.AdditionalPasswords);
    }

    private static void ValidateAdditionalPasswords(IEnumerable<string>? additionalPasswords)
    {
        if (additionalPasswords is null)
        {
            throw new ArgumentException(
                "AdditionalPasswords must not be null.",
                nameof(BlacklistPasswordScreeningOptions.AdditionalPasswords));
        }

        int index = 0;
        foreach (string password in additionalPasswords)
        {
            if (index >= BlacklistPasswordScreeningOptions.MaxAdditionalPasswords)
            {
                throw new ArgumentOutOfRangeException(
                    nameof(BlacklistPasswordScreeningOptions.AdditionalPasswords),
                    $"AdditionalPasswords must not contain more than " +
                    $"{BlacklistPasswordScreeningOptions.MaxAdditionalPasswords} entries.");
            }

            ValidateAdditionalPassword(password, index);
            index++;
        }
    }

    private static void ValidateAdditionalPassword(string? password, int index)
    {
        if (password is null)
        {
            throw new ArgumentException(
                $"Additional passwords must not contain null values (index {index}).",
                nameof(BlacklistPasswordScreeningOptions.AdditionalPasswords));
        }

        if (password.Length > PasswordScreeningContext.MaxPasswordLength)
        {
            throw new ArgumentOutOfRangeException(
                nameof(BlacklistPasswordScreeningOptions.AdditionalPasswords),
                $"Additional blacklist password at index {index} exceeds the maximum supported length " +
                $"of {PasswordScreeningContext.MaxPasswordLength} characters.");
        }
    }
}
