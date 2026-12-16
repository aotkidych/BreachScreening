using Microsoft.Extensions.Options;

namespace BreachScreening.Password.Hibp.Internal;

internal sealed class HibpPasswordScreeningOptionsValidator
    : IValidateOptions<HibpPasswordScreeningOptions>
{
    public ValidateOptionsResult Validate(string? name, HibpPasswordScreeningOptions options)
    {
        if (options is null)
        {
            return ValidateOptionsResult.Fail($"{nameof(HibpPasswordScreeningOptions)} must not be null.");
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

    public static void Validate(HibpPasswordScreeningOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);

        if (options.BaseAddress is null
            || !options.BaseAddress.IsAbsoluteUri
            || (options.BaseAddress.Scheme != Uri.UriSchemeHttp
                && options.BaseAddress.Scheme != Uri.UriSchemeHttps))
        {
            throw new ArgumentException(
                "BaseAddress must be an absolute HTTP or HTTPS URI.",
                nameof(options));
        }

        if (string.IsNullOrWhiteSpace(options.UserAgent))
        {
            throw new ArgumentException("UserAgent must be provided.", nameof(options));
        }

        if (options.Timeout <= TimeSpan.Zero && options.Timeout != Timeout.InfiniteTimeSpan)
        {
            throw new ArgumentOutOfRangeException(
                nameof(options),
                "Timeout must be positive or Timeout.InfiniteTimeSpan.");
        }

        if (!Enum.IsDefined(options.HashAlgorithm))
        {
            throw new ArgumentOutOfRangeException(
                nameof(options),
                "HashAlgorithm must be a defined HibpHashAlgorithm value.");
        }

        int hashLength = options.HashAlgorithm switch
        {
            HibpHashAlgorithm.Sha1 => Sha1PasswordHasher.HashHexLength,
            HibpHashAlgorithm.Ntlm => NtlmPasswordHasher.HashHexLength,
            _ => 0
        };

        if (options.PrefixLength <= 0 || options.PrefixLength >= hashLength)
        {
            throw new ArgumentOutOfRangeException(
                nameof(options),
                $"PrefixLength must be between 1 and {hashLength - 1}.");
        }
    }
}
