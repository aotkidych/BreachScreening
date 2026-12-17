using BreachScreening.Password.Hibp.Internal.PasswordHashing;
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

        ValidateRateLimiting(options.RateLimiting);
    }

    private static void ValidateRateLimiting(HibpRateLimitingOptions? rateLimiting)
    {
        if (rateLimiting is null)
        {
            throw new ArgumentException(
                "RateLimiting must not be null.",
                nameof(HibpPasswordScreeningOptions.RateLimiting));
        }

        if (!rateLimiting.Enabled)
        {
            return;
        }

        if (rateLimiting.TokenLimit <= 0)
        {
            throw new ArgumentOutOfRangeException(
                nameof(HibpPasswordScreeningOptions.RateLimiting),
                "RateLimiting.TokenLimit must be positive.");
        }

        if (rateLimiting.TokensPerPeriod <= 0)
        {
            throw new ArgumentOutOfRangeException(
                nameof(HibpPasswordScreeningOptions.RateLimiting),
                "RateLimiting.TokensPerPeriod must be positive.");
        }

        if (rateLimiting.ReplenishmentPeriod <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(
                nameof(HibpPasswordScreeningOptions.RateLimiting),
                "RateLimiting.ReplenishmentPeriod must be positive.");
        }

        if (rateLimiting.QueueLimit < 0)
        {
            throw new ArgumentOutOfRangeException(
                nameof(HibpPasswordScreeningOptions.RateLimiting),
                "RateLimiting.QueueLimit must be zero or positive.");
        }

        if (!Enum.IsDefined(rateLimiting.QueueProcessingOrder))
        {
            throw new ArgumentOutOfRangeException(
                nameof(HibpPasswordScreeningOptions.RateLimiting),
                "RateLimiting.QueueProcessingOrder must be a defined QueueProcessingOrder value.");
        }
    }
}
