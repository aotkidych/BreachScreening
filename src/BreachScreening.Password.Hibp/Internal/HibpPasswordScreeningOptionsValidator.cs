using Microsoft.Extensions.Options;

namespace BreachScreening.Password.Hibp.Internal;

internal sealed class HibpPasswordScreeningOptionsValidator
    : IValidateOptions<HibpPasswordScreeningOptions>
{
    internal static readonly TimeSpan MaxTimerDelay =
        TimeSpan.FromMilliseconds(uint.MaxValue - 1);

    // Prefixes > 5 erode k-anonymity (e.g. a 31-char NTLM prefix leaves only 4 bits unknown),
    // enabling offline password recovery from the request URL.
    internal const int MaxPrefixLength = 5;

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

        if (options.BaseAddress.Scheme == Uri.UriSchemeHttp && !options.AllowInsecureHttp)
        {
            throw new ArgumentException(
                "BaseAddress must use HTTPS. Set AllowInsecureHttp to true to allow plain HTTP.",
                nameof(options));
        }

        if (!string.IsNullOrEmpty(options.BaseAddress.UserInfo))
        {
            throw new ArgumentException(
                "BaseAddress must not contain user information.",
                nameof(options));
        }

        if (string.IsNullOrWhiteSpace(options.UserAgent))
        {
            throw new ArgumentException("UserAgent must be provided.", nameof(options));
        }

        if (options.UserAgent.Any(char.IsControl))
        {
            throw new ArgumentException(
                "UserAgent must not contain control characters.",
                nameof(options));
        }

        if (options.Timeout != Timeout.InfiniteTimeSpan
            && (options.Timeout <= TimeSpan.Zero || options.Timeout > MaxTimerDelay))
        {
            throw new ArgumentOutOfRangeException(
                nameof(options),
                "Timeout must be positive and within the supported timer range, or Timeout.InfiniteTimeSpan.");
        }

        if (!Enum.IsDefined(options.HashAlgorithm))
        {
            throw new ArgumentOutOfRangeException(
                nameof(options),
                "HashAlgorithm must be a defined HibpHashAlgorithm value.");
        }

        if (options.PrefixLength <= 0 || options.PrefixLength > MaxPrefixLength)
        {
            throw new ArgumentOutOfRangeException(
                nameof(options),
                $"PrefixLength must be between 1 and {MaxPrefixLength} to preserve k-anonymity.");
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

        if (rateLimiting.ReplenishmentPeriod <= TimeSpan.Zero
            || rateLimiting.ReplenishmentPeriod > MaxTimerDelay)
        {
            throw new ArgumentOutOfRangeException(
                nameof(HibpPasswordScreeningOptions.RateLimiting),
                "RateLimiting.ReplenishmentPeriod must be positive and within the supported timer range.");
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
