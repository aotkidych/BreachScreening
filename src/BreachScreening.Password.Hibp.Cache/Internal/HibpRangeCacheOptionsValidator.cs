using System.IO.Compression;
using Microsoft.Extensions.Options;

namespace BreachScreening.Password.Hibp.Cache.Internal;

internal sealed class HibpRangeCacheOptionsValidator : IValidateOptions<HibpRangeCacheOptions>
{
    public ValidateOptionsResult Validate(string? name, HibpRangeCacheOptions options)
    {
        if (options is null)
        {
            return ValidateOptionsResult.Fail(
                $"{nameof(HibpRangeCacheOptions)} must not be null.");
        }

        var failures = new List<string>();

        if (string.IsNullOrWhiteSpace(options.KeyPrefix))
        {
            failures.Add("KeyPrefix must be provided.");
        }

        if (options.MaxEntries <= 0 || options.MaxEntries > HibpRangeCacheOptions.MaxAllowedEntries)
        {
            failures.Add(
                $"MaxEntries must be between 1 and {HibpRangeCacheOptions.MaxAllowedEntries}.");
        }

        if (options.Duration <= TimeSpan.Zero
            || options.Duration > HibpRangeCacheOptions.MaxAllowedDuration)
        {
            failures.Add("Duration must be positive and no longer than 365 days.");
        }

        if (options.FailSafeMaxDuration < options.Duration
            || options.FailSafeMaxDuration > HibpRangeCacheOptions.MaxAllowedDuration)
        {
            failures.Add(
                "FailSafeMaxDuration must be greater than or equal to Duration and no longer than 365 days.");
        }

        if (!Enum.IsDefined(typeof(CompressionLevel), options.CompressionLevel))
        {
            failures.Add("CompressionLevel must be a defined CompressionLevel value.");
        }

        return failures.Count == 0
            ? ValidateOptionsResult.Success
            : ValidateOptionsResult.Fail(failures);
    }
}
