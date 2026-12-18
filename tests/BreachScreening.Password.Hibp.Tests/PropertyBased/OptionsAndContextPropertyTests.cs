using BreachScreening.Password;
using BreachScreening.Password.Hibp;
using BreachScreening.Password.Hibp.Internal;
using BreachScreening.Password.Hibp.Internal.PasswordHashing;
using FsCheck;
using FsCheck.Xunit;
using Microsoft.Extensions.Options;

namespace BreachScreening.Password.Hibp.Tests.PropertyBased;

public sealed class OptionsAndContextPropertyTests
{
    private static readonly HibpPasswordScreeningOptionsValidator Validator = new();

    [Property(MaxTest = 200)]
    public bool Validator_BaseAddressSchemeAndUserAgent_Invariant(
        bool useHttps,
        bool allowInsecureHttp,
        string? userAgent)
    {
        HibpPasswordScreeningOptions options = CreateValidOptions();
        options.BaseAddress = new Uri(useHttps ? "https://example.com/" : "http://example.com/");
        options.AllowInsecureHttp = allowInsecureHttp;
        options.UserAgent = userAgent ?? string.Empty;

        bool expected = (useHttps || allowInsecureHttp)
            && userAgent is not null
            && !string.IsNullOrWhiteSpace(userAgent)
            && !userAgent.Any(char.IsControl);
        return Validator.Validate(null, options).Succeeded == expected;
    }

    [Property(MaxTest = 200)]
    public bool Validator_PrefixLength_Invariant(bool useNtlm, int prefixLength)
    {
        HibpPasswordScreeningOptions options = CreateValidOptions();
        options.HashAlgorithm = useNtlm ? HibpHashAlgorithm.Ntlm : HibpHashAlgorithm.Sha1;
        options.PrefixLength = prefixLength;

        int hashLength = useNtlm
            ? NtlmPasswordHasher.HashHexLength
            : Sha1PasswordHasher.HashHexLength;
        bool expected = prefixLength >= 1 && prefixLength < hashLength;
        return Validator.Validate(null, options).Succeeded == expected;
    }

    [Property(MaxTest = 200)]
    public bool Validator_Timeout_Invariant(long ticks)
    {
        TimeSpan timeout = TimeSpan.FromTicks(ticks);
        HibpPasswordScreeningOptions options = CreateValidOptions();
        options.Timeout = timeout;

        bool expected = timeout == Timeout.InfiniteTimeSpan
            || (timeout > TimeSpan.Zero
                && timeout <= HibpPasswordScreeningOptionsValidator.MaxTimerDelay);
        return Validator.Validate(null, options).Succeeded == expected;
    }

    [Property(MaxTest = 200)]
    public bool Validator_RateLimiting_Invariant(
        bool enabled,
        int tokenLimit,
        int tokensPerPeriod,
        long replenishmentTicks,
        int queueLimit)
    {
        TimeSpan replenishmentPeriod = TimeSpan.FromTicks(replenishmentTicks);
        HibpPasswordScreeningOptions options = CreateValidOptions();
        options.RateLimiting.Enabled = enabled;
        options.RateLimiting.TokenLimit = tokenLimit;
        options.RateLimiting.TokensPerPeriod = tokensPerPeriod;
        options.RateLimiting.ReplenishmentPeriod = replenishmentPeriod;
        options.RateLimiting.QueueLimit = queueLimit;

        bool expected = !enabled
            || (tokenLimit > 0
                && tokensPerPeriod > 0
                && queueLimit >= 0
                && replenishmentPeriod > TimeSpan.Zero
                && replenishmentPeriod <= HibpPasswordScreeningOptionsValidator.MaxTimerDelay);
        return Validator.Validate(null, options).Succeeded == expected;
    }

    [Property(MaxTest = 200)]
    public bool PasswordScreeningContext_LengthBounds_Invariant(int rawLength)
    {
        int length = rawLength == int.MinValue
            ? 0
            : (int)(Math.Abs((long)rawLength) % (PasswordScreeningContext.MaxPasswordLength + 2));
        string password = new('a', length);

        if (length == 0)
        {
            try
            {
                _ = new PasswordScreeningContext(password);
                return false;
            }
            catch (ArgumentException ex)
            {
                return ex is not ArgumentOutOfRangeException;
            }
        }

        if (length <= PasswordScreeningContext.MaxPasswordLength)
        {
            var context = new PasswordScreeningContext(password);
            return context.Password == password;
        }

        try
        {
            _ = new PasswordScreeningContext(password);
            return false;
        }
        catch (ArgumentOutOfRangeException ex)
        {
            return ex.ParamName == "password";
        }
    }

    [Property(MaxTest = 100)]
    public bool PasswordHashers_ReturnUppercaseHexOfExpectedLength(string? password)
    {
        string value = password ?? string.Empty;
        string sha1 = new Sha1PasswordHasher().ComputeHashHex(value);
        string ntlm = new NtlmPasswordHasher().ComputeHashHex(value);

        return sha1.Length == Sha1PasswordHasher.HashHexLength
            && ntlm.Length == NtlmPasswordHasher.HashHexLength
            && sha1.All(IsUpperHexDigit)
            && ntlm.All(IsUpperHexDigit)
            && new Sha1PasswordHasher().ComputeHashHex(value) == sha1
            && new NtlmPasswordHasher().ComputeHashHex(value) == ntlm;
    }

    private static bool IsUpperHexDigit(char value) =>
        value is >= '0' and <= '9' or >= 'A' and <= 'F';

    private static HibpPasswordScreeningOptions CreateValidOptions() => new()
    {
        BaseAddress = new Uri("https://example.com/"),
        UserAgent = "BreachScreening.Tests/1.0"
    };
}
