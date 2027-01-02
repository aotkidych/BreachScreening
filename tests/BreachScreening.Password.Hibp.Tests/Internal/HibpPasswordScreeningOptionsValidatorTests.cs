using BreachScreening.Password.Hibp.Internal;
using Microsoft.Extensions.Options;

namespace BreachScreening.Password.Hibp.Tests.Internal;

public sealed class HibpPasswordScreeningOptionsValidatorTests
{
    [Fact]
    public void Validate_ThrowsArgumentNullException_WhenOptionsIsNull()
    {
        Assert.Throws<ArgumentNullException>(
            () => HibpPasswordScreeningOptionsValidator.Validate(null!));
    }

    [Fact]
    public void Validate_ThrowsArgumentException_WhenBaseAddressIsNull()
    {
        var options = CreateValidOptions();
        options.BaseAddress = null!;

        var exception = Assert.Throws<ArgumentException>(
            () => HibpPasswordScreeningOptionsValidator.Validate(options));

        Assert.Contains("BaseAddress", exception.Message);
    }

    [Fact]
    public void Validate_ThrowsArgumentException_WhenBaseAddressIsRelative()
    {
        var options = CreateValidOptions();
        options.BaseAddress = new Uri("relative/path", UriKind.Relative);

        var exception = Assert.Throws<ArgumentException>(
            () => HibpPasswordScreeningOptionsValidator.Validate(options));

        Assert.Contains("BaseAddress", exception.Message);
    }

    [Theory]
    [InlineData("ftp://example.com/")]
    [InlineData("file:///tmp/hibp")]
    public void Validate_ThrowsArgumentException_WhenBaseAddressSchemeIsNotHttpOrHttps(string address)
    {
        var options = CreateValidOptions();
        options.BaseAddress = new Uri(address, UriKind.Absolute);

        var exception = Assert.Throws<ArgumentException>(
            () => HibpPasswordScreeningOptionsValidator.Validate(options));

        Assert.Contains("BaseAddress", exception.Message);
    }

    [Theory]
    [InlineData("http://localhost:8080/")]
    [InlineData("http://api.pwnedpasswords.com/")]
    public void Validate_ThrowsArgumentException_WhenBaseAddressIsHttpAndInsecureHttpIsNotAllowed(
        string address)
    {
        var options = CreateValidOptions();
        options.BaseAddress = new Uri(address, UriKind.Absolute);
        options.AllowInsecureHttp = false;

        var exception = Assert.Throws<ArgumentException>(
            () => HibpPasswordScreeningOptionsValidator.Validate(options));

        Assert.Contains("HTTPS", exception.Message);
        Assert.Contains("AllowInsecureHttp", exception.Message);
        Assert.Contains("BaseAddress", exception.Message);
    }

    [Theory]
    [InlineData("https://user:pass@api.pwnedpasswords.com/")]
    [InlineData("https://user@api.pwnedpasswords.com/")]
    public void Validate_ThrowsArgumentException_WhenBaseAddressContainsUserInfo(string address)
    {
        var options = CreateValidOptions();
        options.BaseAddress = new Uri(address, UriKind.Absolute);

        var exception = Assert.Throws<ArgumentException>(
            () => HibpPasswordScreeningOptionsValidator.Validate(options));

        Assert.Contains("BaseAddress", exception.Message);
        Assert.Contains("user information", exception.Message);
    }

    [Fact]
    public void Validate_AcceptsHttpsBaseAddress()
    {
        var options = CreateValidOptions();
        options.BaseAddress = new Uri("https://api.pwnedpasswords.com/", UriKind.Absolute);

        HibpPasswordScreeningOptionsValidator.Validate(options);
    }

    [Theory]
    [InlineData("http://localhost:8080/")]
    [InlineData("http://api.pwnedpasswords.com/")]
    public void Validate_AcceptsHttpBaseAddress_WhenAllowInsecureHttpIsEnabled(string address)
    {
        var options = CreateValidOptions();
        options.BaseAddress = new Uri(address, UriKind.Absolute);
        options.AllowInsecureHttp = true;

        HibpPasswordScreeningOptionsValidator.Validate(options);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public void Validate_ThrowsArgumentException_WhenUserAgentIsMissing(string? userAgent)
    {
        var options = CreateValidOptions();
        options.UserAgent = userAgent!;

        var exception = Assert.Throws<ArgumentException>(
            () => HibpPasswordScreeningOptionsValidator.Validate(options));

        Assert.Contains("UserAgent", exception.Message);
    }

    [Theory]
    [InlineData("MyApp/1.0\r\nInjected: header")]
    [InlineData("MyApp\0/1.0")]
    [InlineData("MyApp\t/1.0")]
    public void Validate_ThrowsArgumentException_WhenUserAgentContainsControlCharacters(string userAgent)
    {
        var options = CreateValidOptions();
        options.UserAgent = userAgent;

        var exception = Assert.Throws<ArgumentException>(
            () => HibpPasswordScreeningOptionsValidator.Validate(options));

        Assert.Contains("control characters", exception.Message);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    public void Validate_ThrowsArgumentOutOfRangeException_WhenTimeoutIsNotPositive(int seconds)
    {
        var options = CreateValidOptions();
        options.Timeout = TimeSpan.FromSeconds(seconds);

        Assert.Throws<ArgumentOutOfRangeException>(
            () => HibpPasswordScreeningOptionsValidator.Validate(options));
    }

    [Fact]
    public void Validate_ThrowsArgumentOutOfRangeException_WhenTimeoutExceedsMaximum()
    {
        var options = CreateValidOptions();
        options.Timeout = HibpPasswordScreeningOptionsValidator.MaxTimerDelay + TimeSpan.FromMilliseconds(1);

        Assert.Throws<ArgumentOutOfRangeException>(
            () => HibpPasswordScreeningOptionsValidator.Validate(options));
    }

    [Fact]
    public void Validate_AcceptsMaximumTimeout()
    {
        var options = CreateValidOptions();
        options.Timeout = HibpPasswordScreeningOptionsValidator.MaxTimerDelay;

        HibpPasswordScreeningOptionsValidator.Validate(options);
    }

    [Fact]
    public void Validate_AcceptsInfiniteTimeout()
    {
        var options = CreateValidOptions();
        options.Timeout = Timeout.InfiniteTimeSpan;

        HibpPasswordScreeningOptionsValidator.Validate(options);
    }

    [Fact]
    public void Validate_ThrowsArgumentOutOfRangeException_WhenHashAlgorithmIsUndefined()
    {
        var options = CreateValidOptions();
        options.HashAlgorithm = (HibpHashAlgorithm)999;

        Assert.Throws<ArgumentOutOfRangeException>(
            () => HibpPasswordScreeningOptionsValidator.Validate(options));
    }

    [Theory]
    [InlineData(HibpHashAlgorithm.Sha1, 0)]
    [InlineData(HibpHashAlgorithm.Sha1, -1)]
    [InlineData(HibpHashAlgorithm.Sha1, 6)]
    [InlineData(HibpHashAlgorithm.Sha1, 39)]
    [InlineData(HibpHashAlgorithm.Sha1, 40)]
    [InlineData(HibpHashAlgorithm.Sha1, 41)]
    [InlineData(HibpHashAlgorithm.Ntlm, 0)]
    [InlineData(HibpHashAlgorithm.Ntlm, -1)]
    [InlineData(HibpHashAlgorithm.Ntlm, 6)]
    [InlineData(HibpHashAlgorithm.Ntlm, 31)]
    [InlineData(HibpHashAlgorithm.Ntlm, 32)]
    [InlineData(HibpHashAlgorithm.Ntlm, 33)]
    public void Validate_ThrowsArgumentOutOfRangeException_WhenPrefixLengthIsOutOfRange(
        HibpHashAlgorithm hashAlgorithm,
        int prefixLength)
    {
        var options = CreateValidOptions();
        options.HashAlgorithm = hashAlgorithm;
        options.PrefixLength = prefixLength;

        var exception = Assert.Throws<ArgumentOutOfRangeException>(
            () => HibpPasswordScreeningOptionsValidator.Validate(options));

        Assert.Contains("PrefixLength", exception.Message);
        Assert.Contains("k-anonymity", exception.Message);
    }

    [Theory]
    [InlineData(HibpHashAlgorithm.Sha1, 1)]
    [InlineData(HibpHashAlgorithm.Sha1, 4)]
    [InlineData(HibpHashAlgorithm.Sha1, 5)]
    [InlineData(HibpHashAlgorithm.Ntlm, 1)]
    [InlineData(HibpHashAlgorithm.Ntlm, 4)]
    [InlineData(HibpHashAlgorithm.Ntlm, 5)]
    public void Validate_AcceptsPrefixLengthWithinKAnonymityLimit(
        HibpHashAlgorithm hashAlgorithm,
        int prefixLength)
    {
        var options = CreateValidOptions();
        options.HashAlgorithm = hashAlgorithm;
        options.PrefixLength = prefixLength;

        HibpPasswordScreeningOptionsValidator.Validate(options);
    }

    [Fact]
    public void Validate_AcceptsDefaultOptions()
    {
        HibpPasswordScreeningOptionsValidator.Validate(CreateValidOptions());
    }

    [Fact]
    public void Validate_ThrowsArgumentException_WhenRateLimitingIsNull()
    {
        var options = CreateValidOptions();
        options.RateLimiting = null!;

        var exception = Assert.Throws<ArgumentException>(
            () => HibpPasswordScreeningOptionsValidator.Validate(options));

        Assert.Contains("RateLimiting", exception.Message);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    public void Validate_ThrowsArgumentOutOfRangeException_WhenRateLimitTokenLimitIsNotPositive(int tokenLimit)
    {
        var options = CreateValidOptions();
        options.RateLimiting.TokenLimit = tokenLimit;

        Assert.Throws<ArgumentOutOfRangeException>(
            () => HibpPasswordScreeningOptionsValidator.Validate(options));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    public void Validate_ThrowsArgumentOutOfRangeException_WhenRateLimitTokensPerPeriodIsNotPositive(int tokensPerPeriod)
    {
        var options = CreateValidOptions();
        options.RateLimiting.TokensPerPeriod = tokensPerPeriod;

        Assert.Throws<ArgumentOutOfRangeException>(
            () => HibpPasswordScreeningOptionsValidator.Validate(options));
    }

    [Fact]
    public void Validate_ThrowsArgumentOutOfRangeException_WhenRateLimitReplenishmentPeriodIsNotPositive()
    {
        var options = CreateValidOptions();
        options.RateLimiting.ReplenishmentPeriod = TimeSpan.Zero;

        Assert.Throws<ArgumentOutOfRangeException>(
            () => HibpPasswordScreeningOptionsValidator.Validate(options));
    }

    [Fact]
    public void Validate_ThrowsArgumentOutOfRangeException_WhenRateLimitReplenishmentPeriodExceedsMaximum()
    {
        var options = CreateValidOptions();
        options.RateLimiting.ReplenishmentPeriod =
            HibpPasswordScreeningOptionsValidator.MaxTimerDelay + TimeSpan.FromMilliseconds(1);

        Assert.Throws<ArgumentOutOfRangeException>(
            () => HibpPasswordScreeningOptionsValidator.Validate(options));
    }

    [Fact]
    public void Validate_AcceptsMaximumRateLimitReplenishmentPeriod()
    {
        var options = CreateValidOptions();
        options.RateLimiting.ReplenishmentPeriod =
            HibpPasswordScreeningOptionsValidator.MaxTimerDelay;

        HibpPasswordScreeningOptionsValidator.Validate(options);
    }

    [Fact]
    public void Validate_ThrowsArgumentOutOfRangeException_WhenRateLimitQueueLimitIsNegative()
    {
        var options = CreateValidOptions();
        options.RateLimiting.QueueLimit = -1;

        Assert.Throws<ArgumentOutOfRangeException>(
            () => HibpPasswordScreeningOptionsValidator.Validate(options));
    }

    [Fact]
    public void Validate_ThrowsArgumentOutOfRangeException_WhenRateLimitQueueProcessingOrderIsUndefined()
    {
        var options = CreateValidOptions();
        options.RateLimiting.QueueProcessingOrder = (System.Threading.RateLimiting.QueueProcessingOrder)999;

        Assert.Throws<ArgumentOutOfRangeException>(
            () => HibpPasswordScreeningOptionsValidator.Validate(options));
    }

    [Fact]
    public void Validate_AcceptsInvalidRateLimitingValues_WhenDisabled()
    {
        var options = CreateValidOptions();
        options.RateLimiting.Enabled = false;
        options.RateLimiting.TokenLimit = 0;

        HibpPasswordScreeningOptionsValidator.Validate(options);
    }

    [Fact]
    public void Validate_Instance_ReturnsFailed_WhenOptionsIsNull()
    {
        var validator = new HibpPasswordScreeningOptionsValidator();

        ValidateOptionsResult result = validator.Validate(null, null!);

        Assert.True(result.Failed);
        Assert.False(result.Succeeded);
        Assert.Equal("HibpPasswordScreeningOptions must not be null.", result.FailureMessage);
    }

    [Fact]
    public void Validate_Instance_ReturnsFailed_WhenValidationFails()
    {
        var options = CreateValidOptions();
        options.UserAgent = " ";
        var validator = new HibpPasswordScreeningOptionsValidator();

        ValidateOptionsResult result = validator.Validate(null, options);

        Assert.True(result.Failed);
        Assert.False(result.Succeeded);
        string message = Assert.IsType<string>(result.FailureMessage);
        Assert.Contains("UserAgent must be provided.", message);
    }

    [Fact]
    public void Validate_Instance_ReturnsSuccess_WhenOptionsAreValid()
    {
        var validator = new HibpPasswordScreeningOptionsValidator();

        ValidateOptionsResult result = validator.Validate(null, CreateValidOptions());

        Assert.True(result.Succeeded);
        Assert.False(result.Failed);
    }

    private static HibpPasswordScreeningOptions CreateValidOptions() => new()
    {
        BaseAddress = new Uri("https://api.pwnedpasswords.com/"),
        UserAgent = "BreachScreening.Tests/1.0"
    };
}
