using BreachScreening.Password.Blacklist.Internal;
using Microsoft.Extensions.Options;

namespace BreachScreening.Password.Blacklist.Tests;

public sealed class BlacklistPasswordScreeningOptionsValidatorTests
{
    [Fact]
    public void Validate_ReturnsSuccess_WhenAdditionalPasswordsAreValid()
    {
        var validator = new BlacklistPasswordScreeningOptionsValidator();
        var options = new BlacklistPasswordScreeningOptions
        {
            AdditionalPasswords = new[]
            {
                "safe",
                "",
                new string('a', PasswordScreeningContext.MaxPasswordLength)
            }
        };

        ValidateOptionsResult result = validator.Validate(null, options);

        Assert.True(result.Succeeded);
        Assert.False(result.Failed);
    }

    [Fact]
    public void Validate_ReturnsSuccess_WhenAdditionalPasswordsAreEmpty()
    {
        var validator = new BlacklistPasswordScreeningOptionsValidator();

        ValidateOptionsResult result = validator.Validate(
            null,
            new BlacklistPasswordScreeningOptions());

        Assert.True(result.Succeeded);
        Assert.False(result.Failed);
    }

    [Fact]
    public void Validate_ReturnsSuccess_WhenAdditionalPasswordsAreAtMaximum()
    {
        var validator = new BlacklistPasswordScreeningOptionsValidator();
        var options = new BlacklistPasswordScreeningOptions
        {
            AdditionalPasswords = Enumerable.Repeat("", BlacklistPasswordScreeningOptions.MaxAdditionalPasswords).ToArray()
        };

        ValidateOptionsResult result = validator.Validate(null, options);

        Assert.True(result.Succeeded);
        Assert.False(result.Failed);
    }

    [Fact]
    public void Validate_ReturnsFailed_WhenAdditionalPasswordsExceedMaximum()
    {
        var validator = new BlacklistPasswordScreeningOptionsValidator();
        var options = new BlacklistPasswordScreeningOptions
        {
            AdditionalPasswords = Enumerable.Repeat(
                "safe",
                BlacklistPasswordScreeningOptions.MaxAdditionalPasswords + 1).ToArray()
        };

        ValidateOptionsResult result = validator.Validate(null, options);

        Assert.True(result.Failed);
        Assert.False(result.Succeeded);
        string message = Assert.IsType<string>(result.FailureMessage);
        Assert.Contains(
            $"AdditionalPasswords must not contain more than " +
            $"{BlacklistPasswordScreeningOptions.MaxAdditionalPasswords} entries.",
            message);
    }

    [Fact]
    public void Validate_ReturnsFailed_WhenOptionsIsNull()
    {
        var validator = new BlacklistPasswordScreeningOptionsValidator();

        ValidateOptionsResult result = validator.Validate(null, null!);

        Assert.True(result.Failed);
        Assert.False(result.Succeeded);
        Assert.Equal("BlacklistPasswordScreeningOptions must not be null.", result.FailureMessage);
    }

    [Fact]
    public void Validate_ReturnsFailed_WhenAdditionalPasswordsIsNull()
    {
        var validator = new BlacklistPasswordScreeningOptionsValidator();

        ValidateOptionsResult result = validator.Validate(
            null,
            new BlacklistPasswordScreeningOptions { AdditionalPasswords = null! });

        Assert.True(result.Failed);
        Assert.False(result.Succeeded);
        string message = Assert.IsType<string>(result.FailureMessage);
        Assert.Contains("AdditionalPasswords must not be null.", message);
    }

    [Fact]
    public void Validate_ReturnsFailed_WhenAdditionalPasswordIsNull()
    {
        var validator = new BlacklistPasswordScreeningOptionsValidator();
        var options = new BlacklistPasswordScreeningOptions
        {
            AdditionalPasswords = new string[] { "safe", null! }
        };

        ValidateOptionsResult result = validator.Validate(null, options);

        Assert.True(result.Failed);
        Assert.False(result.Succeeded);
        string message = Assert.IsType<string>(result.FailureMessage);
        Assert.Contains("Additional passwords must not contain null values (index 1).", message);
    }

    [Fact]
    public void Validate_ReturnsFailed_WhenAdditionalPasswordIsTooLong()
    {
        var validator = new BlacklistPasswordScreeningOptionsValidator();
        var options = new BlacklistPasswordScreeningOptions
        {
            AdditionalPasswords = new[]
            {
                "safe",
                new string('a', PasswordScreeningContext.MaxPasswordLength + 1)
            }
        };

        ValidateOptionsResult result = validator.Validate(null, options);

        Assert.True(result.Failed);
        Assert.False(result.Succeeded);
        string message = Assert.IsType<string>(result.FailureMessage);
        Assert.Contains(
            $"Additional blacklist password at index 1 exceeds the maximum supported length of " +
            $"{PasswordScreeningContext.MaxPasswordLength} characters.",
            message);
    }

    [Fact]
    public void StaticValidate_ThrowsArgumentNullException_WhenOptionsIsNull()
    {
        Assert.Throws<ArgumentNullException>(
            () => BlacklistPasswordScreeningOptionsValidator.Validate(null!));
    }

    [Fact]
    public void StaticValidate_ThrowsArgumentException_WhenAdditionalPasswordsIsNull()
    {
        var options = new BlacklistPasswordScreeningOptions { AdditionalPasswords = null! };

        ArgumentException exception = Assert.Throws<ArgumentException>(
            () => BlacklistPasswordScreeningOptionsValidator.Validate(options));

        Assert.Equal("AdditionalPasswords", exception.ParamName);
    }

    [Fact]
    public void StaticValidate_ThrowsArgumentException_WhenAdditionalPasswordIsNull()
    {
        var options = new BlacklistPasswordScreeningOptions
        {
            AdditionalPasswords = new string[] { null! }
        };

        ArgumentException exception = Assert.Throws<ArgumentException>(
            () => BlacklistPasswordScreeningOptionsValidator.Validate(options));

        Assert.Equal("AdditionalPasswords", exception.ParamName);
    }

    [Fact]
    public void StaticValidate_ThrowsArgumentOutOfRangeException_WhenAdditionalPasswordsExceedMaximum()
    {
        var options = new BlacklistPasswordScreeningOptions
        {
            AdditionalPasswords = Enumerable.Repeat(
                "safe",
                BlacklistPasswordScreeningOptions.MaxAdditionalPasswords + 1).ToArray()
        };

        ArgumentOutOfRangeException exception = Assert.Throws<ArgumentOutOfRangeException>(
            () => BlacklistPasswordScreeningOptionsValidator.Validate(options));

        Assert.Equal("AdditionalPasswords", exception.ParamName);
    }

    [Fact]
    public void StaticValidate_ThrowsArgumentOutOfRangeException_WhenAdditionalPasswordIsTooLong()
    {
        var options = new BlacklistPasswordScreeningOptions
        {
            AdditionalPasswords = new[]
            {
                new string('a', PasswordScreeningContext.MaxPasswordLength + 1)
            }
        };

        ArgumentOutOfRangeException exception = Assert.Throws<ArgumentOutOfRangeException>(
            () => BlacklistPasswordScreeningOptionsValidator.Validate(options));

        Assert.Equal("AdditionalPasswords", exception.ParamName);
    }
}
