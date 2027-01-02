using BreachScreening.Password.AspNetCore.Identity.Internal;
using Microsoft.Extensions.Options;

namespace BreachScreening.Password.AspNetCore.Identity.Tests.Internal;

public sealed class PasswordScreeningValidatorOptionsValidatorTests
{
    [Theory]
    [InlineData(PasswordScreeningNotVerifiedBehavior.Allow)]
    [InlineData(PasswordScreeningNotVerifiedBehavior.Reject)]
    [InlineData(PasswordScreeningNotVerifiedBehavior.AllowAndRequireChange)]
    public void Validate_ReturnsSuccess_ForDefinedBehavior(PasswordScreeningNotVerifiedBehavior behavior)
    {
        var validator = new PasswordScreeningValidatorOptionsValidator();
        var options = new PasswordScreeningValidatorOptions { NotVerifiedBehavior = behavior };

        ValidateOptionsResult result = validator.Validate(null, options);

        Assert.True(result.Succeeded);
        Assert.False(result.Failed);
    }

    [Fact]
    public void Validate_ReturnsFailed_WhenOptionsIsNull()
    {
        var validator = new PasswordScreeningValidatorOptionsValidator();

        ValidateOptionsResult result = validator.Validate(null, null!);

        Assert.True(result.Failed);
        Assert.Equal("PasswordScreeningValidatorOptions must not be null.", result.FailureMessage);
    }

    [Theory]
    [InlineData(-1)]
    [InlineData(3)]
    [InlineData(999)]
    [InlineData(int.MaxValue)]
    public void Validate_ReturnsFailed_WhenBehaviorIsUndefined(int behavior)
    {
        var validator = new PasswordScreeningValidatorOptionsValidator();
        var options = new PasswordScreeningValidatorOptions
        {
            NotVerifiedBehavior = (PasswordScreeningNotVerifiedBehavior)behavior
        };

        ValidateOptionsResult result = validator.Validate(null, options);

        Assert.True(result.Failed);
        Assert.Equal(
            "PasswordScreeningValidatorOptions.NotVerifiedBehavior must be a defined PasswordScreeningNotVerifiedBehavior value.",
            result.FailureMessage);
    }

    [Fact]
    public void StaticValidate_ThrowsArgumentNullException_WhenOptionsIsNull()
    {
        Assert.Throws<ArgumentNullException>(
            () => PasswordScreeningValidatorOptionsValidator.Validate(null!));
    }

    [Theory]
    [InlineData(-1)]
    [InlineData(3)]
    [InlineData(999)]
    public void StaticValidate_ThrowsArgumentOutOfRangeException_WhenBehaviorIsUndefined(int behavior)
    {
        var options = new PasswordScreeningValidatorOptions
        {
            NotVerifiedBehavior = (PasswordScreeningNotVerifiedBehavior)behavior
        };

        var exception = Assert.Throws<ArgumentOutOfRangeException>(
            () => PasswordScreeningValidatorOptionsValidator.Validate(options));

        Assert.Equal("NotVerifiedBehavior", exception.ParamName);
        Assert.StartsWith(
            "NotVerifiedBehavior must be a defined PasswordScreeningNotVerifiedBehavior value.",
            exception.Message);
    }
}
