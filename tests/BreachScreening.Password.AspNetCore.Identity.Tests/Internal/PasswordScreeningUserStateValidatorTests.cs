using BreachScreening.Password.AspNetCore.Identity.Internal;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace BreachScreening.Password.AspNetCore.Identity.Tests.Internal;

public sealed class PasswordScreeningUserStateValidatorTests
{
    [Fact]
    public void Validate_ReturnsFailure_WhenOptionsIsNull()
    {
        var validator = new PasswordScreeningUserStateValidator<TestUser>(
            new ThrowingServiceProvider());

        ValidateOptionsResult result = validator.Validate(null, null!);

        Assert.True(result.Failed);
        Assert.Equal("PasswordScreeningValidatorOptions must not be null.", result.FailureMessage);
    }

    [Theory]
    [InlineData(PasswordScreeningNotVerifiedBehavior.Allow)]
    [InlineData(PasswordScreeningNotVerifiedBehavior.Reject)]
    public void Validate_ReturnsSuccessWithoutCheckingUserState_WhenBehaviorDoesNotRequireChange(
        PasswordScreeningNotVerifiedBehavior behavior)
    {
        var validator = new PasswordScreeningUserStateValidator<TestUser>(
            new ThrowingServiceProvider());
        var options = new PasswordScreeningValidatorOptions
        {
            NotVerifiedBehavior = behavior
        };

        ValidateOptionsResult result = validator.Validate(null, options);

        Assert.True(result.Succeeded);
    }

    [Fact]
    public void Validate_ReturnsSuccess_WhenRequireChangeHasRegisteredUserState()
    {
        var services = new ServiceCollection();
        services.AddScoped<IPasswordScreeningUserState<TestUser>, TestUserState>();
        using ServiceProvider provider = services.BuildServiceProvider();
        Assert.NotNull(provider.GetService<IServiceProviderIsService>());
        var validator = new PasswordScreeningUserStateValidator<TestUser>(provider);
        var options = new PasswordScreeningValidatorOptions
        {
            NotVerifiedBehavior = PasswordScreeningNotVerifiedBehavior.AllowAndRequireChange
        };

        ValidateOptionsResult result = validator.Validate(null, options);

        Assert.True(result.Succeeded);
    }

    [Fact]
    public void Validate_ReturnsFailure_WhenRequireChangeHasNoRegisteredUserState()
    {
        using ServiceProvider provider = new ServiceCollection().BuildServiceProvider();
        Assert.NotNull(provider.GetService<IServiceProviderIsService>());
        var validator = new PasswordScreeningUserStateValidator<TestUser>(provider);
        var options = new PasswordScreeningValidatorOptions
        {
            NotVerifiedBehavior = PasswordScreeningNotVerifiedBehavior.AllowAndRequireChange
        };

        ValidateOptionsResult result = validator.Validate(null, options);

        Assert.True(result.Failed);
        Assert.Equal(
            "Register an IPasswordScreeningUserState`1 implementation when NotVerifiedBehavior is AllowAndRequireChange.",
            result.FailureMessage);
    }

    [Fact]
    public void Validate_ReturnsSuccess_WhenServiceProviderLacksIsServiceAndUserStateIsRegistered()
    {
        var services = new ServiceCollection();
        services.AddScoped<IPasswordScreeningUserState<TestUser>, TestUserState>();
        using ServiceProvider inner = services.BuildServiceProvider();
        var provider = new ServiceProviderWithoutIsService(inner);
        Assert.Null(provider.GetService<IServiceProviderIsService>());
        var validator = new PasswordScreeningUserStateValidator<TestUser>(provider);
        var options = new PasswordScreeningValidatorOptions
        {
            NotVerifiedBehavior = PasswordScreeningNotVerifiedBehavior.AllowAndRequireChange
        };

        ValidateOptionsResult result = validator.Validate(null, options);

        Assert.True(result.Succeeded);
    }

    [Fact]
    public void Validate_ReturnsFailure_WhenServiceProviderLacksIsServiceAndUserStateIsMissing()
    {
        using ServiceProvider inner = new ServiceCollection().BuildServiceProvider();
        var provider = new ServiceProviderWithoutIsService(inner);
        Assert.Null(provider.GetService<IServiceProviderIsService>());
        var validator = new PasswordScreeningUserStateValidator<TestUser>(provider);
        var options = new PasswordScreeningValidatorOptions
        {
            NotVerifiedBehavior = PasswordScreeningNotVerifiedBehavior.AllowAndRequireChange
        };

        ValidateOptionsResult result = validator.Validate(null, options);

        Assert.True(result.Failed);
        Assert.Equal(
            "Register an IPasswordScreeningUserState`1 implementation when NotVerifiedBehavior is AllowAndRequireChange.",
            result.FailureMessage);
    }

    private sealed class TestUser;

    private sealed class TestUserState : IPasswordScreeningUserState<TestUser>
    {
        public void SetChangeRequired(TestUser user, bool required)
        {
        }
    }

    private sealed class ServiceProviderWithoutIsService(IServiceProvider inner) : IServiceProvider
    {
        public object? GetService(Type serviceType) =>
            serviceType == typeof(IServiceProviderIsService)
                ? null
                : inner.GetService(serviceType);
    }

    private sealed class ThrowingServiceProvider : IServiceProvider
    {
        public object? GetService(Type serviceType) =>
            throw new InvalidOperationException("User state must not be inspected.");
    }
}
