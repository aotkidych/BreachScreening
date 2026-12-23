using BreachScreening.Password;
using BreachScreening.Password.AspNetCore.Identity.Internal;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace BreachScreening.Password.AspNetCore.Identity.Tests;

public sealed class PasswordScreeningValidatorServiceCollectionExtensionsTests
{
    [Fact]
    public void AddPasswordScreeningValidator_ThrowsArgumentNullException_WhenServicesIsNull()
    {
        IServiceCollection? services = null;

        var exception = Assert.Throws<ArgumentNullException>(() =>
            services!.AddPasswordScreeningValidator<TestUser>());

        Assert.Equal("services", exception.ParamName);
    }

    [Fact]
    public async Task AddPasswordScreeningValidator_RegistersWorkingValidatorWithoutLoggingConfigured()
    {
        var services = new ServiceCollection();
        services.AddSingleton<IPasswordScreeningService>(
            new StubPasswordScreeningService(PasswordScreeningResult.NotBreached));
        services.AddPasswordScreeningValidator<TestUser>();

        await using ServiceProvider provider = services.BuildServiceProvider();
        var validators = provider.GetServices<IPasswordValidator<TestUser>>().ToList();

        var validator = Assert.IsType<PasswordScreeningValidator<TestUser>>(Assert.Single(validators));
        IdentityResult result = await validator.ValidateAsync(null!, new TestUser(), "password");

        Assert.True(result.Succeeded);
    }

    [Fact]
    public async Task AddPasswordScreeningValidator_DefaultsToAllowPolicyWhenOptionsAreNotConfigured()
    {
        var services = new ServiceCollection();
        services.AddSingleton<IPasswordScreeningService>(
            new StubPasswordScreeningService(
                PasswordScreeningResult.NotVerified(PasswordScreeningFailureReasons.Unavailable)));
        services.AddPasswordScreeningValidator<TestUser>();

        await using ServiceProvider provider = services.BuildServiceProvider();
        var validator = Assert.IsType<PasswordScreeningValidator<TestUser>>(
            Assert.Single(provider.GetServices<IPasswordValidator<TestUser>>()));

        IdentityResult result = await validator.ValidateAsync(null!, new TestUser(), "password");

        Assert.True(result.Succeeded);
    }

    [Fact]
    public void AddPasswordScreeningValidator_WithConfigureOptions_ThrowsArgumentNullException_WhenServicesIsNull()
    {
        IServiceCollection? services = null;

        var exception = Assert.Throws<ArgumentNullException>(() =>
            services!.AddPasswordScreeningValidator<TestUser>(_ => { }));

        Assert.Equal("services", exception.ParamName);
    }

    [Fact]
    public void AddPasswordScreeningValidator_WithConfigureOptions_ThrowsArgumentNullException_WhenConfigureOptionsIsNull()
    {
        var services = new ServiceCollection();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            services.AddPasswordScreeningValidator<TestUser>(null!));

        Assert.Equal("configureOptions", exception.ParamName);
        Assert.Empty(services);
    }

    [Fact]
    public async Task AddPasswordScreeningValidator_AppliesConfiguredRejectPolicy()
    {
        var services = new ServiceCollection();
        services.AddSingleton<IPasswordScreeningService>(
            new StubPasswordScreeningService(
                PasswordScreeningResult.NotVerified(PasswordScreeningFailureReasons.Unavailable)));
        services.AddPasswordScreeningValidator<TestUser>(options =>
            options.NotVerifiedBehavior = PasswordScreeningNotVerifiedBehavior.Reject);

        await using ServiceProvider provider = services.BuildServiceProvider();
        var validators = provider.GetServices<IPasswordValidator<TestUser>>().ToList();

        var validator = Assert.IsType<PasswordScreeningValidator<TestUser>>(Assert.Single(validators));
        IdentityResult result = await validator.ValidateAsync(null!, new TestUser(), "password");

        Assert.False(result.Succeeded);
        IdentityError error = Assert.Single(result.Errors);
        Assert.Equal("PasswordScreeningUnavailable", error.Code);
    }

    [Fact]
    public async Task AddPasswordScreeningValidator_AppliesOptionsConfiguredSeparately()
    {
        var services = new ServiceCollection();
        services.AddSingleton<IPasswordScreeningService>(
            new StubPasswordScreeningService(
                PasswordScreeningResult.NotVerified(PasswordScreeningFailureReasons.Timeout)));
        services.AddPasswordScreeningValidator<TestUser>();
        services.Configure<PasswordScreeningValidatorOptions>(options =>
            options.NotVerifiedBehavior = PasswordScreeningNotVerifiedBehavior.Reject);

        await using ServiceProvider provider = services.BuildServiceProvider();
        var validator = Assert.IsType<PasswordScreeningValidator<TestUser>>(
            Assert.Single(provider.GetServices<IPasswordValidator<TestUser>>()));

        IdentityResult result = await validator.ValidateAsync(null!, new TestUser(), "password");

        Assert.False(result.Succeeded);
        IdentityError error = Assert.Single(result.Errors);
        Assert.Equal("PasswordScreeningUnavailable", error.Code);
    }

    [Fact]
    public async Task AddPasswordScreeningValidator_AppliesConfiguredRequireChangePolicy()
    {
        var services = new ServiceCollection();
        services.AddSingleton<IPasswordScreeningService>(
            new StubPasswordScreeningService(
                PasswordScreeningResult.NotVerified(PasswordScreeningFailureReasons.Unavailable)));
        services.AddScoped<IPasswordScreeningUserState<TestUser>, TestUserState>();
        services.AddPasswordScreeningValidator<TestUser>(options =>
            options.NotVerifiedBehavior = PasswordScreeningNotVerifiedBehavior.AllowAndRequireChange);

        await using ServiceProvider provider = services.BuildServiceProvider();
        var validator = Assert.IsType<PasswordScreeningValidator<TestUser>>(
            Assert.Single(provider.GetServices<IPasswordValidator<TestUser>>()));
        var user = new TestUser();

        IdentityResult result = await validator.ValidateAsync(null!, user, "password");

        Assert.True(result.Succeeded);
        Assert.True(user.MustChangePassword);
    }

    [Fact]
    public void AddPasswordScreeningValidator_RegistersOptionsValidator()
    {
        var services = new ServiceCollection();
        services.AddPasswordScreeningValidator<TestUser>();

        using ServiceProvider provider = services.BuildServiceProvider();

        Assert.Contains(
            provider.GetServices<IValidateOptions<PasswordScreeningValidatorOptions>>(),
            validator => validator is PasswordScreeningValidatorOptionsValidator);
    }

    [Fact]
    public void AddPasswordScreeningValidator_InvalidBehaviorFailsStartupValidation()
    {
        var services = new ServiceCollection();
        services.AddPasswordScreeningValidator<TestUser>(options =>
            options.NotVerifiedBehavior = (PasswordScreeningNotVerifiedBehavior)999);

        using ServiceProvider provider = services.BuildServiceProvider();
        var startupValidator = provider.GetRequiredService<IStartupValidator>();

        var exception = Assert.Throws<OptionsValidationException>(
            () => startupValidator.Validate());
        Assert.Contains("NotVerifiedBehavior", exception.Message);
    }

    [Fact]
    public void AddPasswordScreeningValidator_InvalidSeparatelyConfiguredBehaviorFailsStartupValidation()
    {
        var services = new ServiceCollection();
        services.AddPasswordScreeningValidator<TestUser>();
        services.Configure<PasswordScreeningValidatorOptions>(options =>
            options.NotVerifiedBehavior = (PasswordScreeningNotVerifiedBehavior)(-1));

        using ServiceProvider provider = services.BuildServiceProvider();
        var startupValidator = provider.GetRequiredService<IStartupValidator>();

        var exception = Assert.Throws<OptionsValidationException>(
            () => startupValidator.Validate());
        Assert.Contains("NotVerifiedBehavior", exception.Message);
    }

    [Fact]
    public void AddPasswordScreeningValidator_AllowAndRequireChangeWithoutUserStateFailsStartupValidation()
    {
        var services = new ServiceCollection();
        services.AddPasswordScreeningValidator<TestUser>(options =>
            options.NotVerifiedBehavior = PasswordScreeningNotVerifiedBehavior.AllowAndRequireChange);

        using ServiceProvider provider = services.BuildServiceProvider();
        var startupValidator = provider.GetRequiredService<IStartupValidator>();

        var exception = Assert.Throws<OptionsValidationException>(
            () => startupValidator.Validate());
        Assert.Contains("IPasswordScreeningUserState", exception.Message);
    }

    [Fact]
    public void AddPasswordScreeningValidator_AllowAndRequireChangeWithUserStatePassesStartupValidation()
    {
        var services = new ServiceCollection();
        services.AddScoped<IPasswordScreeningUserState<TestUser>, TestUserState>();
        services.AddPasswordScreeningValidator<TestUser>(options =>
            options.NotVerifiedBehavior = PasswordScreeningNotVerifiedBehavior.AllowAndRequireChange);

        using ServiceProvider provider = services.BuildServiceProvider();
        var startupValidator = provider.GetRequiredService<IStartupValidator>();

        startupValidator.Validate();
    }

    [Fact]
    public void AddPasswordScreeningValidator_DoesNotRegisterDuplicateValidator()
    {
        var services = new ServiceCollection();
        services.AddSingleton<IPasswordScreeningService>(
            new StubPasswordScreeningService(PasswordScreeningResult.NotBreached));
        services.AddPasswordScreeningValidator<TestUser>();
        services.AddPasswordScreeningValidator<TestUser>();

        using ServiceProvider provider = services.BuildServiceProvider();

        Assert.Single(provider.GetServices<IPasswordValidator<TestUser>>());
        IValidateOptions<PasswordScreeningValidatorOptions>[] optionsValidators =
            provider.GetServices<IValidateOptions<PasswordScreeningValidatorOptions>>().ToArray();
        Assert.Single(
            optionsValidators,
            validator => validator is PasswordScreeningValidatorOptionsValidator);
        Assert.Single(
            optionsValidators,
            validator => validator is PasswordScreeningUserStateValidator<TestUser>);
    }

    private sealed class TestUser
    {
        public bool MustChangePassword { get; set; }
    }

    private sealed class TestUserState : IPasswordScreeningUserState<TestUser>
    {
        public void SetChangeRequired(TestUser user, bool required) =>
            user.MustChangePassword = required;
    }

    private sealed class StubPasswordScreeningService(PasswordScreeningResult result)
        : IPasswordScreeningService
    {
        public Task<PasswordScreeningResult> ScreenAsync(
            PasswordScreeningContext context,
            CancellationToken cancellationToken = default) =>
            Task.FromResult(result);
    }
}
