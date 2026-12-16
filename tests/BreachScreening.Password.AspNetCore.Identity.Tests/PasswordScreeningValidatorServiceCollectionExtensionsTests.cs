using BreachScreening.Password;
using BreachScreening.Password.AspNetCore.Identity.Internal;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;

namespace BreachScreening.Password.AspNetCore.Identity.Tests;

public sealed class PasswordScreeningValidatorServiceCollectionExtensionsTests
{
    [Fact]
    public void AddPasswordScreeningValidator_ThrowsArgumentNullException_WhenServicesIsNull()
    {
        IServiceCollection? services = null;

        Assert.Throws<ArgumentNullException>(() =>
            services!.AddPasswordScreeningValidator<TestUser>());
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
    public void AddPasswordScreeningValidator_DoesNotRegisterDuplicateValidator()
    {
        var services = new ServiceCollection();
        services.AddSingleton<IPasswordScreeningService>(
            new StubPasswordScreeningService(PasswordScreeningResult.NotBreached));
        services.AddPasswordScreeningValidator<TestUser>();
        services.AddPasswordScreeningValidator<TestUser>();

        using ServiceProvider provider = services.BuildServiceProvider();

        Assert.Single(provider.GetServices<IPasswordValidator<TestUser>>());
    }

    private sealed class TestUser;

    private sealed class StubPasswordScreeningService(PasswordScreeningResult result)
        : IPasswordScreeningService
    {
        public Task<PasswordScreeningResult> ScreenAsync(
            PasswordScreeningContext context,
            CancellationToken cancellationToken = default) =>
            Task.FromResult(result);
    }
}
