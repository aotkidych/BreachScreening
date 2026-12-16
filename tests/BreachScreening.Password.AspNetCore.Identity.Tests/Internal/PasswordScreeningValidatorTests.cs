using BreachScreening.Password;
using BreachScreening.Password.AspNetCore.Identity.Internal;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Logging;

namespace BreachScreening.Password.AspNetCore.Identity.Tests.Internal;

public sealed class PasswordScreeningValidatorTests
{
    [Fact]
    public void Constructor_ThrowsArgumentNullException_WhenScreeningServiceIsNull()
    {
        Assert.Throws<ArgumentNullException>(() =>
            new PasswordScreeningValidator<TestUser>(null!));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public async Task ValidateAsync_ReturnsSuccessWithoutScreening_WhenPasswordIsEmpty(string? password)
    {
        var service = new StubPasswordScreeningService(PasswordScreeningResult.Breached(1));
        var logger = new RecordingLogger<PasswordScreeningValidator<TestUser>>();
        var validator = new PasswordScreeningValidator<TestUser>(service, logger);

        IdentityResult result = await validator.ValidateAsync(null!, new TestUser(), password);

        Assert.True(result.Succeeded);
        Assert.Equal(0, service.CallCount);
        Assert.Empty(logger.Entries);
    }

    [Fact]
    public async Task ValidateAsync_ReturnsSuccessWithoutLogging_WhenNotBreached()
    {
        const string password = "correct-horse-battery-staple";
        var service = new StubPasswordScreeningService(PasswordScreeningResult.NotBreached);
        var logger = new RecordingLogger<PasswordScreeningValidator<TestUser>>();
        var validator = new PasswordScreeningValidator<TestUser>(service, logger);

        IdentityResult result = await validator.ValidateAsync(null!, new TestUser(), password);

        Assert.True(result.Succeeded);
        Assert.Equal(1, service.CallCount);
        Assert.Equal(password, service.LastPassword);
        Assert.Empty(logger.Entries);
    }

    [Fact]
    public async Task ValidateAsync_ReturnsPasswordBreachedFailureAndLogsInformation_WhenBreached()
    {
        const string password = "s3cret-breached-password";
        var service = new StubPasswordScreeningService(PasswordScreeningResult.Breached(42));
        var logger = new RecordingLogger<PasswordScreeningValidator<TestUser>>();
        var validator = new PasswordScreeningValidator<TestUser>(service, logger);

        IdentityResult result = await validator.ValidateAsync(null!, new TestUser(), password);

        Assert.False(result.Succeeded);
        IdentityError error = Assert.Single(result.Errors);
        Assert.Equal("PasswordBreached", error.Code);
        Assert.Equal("This password has appeared in a known data breach.", error.Description);

        LogEntry entry = Assert.Single(logger.Entries);
        Assert.Equal(LogLevel.Information, entry.Level);
        Assert.Equal(
            "Password was rejected because it appeared in a known data breach.",
            entry.Message);
        Assert.Null(entry.Exception);
        Assert.DoesNotContain(password, entry.Message);
    }

    [Theory]
    [InlineData(PasswordScreeningFailureReasons.Timeout)]
    [InlineData(PasswordScreeningFailureReasons.Unavailable)]
    [InlineData(PasswordScreeningFailureReasons.InvalidResponse)]
    public async Task ValidateAsync_AllowsPasswordAndLogsWarning_WhenNotVerified(string reason)
    {
        const string password = "s3cret-unverified-password";
        var service = new StubPasswordScreeningService(PasswordScreeningResult.NotVerified(reason));
        var logger = new RecordingLogger<PasswordScreeningValidator<TestUser>>();
        var validator = new PasswordScreeningValidator<TestUser>(service, logger);

        IdentityResult result = await validator.ValidateAsync(null!, new TestUser(), password);

        Assert.True(result.Succeeded);
        LogEntry entry = Assert.Single(logger.Entries);
        Assert.Equal(LogLevel.Warning, entry.Level);
        Assert.Contains(reason, entry.Message);
        Assert.Contains("fail-open", entry.Message);
        Assert.Null(entry.Exception);
        Assert.DoesNotContain(password, entry.Message);
    }

    [Fact]
    public async Task ValidateAsync_WorksWithoutLogger_WhenLoggerIsOmitted()
    {
        var service = new StubPasswordScreeningService(PasswordScreeningResult.Breached(1));
        var validator = new PasswordScreeningValidator<TestUser>(service);

        IdentityResult result = await validator.ValidateAsync(null!, new TestUser(), "password");

        Assert.False(result.Succeeded);
    }

    [Fact]
    public async Task ValidateAsync_SuppressesInformationLog_WhenLoggerMinimumLevelIsWarning()
    {
        var service = new StubPasswordScreeningService(PasswordScreeningResult.Breached(1));
        var logger = new RecordingLogger<PasswordScreeningValidator<TestUser>>(LogLevel.Warning);
        var validator = new PasswordScreeningValidator<TestUser>(service, logger);

        IdentityResult result = await validator.ValidateAsync(null!, new TestUser(), "password");

        Assert.False(result.Succeeded);
        Assert.Empty(logger.Entries);
    }

    private sealed class TestUser;

    private sealed class StubPasswordScreeningService(PasswordScreeningResult result)
        : IPasswordScreeningService
    {
        public int CallCount { get; private set; }

        public string? LastPassword { get; private set; }

        public Task<PasswordScreeningResult> ScreenAsync(
            PasswordScreeningContext context,
            CancellationToken cancellationToken = default)
        {
            CallCount++;
            LastPassword = context.Password;
            return Task.FromResult(result);
        }
    }
}
