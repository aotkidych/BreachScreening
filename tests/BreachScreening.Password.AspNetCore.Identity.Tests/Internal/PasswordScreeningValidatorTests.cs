using BreachScreening.Password;
using BreachScreening.Password.AspNetCore.Identity.Internal;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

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
        var validator = new PasswordScreeningValidator<TestUser>(service, logger: logger);

        IdentityResult result = await validator.ValidateAsync(null!, new TestUser(), password);

        Assert.True(result.Succeeded);
        Assert.Equal(0, service.CallCount);
        Assert.Empty(logger.Entries);
    }

    [Fact]
    public async Task ValidateAsync_RejectsPasswordAndLogsDebug_WhenPasswordExceedsMaximumLength()
    {
        string password = new('a', PasswordScreeningContext.MaxPasswordLength + 1);
        var service = new StubPasswordScreeningService(PasswordScreeningResult.NotBreached);
        var logger = new RecordingLogger<PasswordScreeningValidator<TestUser>>();
        var validator = new PasswordScreeningValidator<TestUser>(service, logger: logger);

        IdentityResult result = await validator.ValidateAsync(null!, new TestUser(), password);

        Assert.False(result.Succeeded);
        IdentityError error = Assert.Single(result.Errors);
        Assert.Equal("PasswordTooLong", error.Code);
        Assert.Equal(
            $"Passwords must not exceed {PasswordScreeningContext.MaxPasswordLength} characters.",
            error.Description);
        Assert.Equal(0, service.CallCount);

        LogEntry entry = Assert.Single(logger.Entries);
        Assert.Equal(LogLevel.Debug, entry.Level);
        Assert.Equal(3001, entry.EventId.Id);
        Assert.DoesNotContain(password, entry.Message);
    }

    [Fact]
    public async Task ValidateAsync_RejectsPasswordWithoutLogging_WhenPasswordExceedsMaximumLengthAndDebugIsFiltered()
    {
        string password = new('a', PasswordScreeningContext.MaxPasswordLength + 1);
        var service = new StubPasswordScreeningService(PasswordScreeningResult.NotBreached);
        var logger = new RecordingLogger<PasswordScreeningValidator<TestUser>>(LogLevel.Information);
        var validator = new PasswordScreeningValidator<TestUser>(service, logger: logger);

        IdentityResult result = await validator.ValidateAsync(null!, new TestUser(), password);

        Assert.False(result.Succeeded);
        Assert.Empty(logger.Entries);
    }

    [Fact]
    public async Task ValidateAsync_ScreensPasswordAtMaximumLength()
    {
        string password = new('a', PasswordScreeningContext.MaxPasswordLength);
        var service = new StubPasswordScreeningService(PasswordScreeningResult.NotBreached);
        var validator = new PasswordScreeningValidator<TestUser>(service);

        IdentityResult result = await validator.ValidateAsync(null!, new TestUser(), password);

        Assert.True(result.Succeeded);
        Assert.Equal(1, service.CallCount);
    }

    [Fact]
    public async Task ValidateAsync_ReturnsSuccessWithoutLogging_WhenNotBreached()
    {
        const string password = "correct-horse-battery-staple";
        var service = new StubPasswordScreeningService(PasswordScreeningResult.NotBreached);
        var logger = new RecordingLogger<PasswordScreeningValidator<TestUser>>();
        var validator = new PasswordScreeningValidator<TestUser>(service, logger: logger);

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
        var validator = new PasswordScreeningValidator<TestUser>(service, logger: logger);

        IdentityResult result = await validator.ValidateAsync(null!, new TestUser(), password);

        Assert.False(result.Succeeded);
        IdentityError error = Assert.Single(result.Errors);
        Assert.Equal("PasswordBreached", error.Code);
        Assert.Equal("This password has appeared in a known data breach.", error.Description);

        LogEntry entry = Assert.Single(logger.Entries);
        Assert.Equal(LogLevel.Information, entry.Level);
        Assert.Equal(3002, entry.EventId.Id);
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
    [InlineData(PasswordScreeningFailureReasons.RateLimited)]
    public async Task ValidateAsync_AllowsPasswordAndLogsWarning_WhenNotVerified(string reason)
    {
        const string password = "s3cret-unverified-password";
        var service = new StubPasswordScreeningService(PasswordScreeningResult.NotVerified(reason));
        var logger = new RecordingLogger<PasswordScreeningValidator<TestUser>>();
        var validator = new PasswordScreeningValidator<TestUser>(service, logger: logger);

        IdentityResult result = await validator.ValidateAsync(null!, new TestUser(), password);

        Assert.True(result.Succeeded);
        LogEntry entry = Assert.Single(logger.Entries);
        Assert.Equal(LogLevel.Warning, entry.Level);
        Assert.Equal(3006, entry.EventId.Id);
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
    public async Task ValidateAsync_RejectsOverlongPasswordWithoutLogger_WhenLoggerIsOmitted()
    {
        string password = new('a', PasswordScreeningContext.MaxPasswordLength + 1);
        var service = new StubPasswordScreeningService(PasswordScreeningResult.NotBreached);
        var validator = new PasswordScreeningValidator<TestUser>(service);

        IdentityResult result = await validator.ValidateAsync(null!, new TestUser(), password);

        Assert.False(result.Succeeded);
        Assert.Equal("PasswordTooLong", Assert.Single(result.Errors).Code);
        Assert.Equal(0, service.CallCount);
    }

    [Fact]
    public async Task ValidateAsync_AllowsNotVerifiedPasswordWithoutLogger_WhenLoggerIsOmitted()
    {
        var service = new StubPasswordScreeningService(
            PasswordScreeningResult.NotVerified(PasswordScreeningFailureReasons.Unavailable));
        var validator = new PasswordScreeningValidator<TestUser>(service);

        IdentityResult result = await validator.ValidateAsync(null!, new TestUser(), "password");

        Assert.True(result.Succeeded);
        Assert.Equal(1, service.CallCount);
    }

    [Theory]
    [InlineData(PasswordScreeningFailureReasons.Timeout)]
    [InlineData(PasswordScreeningFailureReasons.Unavailable)]
    [InlineData(PasswordScreeningFailureReasons.InvalidResponse)]
    [InlineData(PasswordScreeningFailureReasons.RateLimited)]
    public async Task ValidateAsync_RejectsPasswordAndLogsWarning_WhenNotVerifiedAndConfiguredFailClosed(string reason)
    {
        const string password = "s3cret-unverified-password";
        var service = new StubPasswordScreeningService(PasswordScreeningResult.NotVerified(reason));
        var options = Options.Create(new PasswordScreeningValidatorOptions
        {
            NotVerifiedBehavior = PasswordScreeningNotVerifiedBehavior.Reject
        });
        var logger = new RecordingLogger<PasswordScreeningValidator<TestUser>>();
        var validator = new PasswordScreeningValidator<TestUser>(service, options, logger);

        IdentityResult result = await validator.ValidateAsync(null!, new TestUser(), password);

        Assert.False(result.Succeeded);
        IdentityError error = Assert.Single(result.Errors);
        Assert.Equal("PasswordScreeningUnavailable", error.Code);
        Assert.Equal(
            "The password could not be screened because the screening service is unavailable.",
            error.Description);

        LogEntry entry = Assert.Single(logger.Entries);
        Assert.Equal(LogLevel.Warning, entry.Level);
        Assert.Equal(3004, entry.EventId.Id);
        Assert.Contains(reason, entry.Message);
        Assert.Contains("fail-closed", entry.Message);
        Assert.Null(entry.Exception);
        Assert.DoesNotContain(password, entry.Message);
    }

    [Fact]
    public async Task ValidateAsync_RejectsPasswordWithoutLogging_WhenNotVerifiedFailClosedAndLoggerFiltersWarnings()
    {
        var service = new StubPasswordScreeningService(
            PasswordScreeningResult.NotVerified(PasswordScreeningFailureReasons.Unavailable));
        var options = Options.Create(new PasswordScreeningValidatorOptions
        {
            NotVerifiedBehavior = PasswordScreeningNotVerifiedBehavior.Reject
        });
        var logger = new RecordingLogger<PasswordScreeningValidator<TestUser>>(LogLevel.Error);
        var validator = new PasswordScreeningValidator<TestUser>(service, options, logger);

        IdentityResult result = await validator.ValidateAsync(null!, new TestUser(), "password");

        Assert.False(result.Succeeded);
        Assert.Empty(logger.Entries);
    }

    [Theory]
    [InlineData(-1)]
    [InlineData(3)]
    [InlineData(999)]
    public void Constructor_ThrowsArgumentOutOfRangeException_WhenNotVerifiedBehaviorIsUndefined(int behavior)
    {
        var service = new StubPasswordScreeningService(PasswordScreeningResult.NotBreached);
        var options = Options.Create(new PasswordScreeningValidatorOptions
        {
            NotVerifiedBehavior = (PasswordScreeningNotVerifiedBehavior)behavior
        });

        var exception = Assert.Throws<ArgumentOutOfRangeException>(
            () => new PasswordScreeningValidator<TestUser>(service, options));

        Assert.Equal("NotVerifiedBehavior", exception.ParamName);
    }

    [Fact]
    public void Constructor_ThrowsInvalidOperationException_WhenRequireChangeIsConfiguredWithoutUserState()
    {
        var service = new StubPasswordScreeningService(PasswordScreeningResult.NotBreached);
        var options = Options.Create(new PasswordScreeningValidatorOptions
        {
            NotVerifiedBehavior = PasswordScreeningNotVerifiedBehavior.AllowAndRequireChange
        });

        var exception = Assert.Throws<InvalidOperationException>(() =>
            new PasswordScreeningValidator<TestUser>(service, options));

        Assert.Contains("IPasswordScreeningUserState", exception.Message);
        Assert.Contains("AllowAndRequireChange", exception.Message);
    }

    [Fact]
    public async Task ValidateAsync_WorksForUserWithoutInterface_WhenAllowPolicy()
    {
        var service = new StubPasswordScreeningService(
            PasswordScreeningResult.NotVerified(PasswordScreeningFailureReasons.Unavailable));
        var validator = new PasswordScreeningValidator<PlainUser>(service);

        IdentityResult result = await validator.ValidateAsync(null!, new PlainUser(), "password");

        Assert.True(result.Succeeded);
    }

    [Fact]
    public async Task ValidateAsync_UsesCustomUserStateAdapter_ForUserWithoutInterface()
    {
        var service = new StubPasswordScreeningService(
            PasswordScreeningResult.NotVerified(PasswordScreeningFailureReasons.Unavailable));
        var options = Options.Create(new PasswordScreeningValidatorOptions
        {
            NotVerifiedBehavior = PasswordScreeningNotVerifiedBehavior.AllowAndRequireChange
        });
        var userState = new PlainUserState();
        var user = new PlainUser();
        var validator = new PasswordScreeningValidator<PlainUser>(
            service,
            options,
            userState: userState);

        IdentityResult result = await validator.ValidateAsync(null!, user, "password");

        Assert.True(result.Succeeded);
        Assert.True(userState.ChangeRequired);
        Assert.Same(user, userState.LastUser);
    }

    [Fact]
    public async Task ValidateAsync_ClearsChangeRequiredThroughCustomUserStateAdapter_WhenNotBreachedAndConfiguredRequireChange()
    {
        const string password = "s3cret-unverified-password";
        var service = new StubPasswordScreeningService(PasswordScreeningResult.NotBreached);
        var options = Options.Create(new PasswordScreeningValidatorOptions
        {
            NotVerifiedBehavior = PasswordScreeningNotVerifiedBehavior.AllowAndRequireChange
        });
        var userState = new PlainUserState(changeRequired: true);
        var user = new PlainUser();
        var validator = new PasswordScreeningValidator<PlainUser>(
            service,
            options,
            userState: userState);

        IdentityResult result = await validator.ValidateAsync(null!, user, password);

        Assert.True(result.Succeeded);
        Assert.False(userState.ChangeRequired);
        Assert.Same(user, userState.LastUser);
    }

    [Theory]
    [InlineData(PasswordScreeningFailureReasons.Timeout)]
    [InlineData(PasswordScreeningFailureReasons.Unavailable)]
    [InlineData(PasswordScreeningFailureReasons.InvalidResponse)]
    [InlineData(PasswordScreeningFailureReasons.RateLimited)]
    public async Task ValidateAsync_AllowsPasswordMarksChangeRequiredAndLogsWarning_WhenNotVerifiedAndConfiguredRequireChange(
        string reason)
    {
        const string password = "s3cret-unverified-password";
        var service = new StubPasswordScreeningService(PasswordScreeningResult.NotVerified(reason));
        var options = Options.Create(new PasswordScreeningValidatorOptions
        {
            NotVerifiedBehavior = PasswordScreeningNotVerifiedBehavior.AllowAndRequireChange
        });
        var logger = new RecordingLogger<PasswordScreeningValidator<TestUser>>();
        var user = new TestUser();
        var validator = new PasswordScreeningValidator<TestUser>(
            service,
            options,
            logger,
            new TestUserState());

        IdentityResult result = await validator.ValidateAsync(null!, user, password);

        Assert.True(result.Succeeded);
        Assert.True(user.MustChangePassword);

        LogEntry entry = Assert.Single(logger.Entries);
        Assert.Equal(LogLevel.Warning, entry.Level);
        Assert.Equal(3005, entry.EventId.Id);
        Assert.Contains(reason, entry.Message);
        Assert.Contains("requiring a password change", entry.Message);
        Assert.Null(entry.Exception);
        Assert.DoesNotContain(password, entry.Message);
    }

    [Fact]
    public async Task ValidateAsync_ClearsMustChangePassword_WhenNotBreachedAndConfiguredRequireChange()
    {
        var service = new StubPasswordScreeningService(PasswordScreeningResult.NotBreached);
        var options = Options.Create(new PasswordScreeningValidatorOptions
        {
            NotVerifiedBehavior = PasswordScreeningNotVerifiedBehavior.AllowAndRequireChange
        });
        var logger = new RecordingLogger<PasswordScreeningValidator<TestUser>>();
        var user = new TestUser { MustChangePassword = true };
        var validator = new PasswordScreeningValidator<TestUser>(
            service,
            options,
            logger,
            new TestUserState());

        IdentityResult result = await validator.ValidateAsync(null!, user, "new-password");

        Assert.True(result.Succeeded);
        Assert.False(user.MustChangePassword);
        Assert.Empty(logger.Entries);
    }

    [Fact]
    public async Task ValidateAsync_DoesNotClearMustChangePassword_WhenBreachedAndConfiguredRequireChange()
    {
        var service = new StubPasswordScreeningService(PasswordScreeningResult.Breached(5));
        var options = Options.Create(new PasswordScreeningValidatorOptions
        {
            NotVerifiedBehavior = PasswordScreeningNotVerifiedBehavior.AllowAndRequireChange
        });
        var logger = new RecordingLogger<PasswordScreeningValidator<TestUser>>();
        var user = new TestUser { MustChangePassword = true };
        var validator = new PasswordScreeningValidator<TestUser>(
            service,
            options,
            logger,
            new TestUserState());

        IdentityResult result = await validator.ValidateAsync(null!, user, "password");

        Assert.False(result.Succeeded);
        Assert.True(user.MustChangePassword);
    }

    [Fact]
    public async Task ValidateAsync_DoesNotModifyMustChangePassword_WhenAllowPolicyAndNotVerified()
    {
        var service = new StubPasswordScreeningService(
            PasswordScreeningResult.NotVerified(PasswordScreeningFailureReasons.Unavailable));
        var logger = new RecordingLogger<PasswordScreeningValidator<TestUser>>();
        var user = new TestUser { MustChangePassword = true };
        var validator = new PasswordScreeningValidator<TestUser>(service, logger: logger);

        IdentityResult result = await validator.ValidateAsync(null!, user, "password");

        Assert.True(result.Succeeded);
        Assert.True(user.MustChangePassword);
    }

    [Fact]
    public async Task ValidateAsync_TreatsNoDecisionAsNotVerified_WhenConfiguredRequireChange()
    {
        var service = new StubPasswordScreeningService(PasswordScreeningResult.NoDecision);
        var options = Options.Create(new PasswordScreeningValidatorOptions
        {
            NotVerifiedBehavior = PasswordScreeningNotVerifiedBehavior.AllowAndRequireChange
        });
        var logger = new RecordingLogger<PasswordScreeningValidator<TestUser>>();
        var user = new TestUser();
        var validator = new PasswordScreeningValidator<TestUser>(
            service,
            options,
            logger,
            new TestUserState());

        IdentityResult result = await validator.ValidateAsync(null!, user, "password");

        Assert.True(result.Succeeded);
        Assert.True(user.MustChangePassword);
        Assert.Contains(
            logger.Entries,
            entry => entry.Level == LogLevel.Warning
                && entry.EventId.Id == 3003
                && entry.Message.Contains("NoDecision", StringComparison.Ordinal));
        Assert.Contains(
            logger.Entries,
            entry => entry.Level == LogLevel.Warning
                && entry.EventId.Id == 3005
                && entry.Message.Contains("requiring a password change", StringComparison.Ordinal));
    }

    [Fact]
    public async Task ValidateAsync_RejectsPassword_WhenNoDecisionAndConfiguredFailClosed()
    {
        var service = new StubPasswordScreeningService(PasswordScreeningResult.NoDecision);
        var options = Options.Create(new PasswordScreeningValidatorOptions
        {
            NotVerifiedBehavior = PasswordScreeningNotVerifiedBehavior.Reject
        });
        var validator = new PasswordScreeningValidator<TestUser>(service, options);

        IdentityResult result = await validator.ValidateAsync(null!, new TestUser(), "password");

        Assert.False(result.Succeeded);
        IdentityError error = Assert.Single(result.Errors);
        Assert.Equal("PasswordScreeningUnavailable", error.Code);
    }

    [Fact]
    public async Task ValidateAsync_SuppressesInformationLog_WhenLoggerMinimumLevelIsWarning()
    {
        var service = new StubPasswordScreeningService(PasswordScreeningResult.Breached(1));
        var logger = new RecordingLogger<PasswordScreeningValidator<TestUser>>(LogLevel.Warning);
        var validator = new PasswordScreeningValidator<TestUser>(service, logger: logger);

        IdentityResult result = await validator.ValidateAsync(null!, new TestUser(), "password");

        Assert.False(result.Succeeded);
        Assert.Empty(logger.Entries);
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

    private sealed class PlainUser;

    private sealed class PlainUserState(bool changeRequired = false) : IPasswordScreeningUserState<PlainUser>
    {
        public bool ChangeRequired { get; private set; } = changeRequired;

        public PlainUser? LastUser { get; private set; }

        public void SetChangeRequired(PlainUser user, bool required)
        {
            LastUser = user;
            ChangeRequired = required;
        }
    }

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
