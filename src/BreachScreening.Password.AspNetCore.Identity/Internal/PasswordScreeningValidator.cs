using BreachScreening.Password;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace BreachScreening.Password.AspNetCore.Identity.Internal;

internal sealed class PasswordScreeningValidator<TUser> : IPasswordValidator<TUser>
    where TUser : class
{
    private readonly IPasswordScreeningService _screeningService;
    private readonly PasswordScreeningValidatorOptions _options;
    private readonly ILogger<PasswordScreeningValidator<TUser>> _logger;
    private readonly IPasswordScreeningUserState<TUser>? _userState;

    public PasswordScreeningValidator(
        IPasswordScreeningService screeningService,
        IOptions<PasswordScreeningValidatorOptions>? options = null,
        ILogger<PasswordScreeningValidator<TUser>>? logger = null,
        IPasswordScreeningUserState<TUser>? userState = null)
    {
        ArgumentNullException.ThrowIfNull(screeningService);
        _screeningService = screeningService;
        _options = options?.Value ?? new PasswordScreeningValidatorOptions();
        PasswordScreeningValidatorOptionsValidator.Validate(_options);
        _logger = logger ?? NullLogger<PasswordScreeningValidator<TUser>>.Instance;
        _userState = userState;

        if (_options.NotVerifiedBehavior == PasswordScreeningNotVerifiedBehavior.AllowAndRequireChange
            && _userState is null)
        {
            throw new InvalidOperationException(
                $"Register an {typeof(IPasswordScreeningUserState<TUser>).Name} implementation when " +
                $"{nameof(PasswordScreeningValidatorOptions.NotVerifiedBehavior)} is " +
                $"{nameof(PasswordScreeningNotVerifiedBehavior.AllowAndRequireChange)}.");
        }
    }

    public async Task<IdentityResult> ValidateAsync(
        UserManager<TUser> manager,
        TUser user,
        string? password)
    {
        if (string.IsNullOrEmpty(password))
        {
            return IdentityResult.Success;
        }

        // Pre-check so over-long input returns an IdentityResult instead of throwing from
        // the PasswordScreeningContext constructor.
        if (password.Length > PasswordScreeningContext.MaxPasswordLength)
        {
            _logger.LogWarning(
                "Password screening was skipped because the password exceeded {MaxPasswordLength} characters.",
                PasswordScreeningContext.MaxPasswordLength);

            return IdentityResult.Failed(new IdentityError
            {
                Code = "PasswordTooLong",
                Description = $"Passwords must not exceed {PasswordScreeningContext.MaxPasswordLength} characters."
            });
        }

        PasswordScreeningResult result = await _screeningService
            .ScreenAsync(new PasswordScreeningContext(password))
            .ConfigureAwait(false);
        switch (result.Status)
        {
            case PasswordScreeningStatus.NotBreached:
                if (_options.NotVerifiedBehavior == PasswordScreeningNotVerifiedBehavior.AllowAndRequireChange)
                {
                    _userState!.SetChangeRequired(user, required: false);
                }

                return IdentityResult.Success;

            case PasswordScreeningStatus.Breached:
                _logger.LogInformation(
                    "Password was rejected because it appeared in a known data breach.");

                return IdentityResult.Failed(new IdentityError
                {
                    Code = "PasswordBreached",
                    Description = "This password has appeared in a known data breach."
                });

            case PasswordScreeningStatus.NotVerified:
                return ApplyNotVerifiedPolicy(user, result.FailureReason);

            case PasswordScreeningStatus.NoDecision:
            default:
                // IPasswordScreeningService must not return NoDecision or undefined statuses.
                _logger.LogWarning(
                    "Password screening returned unsupported status {Status}; treating it as not verified.",
                    result.Status);
                return ApplyNotVerifiedPolicy(user, result.FailureReason);
        }
    }

    private IdentityResult ApplyNotVerifiedPolicy(TUser user, string? failureReason)
    {
        switch (_options.NotVerifiedBehavior)
        {
            case PasswordScreeningNotVerifiedBehavior.Reject:
                _logger.LogWarning(
                    "Password screening was not verified ({FailureReason}); rejecting password because the validator is fail-closed.",
                    failureReason ?? "unknown");

                return IdentityResult.Failed(new IdentityError
                {
                    Code = "PasswordScreeningUnavailable",
                    Description = "The password could not be screened because the screening service is unavailable."
                });

            case PasswordScreeningNotVerifiedBehavior.AllowAndRequireChange:
                _userState!.SetChangeRequired(user, required: true);
                _logger.LogWarning(
                    "Password screening was not verified ({FailureReason}); allowing password now and requiring a password change.",
                    failureReason ?? "unknown");

                return IdentityResult.Success;

            default:
                // NotVerified is treated as fail-open by default; availability policy belongs to the host.
                _logger.LogWarning(
                    "Password screening was not verified ({FailureReason}); allowing password because the validator is fail-open.",
                    failureReason ?? "unknown");

                return IdentityResult.Success;
        }
    }
}
