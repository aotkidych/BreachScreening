using BreachScreening.Password;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace BreachScreening.Password.AspNetCore.Identity.Internal;

internal sealed class PasswordScreeningValidator<TUser> : IPasswordValidator<TUser>
    where TUser : class
{
    private readonly IPasswordScreeningService _screeningService;
    private readonly ILogger<PasswordScreeningValidator<TUser>> _logger;

    public PasswordScreeningValidator(
        IPasswordScreeningService screeningService,
        ILogger<PasswordScreeningValidator<TUser>>? logger = null)
    {
        ArgumentNullException.ThrowIfNull(screeningService);
        _screeningService = screeningService;
        _logger = logger ?? NullLogger<PasswordScreeningValidator<TUser>>.Instance;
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

        var result = await _screeningService
            .ScreenAsync(new PasswordScreeningContext(password))
            .ConfigureAwait(false);

        if (result.Status == PasswordScreeningStatus.NotVerified)
        {
            // NotVerified is treated as fail-open; availability policy belongs to the host.
            _logger.LogWarning(
                "Password screening was not verified ({FailureReason}); allowing password because the validator is fail-open.",
                result.FailureReason ?? "unknown");

            return IdentityResult.Success;
        }

        if (!result.IsBreached)
        {
            return IdentityResult.Success;
        }

        _logger.LogInformation(
            "Password was rejected because it appeared in a known data breach.");

        return IdentityResult.Failed(new IdentityError
        {
            Code = "PasswordBreached",
            Description = "This password has appeared in a known data breach."
        });
    }
}
