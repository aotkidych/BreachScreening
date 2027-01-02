using BreachScreening.Password;
using Microsoft.Extensions.Logging;

namespace BreachScreening.Password.AspNetCore.Identity.Internal;

internal static partial class PasswordScreeningValidatorLog
{
    [LoggerMessage(
        EventId = 3001,
        Level = LogLevel.Debug,
        Message = "Password screening was skipped because the password exceeded {MaxPasswordLength} characters.")]
    internal static partial void PasswordTooLong(this ILogger logger, int maxPasswordLength);

    [LoggerMessage(
        EventId = 3002,
        Level = LogLevel.Information,
        Message = "Password was rejected because it appeared in a known data breach.")]
    internal static partial void PasswordBreached(this ILogger logger);

    [LoggerMessage(
        EventId = 3003,
        Level = LogLevel.Warning,
        Message = "Password screening returned unsupported status {Status}; treating it as not verified.")]
    internal static partial void UnsupportedStatus(this ILogger logger, PasswordScreeningStatus status);

    [LoggerMessage(
        EventId = 3004,
        Level = LogLevel.Warning,
        Message = "Password screening was not verified ({FailureReason}); rejecting password because the validator is fail-closed.")]
    internal static partial void NotVerifiedRejected(this ILogger logger, string failureReason);

    [LoggerMessage(
        EventId = 3005,
        Level = LogLevel.Warning,
        Message = "Password screening was not verified ({FailureReason}); allowing password now and requiring a password change.")]
    internal static partial void NotVerifiedAllowAndRequireChange(
        this ILogger logger,
        string failureReason);

    [LoggerMessage(
        EventId = 3006,
        Level = LogLevel.Warning,
        Message = "Password screening was not verified ({FailureReason}); allowing password because the validator is fail-open.")]
    internal static partial void NotVerifiedFailOpen(this ILogger logger, string failureReason);
}
