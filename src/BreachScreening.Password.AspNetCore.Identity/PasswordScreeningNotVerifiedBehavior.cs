namespace BreachScreening.Password.AspNetCore.Identity;

/// <summary>
/// Policy used when password screening could not be verified.
/// </summary>
public enum PasswordScreeningNotVerifiedBehavior
{
    /// <summary>
    /// Allow the password when screening could not be verified (fail-open).
    /// </summary>
    Allow = 0,

    /// <summary>
    /// Reject the password when screening could not be verified (fail-closed).
    /// </summary>
    Reject = 1,

    /// <summary>
    /// Allow the password now, mark the user as requiring a password change through
    /// <see cref="IPasswordScreeningUserState{TUser}"/>, and clear the mark once a later
    /// screening is verified. The host is responsible for enforcing the change-password requirement.
    /// </summary>
    AllowAndRequireChange = 2
}
