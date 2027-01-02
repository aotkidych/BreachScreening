namespace BreachScreening.Password.AspNetCore.Identity;

/// <summary>
/// Marks or clears the "password change required" state for an Identity user.
/// Register an implementation to use <see cref="PasswordScreeningNotVerifiedBehavior.AllowAndRequireChange"/>.
/// </summary>
/// <typeparam name="TUser">The Identity user type.</typeparam>
public interface IPasswordScreeningUserState<TUser>
    where TUser : class
{
    /// <summary>
    /// Sets or clears whether <paramref name="user"/> must change their password.
    /// Called during password validation, before the user is persisted by Identity.
    /// </summary>
    void SetChangeRequired(TUser user, bool required);
}
