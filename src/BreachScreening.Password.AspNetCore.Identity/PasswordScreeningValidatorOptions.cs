namespace BreachScreening.Password.AspNetCore.Identity;

public sealed class PasswordScreeningValidatorOptions
{
    /// <summary>
    /// Behavior when password screening could not be verified (for example, HIBP is unavailable).
    /// Defaults to <see cref="PasswordScreeningNotVerifiedBehavior.Allow"/>.
    /// </summary>
    public PasswordScreeningNotVerifiedBehavior NotVerifiedBehavior { get; set; } =
        PasswordScreeningNotVerifiedBehavior.Allow;
}
