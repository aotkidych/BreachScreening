namespace BreachScreening.Password;

public enum PasswordScreeningStatus
{
    /// <summary>
    /// The password could not be screened (for example the remote service was unavailable
    /// or screening was skipped). Callers decide whether to allow, reject, or log.
    /// </summary>
    NotVerified = 0,

    /// <summary>
    /// Screening completed and the password was not found in any known breach.
    /// </summary>
    NotBreached = 1,

    /// <summary>
    /// Screening completed and the password was found in one or more known breaches.
    /// </summary>
    Breached = 2,

    /// <summary>
    /// The provider made no decision for this password (for example, a deny-list provider
    /// found no match). Composite screening continues to later providers. This status is not
    /// a failure and must not be returned by the final <see cref="IPasswordScreeningService"/>.
    /// </summary>
    NoDecision = 3
}
