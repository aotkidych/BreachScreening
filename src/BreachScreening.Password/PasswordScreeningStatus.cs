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
    Breached = 2
}
