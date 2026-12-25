namespace BreachScreening.Password;

public sealed class PasswordScreeningResult
{
    private PasswordScreeningResult(
        PasswordScreeningStatus status,
        int occurrences,
        string? failureReason)
    {
        Status = status;
        Occurrences = occurrences;
        FailureReason = failureReason;
    }

    public PasswordScreeningStatus Status { get; }

    /// <summary>
    /// Number of times the password appeared in known breaches.
    /// <c>0</c> when <see cref="Status"/> is not <see cref="PasswordScreeningStatus.Breached"/>.
    /// </summary>
    public int Occurrences { get; }

    /// <summary>
    /// Why screening could not be completed, or <c>null</c> when screening completed.
    /// Set when <see cref="Status"/> is <see cref="PasswordScreeningStatus.NotVerified"/>.
    /// </summary>
    public string? FailureReason { get; }

    public bool IsBreached => Status == PasswordScreeningStatus.Breached;

    public static PasswordScreeningResult NotBreached { get; } =
        new(PasswordScreeningStatus.NotBreached, 0, failureReason: null);

    /// <summary>
    /// Result returned by a provider that has no decision for the password (for example,
    /// a deny-list provider found no match). Composite screening continues to later providers.
    /// </summary>
    public static PasswordScreeningResult NoDecision { get; } =
        new(PasswordScreeningStatus.NoDecision, 0, failureReason: null);

    public static PasswordScreeningResult NotVerified(string failureReason)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(failureReason);

        return new PasswordScreeningResult(PasswordScreeningStatus.NotVerified, 0, failureReason);
    }

    public static PasswordScreeningResult Breached(int occurrences)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(occurrences);
        return new PasswordScreeningResult(
            PasswordScreeningStatus.Breached,
            occurrences,
            failureReason: null);
    }
}
