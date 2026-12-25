namespace BreachScreening.Password.Blacklist;

/// <summary>
/// Options for the local common-password blacklist provider.
/// </summary>
public sealed class BlacklistPasswordScreeningOptions
{
    /// <summary>
    /// Maximum number of additional passwords accepted in <see cref="AdditionalPasswords"/>.
    /// </summary>
    public const int MaxAdditionalPasswords = 1_000_000;

    /// <summary>
    /// Additional plaintext passwords to block in addition to the embedded common-password list.
    /// Defaults to an empty sequence. Each entry must be non-null and at most
    /// <see cref="PasswordScreeningContext.MaxPasswordLength"/> characters; empty entries are ignored.
    /// At most <see cref="MaxAdditionalPasswords"/> entries may be supplied. Only hashes are retained
    /// by the provider.
    /// </summary>
    public ICollection<string> AdditionalPasswords { get; set; } = Array.Empty<string>();
}
