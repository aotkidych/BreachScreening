namespace BreachScreening.Password.Storage;

/// <summary>
/// Hash algorithm used to produce and look up password hashes in storage.
/// </summary>
public enum PasswordHashAlgorithm
{
    /// <summary>
    /// SHA-256 (32-byte digest). Recommended default.
    /// </summary>
    Sha256 = 0,

    /// <summary>
    /// SHA-1 (20-byte digest). Supported for compatibility with existing data sources;
    /// prefer <see cref="Sha256"/> for new storage.
    /// </summary>
    Sha1 = 1
}
