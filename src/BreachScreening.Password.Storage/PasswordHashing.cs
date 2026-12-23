namespace BreachScreening.Password.Storage;

/// <summary>
/// Password hashing helpers shared by storage data sources and the screening provider.
/// Delegates raw hashing to <see cref="PasswordHashUtility"/>.
/// </summary>
public static class PasswordHashing
{
    /// <summary>
    /// Gets the digest size in bytes for the specified algorithm.
    /// </summary>
    /// <param name="algorithm">The password hash algorithm.</param>
    /// <returns>The digest size in bytes.</returns>
    /// <exception cref="ArgumentOutOfRangeException">Thrown for an unsupported algorithm.</exception>
    public static int GetHashSizeInBytes(PasswordHashAlgorithm algorithm) =>
        algorithm switch
        {
            PasswordHashAlgorithm.Sha256 => PasswordHashUtility.Sha256HashSizeInBytes,
            PasswordHashAlgorithm.Sha1 => PasswordHashUtility.Sha1HashSizeInBytes,
            _ => throw new ArgumentOutOfRangeException(
                nameof(algorithm),
                algorithm,
                "Unsupported password hash algorithm.")
        };

    /// <summary>
    /// Computes the password hash using the selected algorithm.
    /// </summary>
    /// <param name="password">The plaintext password to hash.</param>
    /// <param name="algorithm">The hash algorithm to use.</param>
    /// <returns>The password hash bytes.</returns>
    public static byte[] Compute(string password, PasswordHashAlgorithm algorithm) =>
        algorithm switch
        {
            PasswordHashAlgorithm.Sha256 => PasswordHashUtility.ComputeSha256(password),
            PasswordHashAlgorithm.Sha1 => PasswordHashUtility.ComputeSha1(password),
            _ => throw new ArgumentOutOfRangeException(
                nameof(algorithm),
                algorithm,
                "Unsupported password hash algorithm.")
        };
}
