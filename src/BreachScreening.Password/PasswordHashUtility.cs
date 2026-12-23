using System.Security.Cryptography;
using System.Text;

namespace BreachScreening.Password;

/// <summary>
/// Shared low-level password hashing helpers used by screening providers.
/// </summary>
/// <remarks>
/// SHA-1 is retained for compatibility with legacy formats and HIBP k-anonymity;
/// prefer SHA-256 for new storage. Callers should zero returned hash arrays after use
/// if the hash is sensitive.
/// </remarks>
public static class PasswordHashUtility
{
    /// <summary>
    /// Length in bytes of a SHA-1 password hash.
    /// </summary>
    public const int Sha1HashSizeInBytes = 20;

    /// <summary>
    /// Length in bytes of a SHA-256 password hash.
    /// </summary>
    public const int Sha256HashSizeInBytes = 32;

    /// <summary>
    /// Computes the SHA-1 hash of the UTF-8 encoded password.
    /// </summary>
    /// <param name="password">The plaintext password to hash.</param>
    /// <returns>A 20-byte SHA-1 hash.</returns>
    public static byte[] ComputeSha1(string password)
    {
        ArgumentNullException.ThrowIfNull(password);

        byte[] passwordBytes = Encoding.UTF8.GetBytes(password);
        try
        {
            return SHA1.HashData(passwordBytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(passwordBytes);
        }
    }

    /// <summary>
    /// Computes the SHA-256 hash of the UTF-8 encoded password.
    /// </summary>
    /// <param name="password">The plaintext password to hash.</param>
    /// <returns>A 32-byte SHA-256 hash.</returns>
    public static byte[] ComputeSha256(string password)
    {
        ArgumentNullException.ThrowIfNull(password);

        byte[] passwordBytes = Encoding.UTF8.GetBytes(password);
        try
        {
            return SHA256.HashData(passwordBytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(passwordBytes);
        }
    }
}
