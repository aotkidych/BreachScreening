using System.Security.Cryptography;
using System.Text;

namespace BreachScreening.Password.Blacklist.Internal;

internal sealed class BlacklistPasswordScreeningProvider : IPasswordScreeningProvider
{
    private const int BlacklistOccurrences = 1;

    private static readonly byte[] DefaultHmacKey =
        Encoding.UTF8.GetBytes("BreachScreening.Password.Blacklist.DefaultHmacKey.v1");

    private static readonly HashSet<string> Hashes = new(
        EmbeddedCommonPasswordHashes.HmacSha256Hex,
        StringComparer.Ordinal);

    private static readonly PasswordScreeningResult BlacklistedResult =
        PasswordScreeningResult.Breached(BlacklistOccurrences);

    public Task<PasswordScreeningResult> ScreenAsync(
        PasswordScreeningContext context,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(context);
        cancellationToken.ThrowIfCancellationRequested();

        byte[] hash = ComputeHash(context.Password);
        try
        {
            PasswordScreeningResult result = Hashes.Contains(Convert.ToHexString(hash))
                ? BlacklistedResult
                : PasswordScreeningResult.NoDecision;
            return Task.FromResult(result);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(hash);
        }
    }

    private static byte[] ComputeHash(string password)
    {
        byte[] passwordBytes = Encoding.UTF8.GetBytes(password);
        try
        {
            return HMACSHA256.HashData(DefaultHmacKey, passwordBytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(passwordBytes);
        }
    }
}
