using System.Security.Cryptography;
using System.Text;

namespace BreachScreening.Password.Hibp.Internal.PasswordHashing;

internal sealed class Sha1PasswordHasher : IHibpPasswordHasher
{
    public const int HashHexLength = 40;

    private static readonly int MaxPasswordByteCount =
        Encoding.UTF8.GetMaxByteCount(PasswordScreeningContext.MaxPasswordLength);

    public string ComputeHashHex(string password)
    {
        ArgumentNullException.ThrowIfNull(password);
        if (password.Length > PasswordScreeningContext.MaxPasswordLength)
        {
            throw new ArgumentOutOfRangeException(
                nameof(password),
                $"Password must not exceed {PasswordScreeningContext.MaxPasswordLength} characters.");
        }

        Span<byte> buffer = stackalloc byte[MaxPasswordByteCount];
        Span<byte> hash = stackalloc byte[SHA1.HashSizeInBytes];
        try
        {
            int byteCount = Encoding.UTF8.GetBytes(password.AsSpan(), buffer);
            SHA1.HashData(buffer[..byteCount], hash);

            return Convert.ToHexString(hash);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(hash);
            CryptographicOperations.ZeroMemory(buffer);
        }
    }
}
