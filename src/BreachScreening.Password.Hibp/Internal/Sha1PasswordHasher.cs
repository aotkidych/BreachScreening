using System.Security.Cryptography;
using System.Text;

namespace BreachScreening.Password.Hibp.Internal;

internal sealed class Sha1PasswordHasher : IPasswordHasher
{
    public const int HashHexLength = 40;

    public string Hash(string password)
    {
        ArgumentNullException.ThrowIfNull(password);

        byte[] buffer = Encoding.UTF8.GetBytes(password);
        try
        {
            Span<byte> hash = stackalloc byte[SHA1.HashSizeInBytes];
            SHA1.HashData(buffer, hash);

            return Convert.ToHexString(hash);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer);
        }
    }
}
