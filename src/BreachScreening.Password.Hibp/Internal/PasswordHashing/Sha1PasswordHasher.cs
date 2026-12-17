using System.Security.Cryptography;
using System.Text;

namespace BreachScreening.Password.Hibp.Internal.PasswordHashing;

internal sealed class Sha1PasswordHasher : IHibpPasswordHasher
{
    public const int HashHexLength = 40;

    public string ComputeHashHex(string password)
    {
        ArgumentNullException.ThrowIfNull(password);

        byte[] buffer = Encoding.UTF8.GetBytes(password);
        Span<byte> hash = stackalloc byte[SHA1.HashSizeInBytes];
        try
        {
            SHA1.HashData(buffer, hash);

            return Convert.ToHexString(hash);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(hash);
            CryptographicOperations.ZeroMemory(buffer);
        }
    }
}
