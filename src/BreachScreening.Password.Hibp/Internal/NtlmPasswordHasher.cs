using System.Security.Cryptography;
using System.Text;

namespace BreachScreening.Password.Hibp.Internal;

internal sealed class NtlmPasswordHasher : IPasswordHasher
{
    public const int HashHexLength = 32;

    public string Hash(string password)
    {
        ArgumentNullException.ThrowIfNull(password);

        byte[] buffer = Encoding.Unicode.GetBytes(password);
        try
        {
            Span<byte> hash = stackalloc byte[Md4.HashSizeInBytes];
            Md4.Hash(buffer, hash);

            return Convert.ToHexString(hash);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer);
        }
    }
}
