using System.Security.Cryptography;
using System.Text;

namespace BreachScreening.Password.Hibp.Internal.PasswordHashing;

internal sealed class NtlmPasswordHasher : IHibpPasswordHasher
{
    public const int HashHexLength = 32;

    public string ComputeHashHex(string password)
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
