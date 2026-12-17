using System.Security.Cryptography;
using System.Text;
using Org.BouncyCastle.Crypto.Digests;

namespace BreachScreening.Password.Hibp.Internal.PasswordHashing;

internal sealed class NtlmPasswordHasher : IHibpPasswordHasher
{
    public const int HashHexLength = 32;
    private const int HashSizeInBytes = 16;

    public string ComputeHashHex(string password)
    {
        ArgumentNullException.ThrowIfNull(password);

        byte[] buffer = Encoding.Unicode.GetBytes(password);
        Span<byte> hash = stackalloc byte[HashSizeInBytes];
        try
        {
            var digest = new MD4Digest();
            digest.BlockUpdate(buffer);
            digest.DoFinal(hash);

            return Convert.ToHexString(hash);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(hash);
            CryptographicOperations.ZeroMemory(buffer);
        }
    }
}
