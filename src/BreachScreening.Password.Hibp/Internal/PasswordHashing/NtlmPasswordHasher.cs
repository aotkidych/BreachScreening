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

        var digest = new MD4Digest();
        byte[] buffer = Encoding.Unicode.GetBytes(password);
        Span<byte> hash = stackalloc byte[HashSizeInBytes];
        try
        {
            digest.BlockUpdate(buffer);
            digest.DoFinal(hash);

            // Managed strings (the password and the returned hex hash) cannot be reliably
            // zeroed; only the byte buffers and digest state are cleared.
            return Convert.ToHexString(hash);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(hash);
            CryptographicOperations.ZeroMemory(buffer);
            digest.Reset();
        }
    }
}
