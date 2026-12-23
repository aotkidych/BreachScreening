using System.Security.Cryptography;

namespace BreachScreening.Password.Hibp.Internal.PasswordHashing;

internal sealed class Sha1PasswordHasher : IHibpPasswordHasher
{
    public const int HashHexLength = 40;

    public string ComputeHashHex(string password)
    {
        byte[] hash = PasswordHashUtility.ComputeSha1(password);
        try
        {
            return Convert.ToHexString(hash);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(hash);
        }
    }
}
