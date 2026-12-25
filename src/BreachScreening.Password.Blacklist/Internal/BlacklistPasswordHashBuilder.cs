using System.Security.Cryptography;
using System.Text;

namespace BreachScreening.Password.Blacklist.Internal;

internal static class BlacklistPasswordHashBuilder
{
    private static readonly byte[] DefaultHmacKey =
        Encoding.UTF8.GetBytes("BreachScreening.Password.Blacklist.DefaultHmacKey.v1");

    private static readonly HashSet<string> EmbeddedHashes = new(
        EmbeddedCommonPasswordHashes.HmacSha256Hex,
        StringComparer.Ordinal);

    public static HashSet<string> Create(string[] passwords)
    {
        if (passwords.Length == 0)
        {
            return EmbeddedHashes;
        }

        var hashes = new HashSet<string>(
            EmbeddedHashes.Count + passwords.Length,
            StringComparer.Ordinal);
        hashes.UnionWith(EmbeddedHashes);
        foreach (string password in passwords)
        {
            if (password.Length > 0)
            {
                hashes.Add(ComputeHashHex(password));
            }
        }

        return hashes;
    }

    public static string ComputeHashHex(string password)
    {
        byte[] passwordBytes = Encoding.UTF8.GetBytes(password);
        byte[] hash;
        try
        {
            hash = HMACSHA256.HashData(DefaultHmacKey, passwordBytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(passwordBytes);
        }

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
