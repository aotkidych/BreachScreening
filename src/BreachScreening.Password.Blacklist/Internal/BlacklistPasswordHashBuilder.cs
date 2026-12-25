using System.Buffers.Binary;
using System.Collections.Frozen;
using System.Security.Cryptography;
using System.Text;

namespace BreachScreening.Password.Blacklist.Internal;

internal static class BlacklistPasswordHashBuilder
{
    private static readonly FrozenSet<UInt128> EmbeddedHashes = LoadEmbeddedHashes();

    public static FrozenSet<UInt128> Create(string[] passwords)
    {
        if (passwords.Length == 0)
        {
            return EmbeddedHashes;
        }

        var hashes = new HashSet<UInt128>(EmbeddedHashes.Count + passwords.Length);
        hashes.UnionWith(EmbeddedHashes);
        foreach (string password in passwords)
        {
            if (password.Length > 0)
            {
                hashes.Add(ComputeHash(password));
            }
        }

        return hashes.ToFrozenSet();
    }

    public static UInt128 ComputeHash(string password)
    {
        byte[] passwordBytes = Encoding.UTF8.GetBytes(password);
        byte[] digest;
        try
        {
            digest = SHA256.HashData(passwordBytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(passwordBytes);
        }

        try
        {
            return BinaryPrimitives.ReadUInt128BigEndian(digest.AsSpan(0, 16));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(digest);
        }
    }

    private static FrozenSet<UInt128> LoadEmbeddedHashes()
    {
        byte[] bytes = Convert.FromBase64String(EmbeddedCommonPasswordHashes.HashesBase64);
        var hashes = new HashSet<UInt128>(bytes.Length / 16);
        for (int offset = 0; offset < bytes.Length; offset += 16)
        {
            hashes.Add(BinaryPrimitives.ReadUInt128BigEndian(bytes.AsSpan(offset, 16)));
        }

        return hashes.ToFrozenSet();
    }
}
