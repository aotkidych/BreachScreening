using System.Buffers.Binary;
using System.Collections.Frozen;
using System.IO.Hashing;
using System.Security.Cryptography;
using System.Text;

namespace BreachScreening.Password.Blacklist.Internal;

internal static class BlacklistPasswordHashBuilder
{
    private static readonly FrozenSet<UInt128> EmbeddedHashes = LoadEmbeddedHashes();
    private static readonly int MaxPasswordByteCount =
        Encoding.UTF8.GetMaxByteCount(PasswordScreeningContext.MaxPasswordLength);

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
            if (password.Length > PasswordScreeningContext.MaxPasswordLength)
            {
                throw new ArgumentOutOfRangeException(
                    nameof(password),
                    $"Password must not exceed {PasswordScreeningContext.MaxPasswordLength} characters.");
            }

            if (password.Length > 0)
            {
                hashes.Add(ComputeHash(password));
            }
        }

        return hashes.ToFrozenSet();
    }

    public static UInt128 ComputeHash(string password)
    {
        ArgumentNullException.ThrowIfNull(password);
        if (password.Length > PasswordScreeningContext.MaxPasswordLength)
        {
            throw new ArgumentOutOfRangeException(
                nameof(password),
                $"Password must not exceed {PasswordScreeningContext.MaxPasswordLength} characters.");
        }

        Span<byte> passwordBytes = stackalloc byte[MaxPasswordByteCount];
        try
        {
            int passwordByteCount = Encoding.UTF8.GetBytes(password.AsSpan(), passwordBytes);
            return XxHash128.HashToUInt128(passwordBytes[..passwordByteCount]);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(passwordBytes);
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
