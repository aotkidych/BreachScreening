using System.Buffers.Binary;
using System.Collections.Frozen;
using System.IO.Hashing;
using System.Security.Cryptography;
using System.Text;

namespace BreachScreening.Password.Blacklist.Internal;

internal static class BlacklistPasswordHashBuilder
{
    internal const string EmbeddedHashesResourceName = "BreachScreening.Password.Blacklist.Data.EmbeddedCommonPasswordHashes.bin";

    private static readonly FrozenSet<UInt128> EmbeddedHashes = LoadEmbeddedHashes();
    private static readonly int MaxPasswordByteCount = Encoding.UTF8.GetMaxByteCount(
        PasswordScreeningContext.MaxPasswordLength);

    public static FrozenSet<UInt128> Create(ICollection<string> passwords)
    {
        if (passwords.Count == 0)
        {
            return EmbeddedHashes;
        }

        var hashes = new HashSet<UInt128>(EmbeddedHashes.Count + passwords.Count);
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
        using Stream stream = typeof(BlacklistPasswordHashBuilder).Assembly
            .GetManifestResourceStream(EmbeddedHashesResourceName)
            ?? throw new InvalidOperationException(
                $"Embedded resource '{EmbeddedHashesResourceName}' was not found.");
        byte[] bytes = new byte[stream.Length];
        stream.ReadExactly(bytes);
        if (bytes.Length == 0 || bytes.Length % 16 != 0)
        {
            throw new InvalidOperationException(
                $"Embedded resource '{EmbeddedHashesResourceName}' must contain one or more 16-byte hashes.");
        }

        var hashes = new UInt128[bytes.Length / 16];
        for (int index = 0; index < hashes.Length; index++)
        {
            hashes[index] = BinaryPrimitives.ReadUInt128BigEndian(
                bytes.AsSpan(index * 16, 16));
        }

        return hashes.ToFrozenSet();
    }
}
