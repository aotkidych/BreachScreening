using System.Security.Cryptography;
using System.Text;
using Org.BouncyCastle.Crypto.Digests;

namespace BreachScreening.Password.Hibp.Internal.PasswordHashing;

internal sealed class NtlmPasswordHasher : IHibpPasswordHasher
{
    public const int HashHexLength = 32;
    private const int HashSizeInBytes = 16;

    private static readonly int MaxPasswordByteCount =
        Encoding.Unicode.GetMaxByteCount(PasswordScreeningContext.MaxPasswordLength);

    public string ComputeHashHex(string password)
    {
        ArgumentNullException.ThrowIfNull(password);
        if (password.Length > PasswordScreeningContext.MaxPasswordLength)
        {
            throw new ArgumentOutOfRangeException(
                nameof(password),
                $"Password must not exceed {PasswordScreeningContext.MaxPasswordLength} characters.");
        }

        var digest = new MD4Digest();
        Span<byte> buffer = stackalloc byte[MaxPasswordByteCount];
        Span<byte> hash = stackalloc byte[HashSizeInBytes];
        try
        {
            int byteCount = Encoding.Unicode.GetBytes(password.AsSpan(), buffer);
            digest.BlockUpdate(buffer[..byteCount]);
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
