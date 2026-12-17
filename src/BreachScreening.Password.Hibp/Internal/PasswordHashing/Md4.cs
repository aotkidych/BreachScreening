using System.Buffers.Binary;
using System.Numerics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace BreachScreening.Password.Hibp.Internal.PasswordHashing;

/// <summary>
/// Minimal MD4 implementation (RFC 1320), required for NTLM password hashes.
/// </summary>
internal static class Md4
{
    public const int HashSizeInBytes = 16;

    public static void Hash(ReadOnlySpan<byte> source, Span<byte> destination)
    {
        if (destination.Length < HashSizeInBytes)
        {
            throw new ArgumentException("Destination must be at least 16 bytes.", nameof(destination));
        }

        uint a0 = 0x67452301;
        uint b0 = 0xEFCDAB89;
        uint c0 = 0x98BADCFE;
        uint d0 = 0x10325476;

        int offset = 0;
        while (offset + 64 <= source.Length)
        {
            ProcessBlock(source.Slice(offset, 64), ref a0, ref b0, ref c0, ref d0);
            offset += 64;
        }

        Span<byte> tail = stackalloc byte[128];
        try
        {
            tail.Clear();

            int remaining = source.Length - offset;
            source[offset..].CopyTo(tail);
            tail[remaining] = 0x80;

            int blockCount = remaining + 1 + 8 <= 64 ? 1 : 2;
            int paddedLength = blockCount * 64;
            BinaryPrimitives.WriteUInt64LittleEndian(
                tail.Slice(paddedLength - 8),
                (ulong)source.Length * 8);

            for (int i = 0; i < blockCount; i++)
            {
                ProcessBlock(tail.Slice(i * 64, 64), ref a0, ref b0, ref c0, ref d0);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(tail);
        }

        Span<byte> digest = stackalloc byte[HashSizeInBytes];
        try
        {
            BinaryPrimitives.WriteUInt32LittleEndian(digest[..4], a0);
            BinaryPrimitives.WriteUInt32LittleEndian(digest.Slice(4, 4), b0);
            BinaryPrimitives.WriteUInt32LittleEndian(digest.Slice(8, 4), c0);
            BinaryPrimitives.WriteUInt32LittleEndian(digest.Slice(12, 4), d0);
            digest.CopyTo(destination);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(digest);
        }
    }

    private static void ProcessBlock(
        ReadOnlySpan<byte> block,
        ref uint a0,
        ref uint b0,
        ref uint c0,
        ref uint d0)
    {
        Span<uint> x = stackalloc uint[16];
        try
        {
            for (int i = 0; i < 16; i++)
            {
                x[i] = BinaryPrimitives.ReadUInt32LittleEndian(block.Slice(i * 4, 4));
            }

            uint a = a0;
            uint b = b0;
            uint c = c0;
            uint d = d0;

            // Round 1
            for (int i = 0; i < 16; i += 4)
            {
                a = BitOperations.RotateLeft(a + F(b, c, d) + x[i], 3);
                d = BitOperations.RotateLeft(d + F(a, b, c) + x[i + 1], 7);
                c = BitOperations.RotateLeft(c + F(d, a, b) + x[i + 2], 11);
                b = BitOperations.RotateLeft(b + F(c, d, a) + x[i + 3], 19);
            }

            // Round 2
            const uint k2 = 0x5A827999;
            for (int i = 0; i < 4; i++)
            {
                a = BitOperations.RotateLeft(a + G(b, c, d) + x[i] + k2, 3);
                d = BitOperations.RotateLeft(d + G(a, b, c) + x[i + 4] + k2, 5);
                c = BitOperations.RotateLeft(c + G(d, a, b) + x[i + 8] + k2, 9);
                b = BitOperations.RotateLeft(b + G(c, d, a) + x[i + 12] + k2, 13);
            }

            // Round 3
            const uint k3 = 0x6ED9EBA1;
            ReadOnlySpan<int> order = [0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15];
            for (int i = 0; i < 16; i += 4)
            {
                a = BitOperations.RotateLeft(a + H(b, c, d) + x[order[i]] + k3, 3);
                d = BitOperations.RotateLeft(d + H(a, b, c) + x[order[i + 1]] + k3, 9);
                c = BitOperations.RotateLeft(c + H(d, a, b) + x[order[i + 2]] + k3, 11);
                b = BitOperations.RotateLeft(b + H(c, d, a) + x[order[i + 3]] + k3, 15);
            }

            a0 += a;
            b0 += b;
            c0 += c;
            d0 += d;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(x));
        }
    }

    private static uint F(uint x, uint y, uint z) => (x & y) | (~x & z);

    private static uint G(uint x, uint y, uint z) => (x & y) | (x & z) | (y & z);

    private static uint H(uint x, uint y, uint z) => x ^ y ^ z;
}
