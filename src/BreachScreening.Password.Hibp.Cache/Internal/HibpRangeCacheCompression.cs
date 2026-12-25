using System.Buffers.Binary;
using System.IO.Compression;

namespace BreachScreening.Password.Hibp.Cache.Internal;

/// <summary>
/// GZip compression for cached HIBP range responses using the standard gzip signature.
/// </summary>
internal static class HibpRangeCacheCompression
{
    private const byte GZipMagic0 = 0x1F;
    private const byte GZipMagic1 = 0x8B;
    private const int GZipTrailerLength = 8;

    internal static byte[] Compress(
        byte[] rawBody,
        HibpRangeCacheCompressionSettings settings)
    {
        if (rawBody.Length == 0
            || !settings.Enabled
            || settings.Level == CompressionLevel.NoCompression)
        {
            return rawBody;
        }

        using var output = new MemoryStream();
        using (var gzip = new GZipStream(output, settings.Level, leaveOpen: true))
        {
            gzip.Write(rawBody, 0, rawBody.Length);
        }

        byte[] compressed = output.ToArray();
        return compressed.Length < rawBody.Length ? compressed : rawBody;
    }

    internal static byte[] Decompress(byte[] storedBody)
    {
        if (!IsCompressed(storedBody))
        {
            return storedBody;
        }

        int originalLength = checked((int)GetOriginalLength(storedBody));
        byte[] raw = new byte[originalLength];
        using var input = new MemoryStream(storedBody, writable: false);
        using var gzip = new GZipStream(input, CompressionMode.Decompress);
        int total = 0;
        while (total < raw.Length)
        {
            int read = gzip.Read(raw, total, raw.Length - total);
            if (read == 0)
            {
                break;
            }

            total += read;
        }

        if (total != raw.Length)
        {
            throw new InvalidDataException("Cached HIBP range payload length does not match its gzip trailer.");
        }

        // Force GZipStream to validate the CRC/trailer and detect extra decompressed data.
        if (gzip.ReadByte() != -1)
        {
            throw new InvalidDataException("Cached HIBP range payload exceeded its declared length.");
        }

        return raw;
    }

    internal static long GetOriginalLength(byte[] storedBody)
    {
        if (!IsCompressed(storedBody) || storedBody.Length < 18)
        {
            return storedBody.Length;
        }

        uint length = BinaryPrimitives.ReadUInt32LittleEndian(
            storedBody.AsSpan(storedBody.Length - (GZipTrailerLength - 4), 4));
        if (length > CachingHibpPrefixRangeHandler.MaxResponseBodyBytes)
        {
            throw new InvalidDataException(
                $"The cached HIBP range response exceeded the maximum supported size of {CachingHibpPrefixRangeHandler.MaxResponseBodyBytes} bytes.");
        }

        return length;
    }

    internal static bool IsCompressed(ReadOnlySpan<byte> storedBody) =>
        storedBody.Length >= 2
        && storedBody[0] == GZipMagic0
        && storedBody[1] == GZipMagic1;
}
