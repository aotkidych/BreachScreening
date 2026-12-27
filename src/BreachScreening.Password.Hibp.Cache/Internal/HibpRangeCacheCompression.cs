using System.Buffers;
using System.Buffers.Binary;
using System.IO.Compression;
using Microsoft.IO;

namespace BreachScreening.Password.Hibp.Cache.Internal;

/// <summary>
/// GZip compression for cached HIBP range responses using the standard gzip signature.
/// </summary>
internal static class HibpRangeCacheCompression
{
    private static readonly RecyclableMemoryStreamManager StreamManager = new(
        new RecyclableMemoryStreamManager.Options
        {
            BlockSize = 16 * 1024,
            LargeBufferMultiple = 64 * 1024,
            MaximumBufferSize = CachingHibpPrefixRangeHandler.MaxResponseBodyBytes,
            MaximumSmallPoolFreeBytes = 4 * 1024 * 1024,
            MaximumLargePoolFreeBytes = 8 * 1024 * 1024
        });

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

        using RecyclableMemoryStream output = StreamManager.GetStream();
        using (var gzip = new GZipStream(output, settings.Level, leaveOpen: true))
        {
            gzip.Write(rawBody, 0, rawBody.Length);
        }

        byte[] compressed = output.ToArray();
        return compressed.Length < rawBody.Length ? compressed : rawBody;
    }

    internal static RecyclableMemoryStream GetBodyStream() => StreamManager.GetStream();

    internal static Stream OpenGZipDecompressedStream(byte[] storedBody) =>
        new GZipStream(new MemoryStream(storedBody, writable: false), CompressionMode.Decompress);

    internal static RecyclableMemoryStream DecompressToStream(byte[] storedBody)
    {
        int originalLength = GetOriginalLength(storedBody);
        RecyclableMemoryStream output = StreamManager.GetStream();
        try
        {
            using var input = new MemoryStream(storedBody, writable: false);
            using var gzip = new GZipStream(input, CompressionMode.Decompress);
            byte[] chunk = ArrayPool<byte>.Shared.Rent(16 * 1024);
            try
            {
                int total = 0;
                int read;
                while ((read = gzip.Read(chunk, 0, chunk.Length)) > 0)
                {
                    total += read;
                    if (total > originalLength)
                    {
                        throw new InvalidDataException(
                            "Cached HIBP range payload exceeded its declared length.");
                    }

                    output.Write(chunk, 0, read);
                }

                if (total != originalLength)
                {
                    throw new InvalidDataException(
                        "Cached HIBP range payload length does not match its gzip trailer.");
                }
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(chunk);
            }

            output.Position = 0;
            return output;
        }
        catch
        {
            output.Dispose();
            throw;
        }
    }

    internal static byte[] Decompress(byte[] storedBody)
    {
        if (!IsCompressed(storedBody))
        {
            return storedBody;
        }

        int originalLength = GetOriginalLength(storedBody);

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

        // Drain GZipStream so it validates CRC/trailer and detects trailing decompressed data.
        if (gzip.ReadByte() != -1)
        {
            throw new InvalidDataException("Cached HIBP range payload exceeded its declared length.");
        }

        return raw;
    }

    internal static int GetOriginalLength(byte[] storedBody)
    {
        if (!IsCompressed(storedBody) || storedBody.Length < 18)
        {
            return storedBody.Length;
        }

        // ISIZE is the final little-endian uint32 of the trailer.
        uint length = BinaryPrimitives.ReadUInt32LittleEndian(
            storedBody.AsSpan(
                storedBody.Length - GZipFormat.OriginalSizeOffsetFromEnd,
                GZipFormat.OriginalSizeFieldLength));
        if (length > CachingHibpPrefixRangeHandler.MaxResponseBodyBytes)
        {
            throw new InvalidDataException(
                $"The cached HIBP range response exceeded the maximum supported size of {CachingHibpPrefixRangeHandler.MaxResponseBodyBytes} bytes.");
        }

        return (int)length;
    }

    internal static bool IsCompressed(ReadOnlySpan<byte> storedBody) =>
        storedBody.Length >= 2
        && storedBody[0] == GZipFormat.HeaderMagicFirstByte
        && storedBody[1] == GZipFormat.HeaderMagicSecondByte;
}
