using System.Buffers;
using Microsoft.IO;

namespace BreachScreening.Password.Hibp.Cache.Internal;

/// <summary>
/// Reads HIBP range response bodies with the configured size cap, returning null when the body
/// exceeds <see cref="CachingHibpPrefixRangeHandler.MaxResponseBodyBytes"/>.
/// </summary>
internal static class HibpRangeResponseBodyReader
{
    internal static Task<byte[]?> ReadAsync(
        Stream contentStream,
        long? contentLength,
        CancellationToken cancellationToken) =>
        contentLength is > 0
            ? ReadKnownLengthAsync(contentStream, (int)contentLength.Value, cancellationToken)
            : ReadUnknownLengthAsync(contentStream, cancellationToken);

    private static async Task<byte[]?> ReadKnownLengthAsync(
        Stream contentStream,
        int contentLength,
        CancellationToken cancellationToken)
    {
        byte[] body = new byte[contentLength];
        int total = 0;
        while (total < body.Length)
        {
            int read = await contentStream
                .ReadAsync(body.AsMemory(total), cancellationToken)
                .ConfigureAwait(false);
            if (read == 0)
            {
                throw new InvalidDataException(
                    "The HIBP range response ended before its declared Content-Length.");
            }

            total += read;
        }

        byte[] extra = new byte[1];
        if (await contentStream
            .ReadAsync(extra.AsMemory(), cancellationToken)
            .ConfigureAwait(false) > 0)
        {
            throw new InvalidDataException(
                "The HIBP range response exceeded its declared Content-Length.");
        }

        return body;
    }

    private static async Task<byte[]?> ReadUnknownLengthAsync(
        Stream contentStream,
        CancellationToken cancellationToken)
    {
        using RecyclableMemoryStream buffer = HibpRangeCacheCompression.GetBodyStream();
        byte[] chunk = ArrayPool<byte>.Shared.Rent(16 * 1024);
        try
        {
            int total = 0;
            int read;
            while ((read = await contentStream
                .ReadAsync(chunk, cancellationToken)
                .ConfigureAwait(false)) > 0)
            {
                total += read;
                if (total > CachingHibpPrefixRangeHandler.MaxResponseBodyBytes)
                {
                    return null;
                }

                buffer.Write(chunk, 0, read);
            }

            return buffer.ToArray();
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(chunk);
        }
    }
}
