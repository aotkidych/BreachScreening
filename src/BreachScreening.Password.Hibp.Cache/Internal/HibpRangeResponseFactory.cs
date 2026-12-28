using System.Net;
using Microsoft.IO;

namespace BreachScreening.Password.Hibp.Cache.Internal;

/// <summary>
/// Builds synthetic 200 responses for HIBP range bodies, either from a raw upstream response
/// body or from a cache-stored body (decompressing stored gzip payloads as needed).
/// </summary>
internal static class HibpRangeResponseFactory
{
    internal static HttpResponseMessage CreateFromUpstreamBody(byte[] body) =>
        CreateOkResponse(new ByteArrayContent(body));

    internal static HttpResponseMessage CreateFromStoredBody(
        byte[] storedBody,
        RecyclableMemoryStream? decompressedBody = null)
    {
        HttpContent content;
        if (decompressedBody is not null)
        {
            content = new StreamContent(decompressedBody);
        }
        else if (HibpRangeCacheCompression.IsCompressed(storedBody))
        {
            content = new StreamContent(HibpRangeCacheCompression.OpenGZipDecompressedStream(storedBody));
        }
        else
        {
            content = new ByteArrayContent(storedBody);
        }

        return CreateOkResponse(content);
    }

    private static HttpResponseMessage CreateOkResponse(HttpContent content) =>
        new(HttpStatusCode.OK)
        {
            Content = content
        };
}
