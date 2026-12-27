using System.Net.Http.Headers;
using BreachScreening.Password.Hibp.Internal.PasswordHashing;
using Microsoft.Extensions.Logging;
using Microsoft.IO;

namespace BreachScreening.Password.Hibp.Cache.Internal;

/// <summary>
/// Validates untrusted L1/L2 range cache entries before they are served or used for stale fallback.
/// </summary>
internal static class HibpRangeCacheEntryValidator
{
    private const int MaxETagLength = 1024;

    internal static bool TryValidate(
        HibpRangeCacheEntry entry,
        Uri requestUri,
        ILogger? logger,
        out int decompressedLength,
        out RecyclableMemoryStream? decompressedStream)
    {
        decompressedLength = 0;
        decompressedStream = null;
        if (entry.Body is not { Length: > 0 } storedBody
            || storedBody.Length > CachingHibpPrefixRangeHandler.MaxResponseBodyBytes
            || !HasValidConditionalMetadata(entry)
            || !TryGetExpectedHashSuffixLength(requestUri, out int expectedSuffixLength))
        {
            return false;
        }

        if (HibpRangeCacheCompression.IsCompressed(storedBody))
        {
            RecyclableMemoryStream? retained = null;
            try
            {
                int originalLength = HibpRangeCacheCompression.GetOriginalLength(storedBody);
                if (originalLength <= 0)
                {
                    logger?.LogWarning("Ignoring malformed cached HIBP range response.");
                    return false;
                }

                retained = HibpRangeCacheCompression.DecompressToStream(storedBody);
                if (!HibpRangeResponseValidator.IsCacheableBody(
                    retained,
                    expectedSuffixLength,
                    originalLength))
                {
                    logger?.LogWarning("Ignoring malformed cached HIBP range response.");
                    return false;
                }

                retained.Position = 0;
                decompressedStream = retained;
                retained = null;
                decompressedLength = originalLength;
                return true;
            }
            catch (Exception ex) when (ex is InvalidDataException or IOException)
            {
                logger?.LogWarning(ex, "Ignoring invalid cached HIBP range response.");
                return false;
            }
            finally
            {
                retained?.Dispose();
            }
        }

        if (!HibpRangeResponseValidator.IsCacheableBody(storedBody, expectedSuffixLength))
        {
            logger?.LogWarning("Ignoring malformed cached HIBP range response.");
            return false;
        }

        decompressedLength = storedBody.Length;
        return true;
    }

    internal static bool HasConditionalMetadata(HibpRangeCacheEntry entry) =>
        !string.IsNullOrEmpty(entry.ETag) || entry.LastModified is not null;

    internal static bool HasSameValue(
        HibpRangeCacheEntry expected,
        HibpRangeCacheEntry? actual)
    {
        if (actual is null
            || expected.Body is null
            || actual.Body is null
            || expected.LastModified != actual.LastModified
            || !string.Equals(expected.ETag, actual.ETag, StringComparison.Ordinal))
        {
            return false;
        }

        return expected.Body.AsSpan().SequenceEqual(actual.Body);
    }

    private static bool HasValidConditionalMetadata(HibpRangeCacheEntry entry) =>
        string.IsNullOrEmpty(entry.ETag)
        || (entry.ETag.Length <= MaxETagLength
            && EntityTagHeaderValue.TryParse(entry.ETag, out _));

    internal static bool TryGetExpectedHashSuffixLength(Uri requestUri, out int suffixLength)
    {
        suffixLength = 0;

        int hashHexLength;
        if (requestUri.Query.Length == 0)
        {
            hashHexLength = Sha1PasswordHasher.HashHexLength;
        }
        else if (string.Equals(requestUri.Query, "?mode=ntlm", StringComparison.OrdinalIgnoreCase))
        {
            hashHexLength = NtlmPasswordHasher.HashHexLength;
        }
        else
        {
            return false;
        }

        string path = requestUri.AbsolutePath;
        int lastSlash = path.LastIndexOf('/');
        ReadOnlySpan<char> prefix = lastSlash >= 0
            ? path.AsSpan(lastSlash + 1)
            : path.AsSpan();
        if (prefix.IsEmpty || prefix.Length >= hashHexLength)
        {
            return false;
        }

        foreach (char character in prefix)
        {
            if (!Uri.IsHexDigit(character))
            {
                return false;
            }
        }

        suffixLength = hashHexLength - prefix.Length;
        return true;
    }
}
