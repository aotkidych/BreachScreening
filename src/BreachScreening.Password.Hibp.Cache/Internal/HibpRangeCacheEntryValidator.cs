using System.Net.Http.Headers;
using System.Runtime.CompilerServices;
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
    private static readonly object WarningMarker = new();
    private static readonly ConditionalWeakTable<HibpRangeCacheEntry, object> WarnedEntries = new();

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
                    LogInvalidEntryWarning(entry, logger);
                    return false;
                }

                retained = HibpRangeCacheCompression.DecompressToStream(storedBody);
                if (!HibpRangeResponseValidator.IsCacheableBody(
                    retained,
                    expectedSuffixLength,
                    originalLength))
                {
                    LogInvalidEntryWarning(entry, logger);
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
                LogInvalidEntryWarning(entry, logger, ex);
                return false;
            }
            finally
            {
                retained?.Dispose();
            }
        }

        if (!HibpRangeResponseValidator.IsCacheableBody(storedBody, expectedSuffixLength))
        {
            LogInvalidEntryWarning(entry, logger);
            return false;
        }

        decompressedLength = storedBody.Length;
        return true;
    }

    private static void LogInvalidEntryWarning(
        HibpRangeCacheEntry entry,
        ILogger? logger,
        Exception? exception = null)
    {
        if (logger is null
            || !logger.IsEnabled(LogLevel.Warning)
            || !WarnedEntries.TryAdd(entry, WarningMarker))
        {
            return;
        }

        if (exception is null)
        {
            logger.MalformedEntry();
        }
        else
        {
            logger.InvalidEntry(exception);
        }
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
