using System.Globalization;
using System.Text;

namespace BreachScreening.Password.Hibp.Internal;

internal sealed class HibpRangeSuffixMatcher
{
    // Longest valid line: suffix (up to 39 chars) + ':' + int count (up to 10 digits) = 50 chars.
    internal const int MaxLineLength = 128;

    // 1 MiB: ~10x headroom over padded HIBP responses (~69-105 KB).
    // Keep in sync with CachingHibpPrefixRangeHandler.MaxResponseBodyBytes; enforced by ResponseSizeLimitContractTests.
    internal const int MaxResponseChars = 1024 * 1024;

    public async Task<PasswordScreeningResult> MatchAsync(Stream responseStream, string suffix, CancellationToken cancellationToken)
    {
        // leaveOpen: true keeps ownership of responseStream with the caller, which disposes it.
        using var reader = new StreamReader(responseStream, leaveOpen: true);

        // Read the body with a hard cap, then parse it as one span.
        var body = new StringBuilder();
        char[] chunk = new char[4096];
        int read;
        // Keep looping while characters were read and the body length is still below the max.
        while ((read = await reader.ReadAsync(chunk.AsMemory(), cancellationToken).ConfigureAwait(false)) > 0)
        {
            // Enforce the 1 MiB (MaxResponseChars) response-size cap: an oversized body is
            // rejected as InvalidResponse rather than parsed or truncated.
            if (body.Length + read > MaxResponseChars)
            {
                return PasswordScreeningResult.NotVerified(PasswordScreeningFailureReasons.InvalidResponse);
            }

            body.Append(chunk, 0, read);
        }

        return MatchBody(body, suffix);
    }

    private static PasswordScreeningResult MatchBody(StringBuilder body, string suffix)
    {
        ReadOnlySpan<char> remaining = body.ToString().AsSpan();
        var foundValidEntry = false;

        while (!remaining.IsEmpty)
        {
            int end = remaining.IndexOfAny('\r', '\n');
            ReadOnlySpan<char> line;
            if (end < 0)
            {
                line = remaining;
                remaining = default;
            }
            else
            {
                line = remaining[..end];
                remaining = remaining[(end + 1)..];
            }

            if (line.IsEmpty || line.Length > MaxLineLength)
            {
                continue;
            }

            int separator = line.IndexOf(':');
            // That line is malformed if it doesn't contain a colon or if the colon is the last character.
            if (separator <= 0 || separator == line.Length - 1)
            {
                continue;
            }

            // The suffix is the part before ':', so its length must match the expected suffix length.
            if (separator != suffix.Length)
            {
                continue;
            }

            // Counts are unsigned decimal values (0 is valid, e.g. padding entries).
            if (!int.TryParse(
                    line[(separator + 1)..],
                    NumberStyles.None,
                    CultureInfo.InvariantCulture,
                    out int count))
            {
                continue;
            }

            foundValidEntry = true;

            if (count > 0 && line[..separator].Equals(suffix, StringComparison.OrdinalIgnoreCase))
            {
                return PasswordScreeningResult.Breached(count);
            }
        }

        return foundValidEntry
            ? PasswordScreeningResult.NotBreached
            : PasswordScreeningResult.NotVerified(PasswordScreeningFailureReasons.InvalidResponse);
    }
}
