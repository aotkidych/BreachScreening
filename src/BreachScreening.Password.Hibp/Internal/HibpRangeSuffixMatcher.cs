using System.Globalization;

namespace BreachScreening.Password.Hibp.Internal;

internal sealed class HibpRangeSuffixMatcher
{
    // Longest valid line: suffix (up to 39 chars) + ':' + int count (up to 10 digits) = 50 chars.
    internal const int MaxLineLength = 128;

    // 1 MiB (~10x padded HIBP responses). Keep in sync with
    // CachingHibpPrefixRangeHandler.MaxResponseBodyBytes (ResponseSizeLimitContractTests).
    internal const int MaxResponseChars = 1024 * 1024;

    public async Task<PasswordScreeningResult> MatchAsync(Stream responseStream, string suffix, CancellationToken cancellationToken)
    {
        // leaveOpen keeps stream ownership with the caller.
        using var reader = new StreamReader(responseStream, leaveOpen: true);

        // Read with a hard cap, then parse the full body.
        char[] body = new char[4096];
        int length = 0;
        char[] chunk = new char[4096];
        int read;
        while ((read = await reader.ReadAsync(chunk.AsMemory(), cancellationToken).ConfigureAwait(false)) > 0)
        {
            // Oversized bodies are invalid responses, not parsed/truncated.
            if (length + read > MaxResponseChars)
            {
                return PasswordScreeningResult.NotVerified(PasswordScreeningFailureReasons.InvalidResponse);
            }

            if (length + read > body.Length)
            {
                int newCapacity = Math.Min(
                    MaxResponseChars,
                    Math.Max(body.Length * 2, length + read));
                Array.Resize(ref body, newCapacity);
            }

            chunk.AsSpan(0, read).CopyTo(body.AsSpan(length));
            length += read;
        }

        return MatchBody(body.AsSpan(0, length), suffix);
    }

    private static PasswordScreeningResult MatchBody(ReadOnlySpan<char> body, string suffix)
    {
        ReadOnlySpan<char> remaining = body;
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
            // Malformed if there is no colon or nothing follows it.
            if (separator <= 0 || separator == line.Length - 1)
            {
                continue;
            }

            // Suffix length must match the expected one.
            if (separator != suffix.Length)
            {
                continue;
            }

            // Counts are unsigned decimal (0 is valid for padding entries).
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
