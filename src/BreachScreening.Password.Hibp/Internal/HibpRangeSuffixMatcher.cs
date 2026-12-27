using System.Globalization;

namespace BreachScreening.Password.Hibp.Internal;

internal sealed class HibpRangeSuffixMatcher
{
    // Longest valid line: suffix (up to 39 chars) + ':' + int count (up to 10 digits) = 50 chars.
    internal const int MaxLineLength = 128;

    // 1 MiB (~10x padded HIBP responses). Keep in sync with
    // CachingHibpPrefixRangeHandler.MaxResponseBodyBytes (ResponseSizeLimitContractTests).
    internal const int MaxResponseChars = 1024 * 1024;

    private static readonly PasswordScreeningResult InvalidResponseResult =
        PasswordScreeningResult.NotVerified(PasswordScreeningFailureReasons.InvalidResponse);

    public async Task<PasswordScreeningResult> MatchAsync(Stream responseStream, string suffix, CancellationToken cancellationToken)
    {
        // leaveOpen keeps stream ownership with the caller.
        using var reader = new StreamReader(responseStream, leaveOpen: true);

        char[] chunk = new char[4096];
        char[] lineBuffer = new char[MaxLineLength + 1];
        int lineLength = 0;
        int totalChars = 0;
        var foundValidEntry = false;
        PasswordScreeningResult? matchResult = null;
        int read;

        while ((read = await reader.ReadAsync(chunk.AsMemory(), cancellationToken).ConfigureAwait(false)) > 0)
        {
            // Oversized bodies are invalid responses, not parsed/truncated.
            if (read > MaxResponseChars - totalChars)
            {
                return InvalidResponseResult;
            }

            totalChars += read;

            // Keep reading after a match only to enforce the response size cap.
            if (matchResult is not null)
            {
                continue;
            }

            foreach (char character in chunk.AsSpan(0, read))
            {
                if (character is not ('\r' or '\n'))
                {
                    if (lineLength <= MaxLineLength)
                    {
                        lineBuffer[lineLength++] = character;
                    }

                    continue;
                }

                if (lineLength > 0 && lineLength <= MaxLineLength)
                {
                    PasswordScreeningResult lineResult = MatchBody(lineBuffer.AsSpan(0, lineLength), suffix);
                    if (lineResult.IsBreached)
                    {
                        matchResult = lineResult;
                        break;
                    }

                    if (lineResult.Status == PasswordScreeningStatus.NotBreached)
                    {
                        foundValidEntry = true;
                    }
                }

                lineLength = 0;
            }
        }

        if (matchResult is null && lineLength > 0 && lineLength <= MaxLineLength)
        {
            PasswordScreeningResult lineResult = MatchBody(lineBuffer.AsSpan(0, lineLength), suffix);
            if (lineResult.IsBreached)
            {
                matchResult = lineResult;
            }
            else if (lineResult.Status == PasswordScreeningStatus.NotBreached)
            {
                foundValidEntry = true;
            }
        }

        if (matchResult is not null)
        {
            return matchResult;
        }

        return foundValidEntry ? PasswordScreeningResult.NotBreached : InvalidResponseResult;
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
            : InvalidResponseResult;
    }
}
