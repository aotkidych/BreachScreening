using System.Globalization;

namespace BreachScreening.Password.Hibp.Internal;

internal sealed class HibpRangeSuffixMatcher
{
    public async Task<PasswordScreeningResult> MatchAsync(Stream responseStream, string suffix, CancellationToken cancellationToken)
    {
        // leaveOpen: true keeps ownership of responseStream with the caller, which disposes it.
        using var reader = new StreamReader(responseStream, leaveOpen: true);

        var foundValidEntry = false;

        while (await reader.ReadLineAsync(cancellationToken).ConfigureAwait(false) is { } line)
        {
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
                    line.AsSpan(separator + 1),
                    NumberStyles.None,
                    CultureInfo.InvariantCulture,
                    out int count))
            {
                continue;
            }

            foundValidEntry = true;

            if (count > 0 && line.AsSpan(0, separator).Equals(suffix, StringComparison.OrdinalIgnoreCase))
            {
                return PasswordScreeningResult.Breached(count);
            }
        }

        return foundValidEntry
            ? PasswordScreeningResult.NotBreached
            : PasswordScreeningResult.NotVerified(PasswordScreeningFailureReasons.InvalidResponse);
    }
}
