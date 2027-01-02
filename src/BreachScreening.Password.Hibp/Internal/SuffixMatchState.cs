using System.Globalization;

namespace BreachScreening.Password.Hibp.Internal;

/// <summary>
/// Per-request state for streaming HIBP range responses: buffers lines split on CR/LF,
/// validates complete lines, and tracks valid entries and breach matches across chunks.
/// </summary>
internal sealed class SuffixMatchState
{
    internal static readonly PasswordScreeningResult InvalidResponseResult =
        PasswordScreeningResult.NotVerified(PasswordScreeningFailureReasons.InvalidResponse);

    private readonly string _suffix;

    // The extra slot lets _lineLength reach MaxLineLength + 1 to mark an overlong line.
    private readonly char[] _lineBuffer = new char[HibpRangeSuffixMatcher.MaxLineLength + 1];
    private int _lineLength;
    private int _totalChars;
    private bool _foundValidEntry;
    private PasswordScreeningResult? _matchResult;

    internal SuffixMatchState(string suffix)
    {
        _suffix = suffix;
    }

    /// <summary>
    /// Appends a decoded chunk, returning <see langword="false"/> when it would exceed the
    /// response character limit.
    /// </summary>
    internal bool TryAppend(ReadOnlySpan<char> chunk)
    {
        if (chunk.Length > HibpRangeSuffixMatcher.MaxResponseChars - _totalChars)
        {
            return false;
        }

        _totalChars += chunk.Length;

        // Keep reading after a match only to enforce the response size cap.
        if (_matchResult is not null)
        {
            return true;
        }

        foreach (char character in chunk)
        {
            if (!LineBreak.IsLineBreak(character))
            {
                if (CanAppendToLineBuffer(_lineLength))
                {
                    _lineBuffer[_lineLength++] = character;
                }

                continue;
            }

            if (TryMatchBufferedLine(_lineBuffer.AsSpan(0, _lineLength)))
            {
                break;
            }

            _lineLength = 0;
        }

        return true;
    }

    /// <summary>
    /// Processes any final line left without a trailing line break and returns the result.
    /// </summary>
    internal PasswordScreeningResult Complete()
    {
        if (_matchResult is null)
        {
            TryMatchBufferedLine(_lineBuffer.AsSpan(0, _lineLength));
        }

        // Return a breach match immediately; otherwise a response with at least one valid line
        // is NotBreached, and one with none is an invalid response.
        if (_matchResult is not null)
        {
            return _matchResult;
        }

        return _foundValidEntry ? PasswordScreeningResult.NotBreached : InvalidResponseResult;
    }

    private bool TryMatchBufferedLine(ReadOnlySpan<char> line)
    {
        if (!HasValidLineLength(line))
        {
            return false;
        }

        int separator = line.IndexOf(':');
        // Malformed if there is no colon or nothing follows it.
        if (!IsValidSeparatorPosition(line, separator))
        {
            return false;
        }

        // Suffix length must match the expected one.
        if (separator != _suffix.Length)
        {
            return false;
        }

        // Counts are unsigned decimal (0 is valid for padding entries).
        if (!TryParseCount(line[(separator + 1)..], out int count))
        {
            return false;
        }

        _foundValidEntry = true;

        if (!IsBreachedEntry(line, separator, count))
        {
            return false;
        }

        _matchResult = PasswordScreeningResult.Breached(count);
        return true;
    }

    private static bool CanAppendToLineBuffer(int lineLength) =>
        lineLength <= HibpRangeSuffixMatcher.MaxLineLength;

    private static bool HasValidLineLength(ReadOnlySpan<char> line) =>
        !line.IsEmpty && line.Length <= HibpRangeSuffixMatcher.MaxLineLength;

    private static bool IsValidSeparatorPosition(ReadOnlySpan<char> line, int separator) =>
        separator > 0 && separator < line.Length - 1;

    private static bool TryParseCount(ReadOnlySpan<char> value, out int count) =>
        int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out count);

    private bool IsBreachedEntry(ReadOnlySpan<char> line, int separator, int count) =>
        count > 0 && line[..separator].Equals(_suffix, StringComparison.OrdinalIgnoreCase);
}
