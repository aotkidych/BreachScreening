namespace BreachScreening.Password.Hibp.Cache.Internal;

/// <summary>
/// Requires at least one plausible range line for the expected suffix length, so empty or
/// malformed response bodies are never cached and replayed as synthetic 200 responses.
/// </summary>
internal static class HibpRangeResponseValidator
{
    // Keep in sync with HibpRangeSuffixMatcher.MaxLineLength in the Hibp package.
    internal const int MaxLineLength = 128;

    internal static bool IsCacheableBody(ReadOnlySpan<byte> body, int expectedSuffixLength)
    {
        if (expectedSuffixLength <= 0)
        {
            return false;
        }

        while (!body.IsEmpty)
        {
            int end = body.IndexOfAny((byte)'\r', (byte)'\n');
            ReadOnlySpan<byte> line;
            if (end < 0)
            {
                line = body;
                body = default;
            }
            else
            {
                line = body[..end];
                body = body[(end + 1)..];
            }

            if (IsPlausibleRangeLine(line, expectedSuffixLength))
            {
                return true;
            }
        }

        return false;
    }

    internal static bool IsCacheableBody(
        Stream body,
        int expectedSuffixLength,
        int expectedLength)
    {
        if (expectedSuffixLength <= 0 || expectedLength <= 0)
        {
            return false;
        }

        byte[] chunk = new byte[4096];
        byte[] lineBuffer = new byte[MaxLineLength + 1];
        int lineLength = 0;
        int totalBytes = 0;
        var foundValidEntry = false;
        int read;

        while ((read = body.Read(chunk, 0, chunk.Length)) > 0)
        {
            if (read > expectedLength - totalBytes)
            {
                return false;
            }

            totalBytes += read;

            if (foundValidEntry)
            {
                continue;
            }

            foreach (byte value in chunk.AsSpan(0, read))
            {
                if (value is (byte)'\r' or (byte)'\n')
                {
                    if (lineLength > 0
                        && lineLength <= MaxLineLength
                        && IsPlausibleRangeLine(
                            lineBuffer.AsSpan(0, lineLength),
                            expectedSuffixLength))
                    {
                        foundValidEntry = true;
                        break;
                    }

                    lineLength = 0;
                    continue;
                }

                if (lineLength <= MaxLineLength)
                {
                    lineBuffer[lineLength++] = value;
                }
            }
        }

        if (!foundValidEntry && lineLength > 0 && lineLength <= MaxLineLength)
        {
            foundValidEntry = IsPlausibleRangeLine(
                lineBuffer.AsSpan(0, lineLength),
                expectedSuffixLength);
        }

        return foundValidEntry && totalBytes == expectedLength;
    }

    private static bool IsPlausibleRangeLine(
        ReadOnlySpan<byte> line,
        int expectedSuffixLength)
    {
        if (line.IsEmpty || line.Length > MaxLineLength)
        {
            return false;
        }

        int separator = line.IndexOf((byte)':');
        if (separator != expectedSuffixLength || separator == line.Length - 1)
        {
            return false;
        }

        ReadOnlySpan<byte> suffix = line[..separator];
        foreach (byte value in suffix)
        {
            if (!IsAsciiHexDigit(value))
            {
                return false;
            }
        }

        return TryParseCount(line[(separator + 1)..]);
    }

    private static bool IsAsciiHexDigit(byte value) =>
        value is >= (byte)'0' and <= (byte)'9'
            or >= (byte)'A' and <= (byte)'F'
            or >= (byte)'a' and <= (byte)'f';

    private static bool TryParseCount(ReadOnlySpan<byte> value)
    {
        if (value.IsEmpty)
        {
            return false;
        }

        int count = 0;
        foreach (byte digit in value)
        {
            if (digit is < (byte)'0' or > (byte)'9')
            {
                return false;
            }

            int numeric = digit - (byte)'0';
            if (count > (int.MaxValue - numeric) / 10)
            {
                return false;
            }

            count = (count * 10) + numeric;
        }

        return true;
    }
}
