namespace BreachScreening.Password.Hibp.Internal;

internal static class LineBreak
{
    private const char CarriageReturn = '\r';
    private const char LineFeed = '\n';
    private const byte CarriageReturnByte = (byte)CarriageReturn;
    private const byte LineFeedByte = (byte)LineFeed;

    internal static bool IsLineBreak(char value) =>
        value is CarriageReturn or LineFeed;

    internal static bool IsLineBreak(byte value) =>
        value is CarriageReturnByte or LineFeedByte;

    internal static int IndexOfLineBreak(ReadOnlySpan<char> value) =>
        value.IndexOfAny(CarriageReturn, LineFeed);

    internal static int IndexOfLineBreak(ReadOnlySpan<byte> value) =>
        value.IndexOfAny(CarriageReturnByte, LineFeedByte);

    internal static ReadOnlySpan<char> TakeNextLine(ref ReadOnlySpan<char> remaining)
    {
        int end = IndexOfLineBreak(remaining);
        if (end < 0)
        {
            ReadOnlySpan<char> line = remaining;
            remaining = default;
            return line;
        }

        ReadOnlySpan<char> current = remaining[..end];
        remaining = remaining[(end + 1)..];
        return current;
    }

    internal static ReadOnlySpan<byte> TakeNextLine(ref ReadOnlySpan<byte> remaining)
    {
        int end = IndexOfLineBreak(remaining);
        if (end < 0)
        {
            ReadOnlySpan<byte> line = remaining;
            remaining = default;
            return line;
        }

        ReadOnlySpan<byte> current = remaining[..end];
        remaining = remaining[(end + 1)..];
        return current;
    }
}
