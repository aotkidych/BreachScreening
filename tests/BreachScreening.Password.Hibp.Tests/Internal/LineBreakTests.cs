using BreachScreening.Password.Hibp.Internal;

namespace BreachScreening.Password.Hibp.Tests.Internal;

public sealed class LineBreakTests
{
    [Theory]
    [InlineData('\r', true)]
    [InlineData('\n', true)]
    [InlineData(' ', false)]
    [InlineData('\0', false)]
    [InlineData('a', false)]
    public void IsLineBreak_Char_IdentifiesCrAndLf(char value, bool expected)
    {
        Assert.Equal(expected, LineBreak.IsLineBreak(value));
    }

    [Theory]
    [InlineData((byte)'\r', true)]
    [InlineData((byte)'\n', true)]
    [InlineData((byte)' ', false)]
    [InlineData((byte)0, false)]
    [InlineData((byte)'a', false)]
    public void IsLineBreak_Byte_IdentifiesCrAndLf(byte value, bool expected)
    {
        Assert.Equal(expected, LineBreak.IsLineBreak(value));
    }

    [Fact]
    public void IndexOfLineBreak_Char_ReturnsFirstLineBreakIndex()
    {
        Assert.Equal(3, LineBreak.IndexOfLineBreak("abc\r\ndef".AsSpan()));
    }

    [Fact]
    public void IndexOfLineBreak_Char_ReturnsMinusOne_WhenNoLineBreakExists()
    {
        Assert.Equal(-1, LineBreak.IndexOfLineBreak("abcdef".AsSpan()));
    }

    [Fact]
    public void IndexOfLineBreak_Byte_ReturnsFirstLineBreakIndex()
    {
        Assert.Equal(3, LineBreak.IndexOfLineBreak("abc\r\ndef"u8));
    }

    [Fact]
    public void IndexOfLineBreak_Byte_ReturnsMinusOne_WhenNoLineBreakExists()
    {
        Assert.Equal(-1, LineBreak.IndexOfLineBreak("abcdef"u8));
    }

    [Fact]
    public void TakeNextLine_Char_ConsumesThroughLineBreaksAndTrailingLine()
    {
        ReadOnlySpan<char> remaining = "abc\r\ndef";

        ReadOnlySpan<char> line = LineBreak.TakeNextLine(ref remaining);
        Assert.Equal("abc", line.ToString());
        Assert.Equal("\ndef", remaining.ToString());

        line = LineBreak.TakeNextLine(ref remaining);
        Assert.Equal(string.Empty, line.ToString());
        Assert.Equal("def", remaining.ToString());

        line = LineBreak.TakeNextLine(ref remaining);
        Assert.Equal("def", line.ToString());
        Assert.True(remaining.IsEmpty);
    }

    [Fact]
    public void TakeNextLine_Char_ReturnsEmptyLineForEmptyInput()
    {
        ReadOnlySpan<char> remaining = default;

        ReadOnlySpan<char> line = LineBreak.TakeNextLine(ref remaining);

        Assert.True(line.IsEmpty);
        Assert.True(remaining.IsEmpty);
    }

    [Fact]
    public void TakeNextLine_Byte_ConsumesThroughLineBreaksAndTrailingLine()
    {
        ReadOnlySpan<byte> remaining = "abc\r\ndef"u8;

        ReadOnlySpan<byte> line = LineBreak.TakeNextLine(ref remaining);
        Assert.Equal("abc"u8.ToArray(), line.ToArray());
        Assert.Equal("\ndef"u8.ToArray(), remaining.ToArray());

        line = LineBreak.TakeNextLine(ref remaining);
        Assert.True(line.IsEmpty);
        Assert.Equal("def"u8.ToArray(), remaining.ToArray());

        line = LineBreak.TakeNextLine(ref remaining);
        Assert.Equal("def"u8.ToArray(), line.ToArray());
        Assert.True(remaining.IsEmpty);
    }

    [Fact]
    public void TakeNextLine_Byte_ReturnsEmptyLineForEmptyInput()
    {
        ReadOnlySpan<byte> remaining = default;

        ReadOnlySpan<byte> line = LineBreak.TakeNextLine(ref remaining);

        Assert.True(line.IsEmpty);
        Assert.True(remaining.IsEmpty);
    }
}
