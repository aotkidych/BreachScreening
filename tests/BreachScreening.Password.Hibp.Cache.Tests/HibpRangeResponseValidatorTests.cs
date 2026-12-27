using System.Text;
using BreachScreening.Password.Hibp.Cache.Internal;

namespace BreachScreening.Password.Hibp.Cache.Tests;

public sealed class HibpRangeResponseValidatorTests
{
    private static readonly string ValidSha1Line = $"{new string('A', 35)}:1";

    [Theory]
    [InlineData("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:1")]
    [InlineData("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:0")]
    [InlineData("00000000000000000000000000000000000:2147483647")]
    public void IsCacheableBody_ReturnsTrue_ForValidRangeLine(string body)
    {
        Assert.True(IsCacheable(body, expectedSuffixLength: 35));
    }

    [Fact]
    public void IsCacheableBody_ReturnsTrue_WhenValidLineFollowsBlankAndMalformedLines()
    {
        string body = $"\r\n<p>error</p>\n\nshort:1\r\n{ValidSha1Line}\r\n";

        Assert.True(IsCacheable(body, expectedSuffixLength: 35));
    }

    [Fact]
    public void IsCacheableBody_AcceptsLinesUpTo128Characters_AndRejectsLongerLines()
    {
        Assert.True(IsCacheable($"{new string('A', 126)}:1", expectedSuffixLength: 126));
        Assert.False(IsCacheable($"{new string('A', 127)}:1", expectedSuffixLength: 127));
    }

    [Theory]
    [InlineData("")]
    [InlineData("\r\n\n")]
    [InlineData("not a valid range")]
    [InlineData("<html>error</html>")]
    [InlineData("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")]
    [InlineData("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:")]
    [InlineData("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:12x")]
    [InlineData("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:-1")]
    [InlineData("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:+1")]
    [InlineData("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA: 1")]
    [InlineData("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:2147483648")]
    [InlineData("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:1")]
    [InlineData("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:1")]
    [InlineData("ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ:1")]
    public void IsCacheableBody_ReturnsFalse_ForMalformedBody(string body)
    {
        Assert.False(IsCacheable(body, expectedSuffixLength: 35));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    public void IsCacheableBody_ReturnsFalse_ForInvalidExpectedSuffixLength(int expectedSuffixLength)
    {
        Assert.False(IsCacheable(ValidSha1Line, expectedSuffixLength));
    }

    [Fact]
    public void IsCacheableBody_Stream_ReturnsTrue_WhenValidLineSpansChunksOrEndsAtEof()
    {
        string body = $"{new string('x', 5000)}\n{ValidSha1Line}";

        Assert.True(IsCacheableStream(body, expectedSuffixLength: 35));
    }

    [Fact]
    public void IsCacheableBody_Stream_ReturnsTrue_AfterValidLineFollowedByMoreBody()
    {
        string body = $"{ValidSha1Line}\r\n{new string('x', 5000)}";

        Assert.True(IsCacheableStream(body, expectedSuffixLength: 35));
    }

    [Theory]
    [InlineData(-1)]
    [InlineData(1)]
    public void IsCacheableBody_Stream_ReturnsFalse_WhenExpectedLengthDoesNotMatch(int lengthDelta)
    {
        string body = ValidSha1Line;
        int expectedLength = Encoding.UTF8.GetByteCount(body) + lengthDelta;

        Assert.False(IsCacheableStream(body, expectedSuffixLength: 35, expectedLength));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    public void IsCacheableBody_Stream_ReturnsFalse_ForInvalidExpectedSuffixLength(int expectedSuffixLength)
    {
        Assert.False(IsCacheableStream(ValidSha1Line, expectedSuffixLength));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    public void IsCacheableBody_Stream_ReturnsFalse_ForInvalidExpectedLength(int expectedLength)
    {
        Assert.False(IsCacheableStream(ValidSha1Line, expectedSuffixLength: 35, expectedLength));
    }

    private static bool IsCacheable(string body, int expectedSuffixLength) =>
        HibpRangeResponseValidator.IsCacheableBody(
            Encoding.UTF8.GetBytes(body),
            expectedSuffixLength);

    private static bool IsCacheableStream(
        string body,
        int expectedSuffixLength,
        int? expectedLength = null)
    {
        using var stream = new MemoryStream(Encoding.UTF8.GetBytes(body));
        return HibpRangeResponseValidator.IsCacheableBody(
            stream,
            expectedSuffixLength,
            expectedLength ?? Encoding.UTF8.GetByteCount(body));
    }
}
