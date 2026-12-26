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

    private static bool IsCacheable(string body, int expectedSuffixLength) =>
        HibpRangeResponseValidator.IsCacheableBody(
            Encoding.UTF8.GetBytes(body),
            expectedSuffixLength);
}
