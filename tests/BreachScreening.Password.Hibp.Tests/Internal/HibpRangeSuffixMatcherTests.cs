using System.Text;
using BreachScreening.Password;
using BreachScreening.Password.Hibp.Internal;

namespace BreachScreening.Password.Hibp.Tests.Internal;

public sealed class HibpRangeSuffixMatcherTests
{
    private const string DefaultSuffix = "ABCDE";

    [Fact]
    public async Task MatchAsync_ReturnsBreached_WhenSuffixMatchesWithPositiveCount()
    {
        PasswordScreeningResult result = await MatchAsync($"{DefaultSuffix}:3");

        Assert.Equal(PasswordScreeningStatus.Breached, result.Status);
        Assert.True(result.IsBreached);
        Assert.Equal(3, result.Occurrences);
        Assert.Null(result.FailureReason);
    }

    [Theory]
    [InlineData("abcde:7", "ABCDE")]
    [InlineData("ABCDE:7", "abcde")]
    public async Task MatchAsync_MatchesSuffixIgnoringCase(string body, string suffix)
    {
        PasswordScreeningResult result = await MatchAsync(body, suffix);

        Assert.Equal(PasswordScreeningStatus.Breached, result.Status);
        Assert.Equal(7, result.Occurrences);
    }

    [Fact]
    public async Task MatchAsync_ReturnsBreached_WhenPositiveEntryFollowsZeroCountEntry()
    {
        PasswordScreeningResult result = await MatchAsync($"{DefaultSuffix}:0\r\n{DefaultSuffix}:5");

        Assert.Equal(PasswordScreeningStatus.Breached, result.Status);
        Assert.Equal(5, result.Occurrences);
    }

    [Fact]
    public async Task MatchAsync_ReturnsNotBreached_WhenSuffixIsAbsent()
    {
        PasswordScreeningResult result = await MatchAsync($"{DefaultSuffix}:3\r\nFGHIJ:9", "ZZZZZ");

        Assert.Equal(PasswordScreeningStatus.NotBreached, result.Status);
        Assert.False(result.IsBreached);
        Assert.Equal(0, result.Occurrences);
        Assert.Null(result.FailureReason);
    }

    [Fact]
    public async Task MatchAsync_ReturnsNotBreached_WhenMatchingEntryHasZeroCount()
    {
        PasswordScreeningResult result = await MatchAsync($"{DefaultSuffix}:0\r\nFGHIJ:2");

        Assert.Equal(PasswordScreeningStatus.NotBreached, result.Status);
        Assert.Equal(0, result.Occurrences);
        Assert.Null(result.FailureReason);
    }

    [Fact]
    public async Task MatchAsync_FindsMatchAfterNonMatchingAndMalformedLines()
    {
        string body = $"\r\nnot-a-line\r\n:5\r\n{DefaultSuffix}:\r\nABC:5\r\n{DefaultSuffix}:abc\r\n{DefaultSuffix}:12\r\n";
        PasswordScreeningResult result = await MatchAsync(body);

        Assert.Equal(PasswordScreeningStatus.Breached, result.Status);
        Assert.Equal(12, result.Occurrences);
    }

    [Fact]
    public async Task MatchAsync_ReturnsNotBreached_WhenOnlyValidLinesAreForOtherSuffixes()
    {
        string body = $"garbage\r\n:5\r\n{DefaultSuffix}:\r\nABC:5\r\nFGHIJ:2\r\n{DefaultSuffix}:oops";
        PasswordScreeningResult result = await MatchAsync(body);

        Assert.Equal(PasswordScreeningStatus.NotBreached, result.Status);
        Assert.Null(result.FailureReason);
    }

    [Theory]
    [InlineData("")]
    [InlineData("<html><body>oops</body></html>")]
    [InlineData("ABCDE")]
    [InlineData(":5")]
    [InlineData("ABCDE:")]
    [InlineData("ABCDE:abc")]
    [InlineData("ABCDE:-1")]
    [InlineData("ABCDE:+1")]
    [InlineData("ABCDE: 5")]
    [InlineData("ABCDE:5 ")]
    [InlineData("ABCDE:2147483648")]
    [InlineData("ABCDE:1:2")]
    [InlineData("ABC:5")]
    [InlineData("ABCDEF:5")]
    public async Task MatchAsync_ReturnsNotVerifiedInvalidResponse_WhenNoValidEntriesExist(string body)
    {
        PasswordScreeningResult result = await MatchAsync(body);

        Assert.Equal(PasswordScreeningStatus.NotVerified, result.Status);
        Assert.Equal(0, result.Occurrences);
        Assert.Equal(PasswordScreeningFailureReasons.InvalidResponse, result.FailureReason);
    }

    [Fact]
    public async Task MatchAsync_SkipsOverlongLine_AndStillMatchesLaterValidLine()
    {
        string body =
            $"{new string('A', HibpRangeSuffixMatcher.MaxLineLength + 1)}\r\n{DefaultSuffix}:4";

        PasswordScreeningResult result = await MatchAsync(body);

        Assert.Equal(PasswordScreeningStatus.Breached, result.Status);
        Assert.Equal(4, result.Occurrences);
    }

    [Fact]
    public async Task MatchAsync_ReturnsNotVerifiedInvalidResponse_WhenOnlyLineIsOverlong()
    {
        string body = new('A', HibpRangeSuffixMatcher.MaxLineLength + 1);

        PasswordScreeningResult result = await MatchAsync(body);

        Assert.Equal(PasswordScreeningStatus.NotVerified, result.Status);
        Assert.Equal(PasswordScreeningFailureReasons.InvalidResponse, result.FailureReason);
    }

    [Fact]
    public async Task MatchAsync_HandlesCarriageReturnOnlyLineEndings()
    {
        PasswordScreeningResult result = await MatchAsync($"FGHIJ:2\r{DefaultSuffix}:3");

        Assert.Equal(PasswordScreeningStatus.Breached, result.Status);
        Assert.Equal(3, result.Occurrences);
    }

    [Fact]
    public async Task MatchAsync_ReturnsNotVerifiedInvalidResponse_WhenResponseExceedsMaximumLength()
    {
        var body = new StringBuilder();
        while (body.Length <= HibpRangeSuffixMatcher.MaxResponseChars)
        {
            body.Append("FGHIJ:1\r\n");
        }

        PasswordScreeningResult result = await MatchAsync(body.ToString());

        Assert.Equal(PasswordScreeningStatus.NotVerified, result.Status);
        Assert.Equal(PasswordScreeningFailureReasons.InvalidResponse, result.FailureReason);
    }

    [Fact]
    public async Task MatchAsync_LeavesResponseStreamOpen()
    {
        await using var stream = new MemoryStream(Encoding.UTF8.GetBytes($"{DefaultSuffix}:4"));
        var matcher = new HibpRangeSuffixMatcher();

        await matcher.MatchAsync(stream, DefaultSuffix, CancellationToken.None);

        Assert.True(stream.CanRead);
        stream.Position = 0;
        Assert.NotEqual(-1, stream.ReadByte());
    }

    private static async Task<PasswordScreeningResult> MatchAsync(
        string body,
        string suffix = DefaultSuffix,
        CancellationToken cancellationToken = default)
    {
        await using var stream = new MemoryStream(Encoding.UTF8.GetBytes(body));
        var matcher = new HibpRangeSuffixMatcher();

        return await matcher.MatchAsync(stream, suffix, cancellationToken);
    }
}
