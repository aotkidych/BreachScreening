using BreachScreening.Password;
using BreachScreening.Password.Hibp.Internal;

namespace BreachScreening.Password.Hibp.Tests.Internal;

public sealed class SuffixMatchStateTests
{
    private const string Suffix = "ABCDE";

    [Fact]
    public void TryAppend_BuffersLineAcrossChunks_AndCompleteDetectsMatch()
    {
        var state = new SuffixMatchState(Suffix);

        Assert.True(state.TryAppend("ABC".AsSpan()));
        Assert.True(state.TryAppend("DE:4".AsSpan()));
        Assert.True(state.TryAppend("\r\n".AsSpan()));

        PasswordScreeningResult result = state.Complete();

        Assert.Equal(PasswordScreeningStatus.Breached, result.Status);
        Assert.Equal(4, result.Occurrences);
    }

    [Fact]
    public void Complete_ProcessesFinalLineWithoutTrailingLineBreak()
    {
        var state = new SuffixMatchState(Suffix);

        Assert.True(state.TryAppend("FGHIJ:1\nABCDE:6".AsSpan()));

        PasswordScreeningResult result = state.Complete();

        Assert.Equal(PasswordScreeningStatus.Breached, result.Status);
        Assert.Equal(6, result.Occurrences);
    }

    [Fact]
    public void Complete_ReturnsInvalidResponse_WhenNoValidLinesWereAppended()
    {
        var state = new SuffixMatchState(Suffix);

        Assert.True(state.TryAppend("<html>error</html>".AsSpan()));

        PasswordScreeningResult result = state.Complete();

        Assert.Equal(PasswordScreeningStatus.NotVerified, result.Status);
        Assert.Equal(PasswordScreeningFailureReasons.InvalidResponse, result.FailureReason);
    }

    [Fact]
    public void TryAppend_ReturnsFalse_WhenAppendingExceedsMaxResponseChars()
    {
        var state = new SuffixMatchState(Suffix);
        char[] chunk = new char[HibpRangeSuffixMatcher.MaxResponseChars];
        Array.Fill(chunk, 'A');

        Assert.True(state.TryAppend(chunk.AsSpan()));
        Assert.False(state.TryAppend("B".AsSpan()));
    }

    [Fact]
    public void TryAppend_StillEnforcesMaxResponseChars_AfterMatch()
    {
        var state = new SuffixMatchState(Suffix);
        const string matchLine = "ABCDE:2\n";
        char[] padding = new char[HibpRangeSuffixMatcher.MaxResponseChars - matchLine.Length];
        Array.Fill(padding, 'A');

        Assert.True(state.TryAppend(matchLine.AsSpan()));
        Assert.True(state.TryAppend(padding.AsSpan()));
        Assert.False(state.TryAppend("!".AsSpan()));

        PasswordScreeningResult result = state.Complete();

        Assert.Equal(PasswordScreeningStatus.Breached, result.Status);
        Assert.Equal(2, result.Occurrences);
    }
}
