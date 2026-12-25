using BreachScreening.Password;

namespace BreachScreening.Password.Hibp.Tests;

public sealed class PasswordScreeningResultTests
{
    [Fact]
    public void NotBreached_HasExpectedShape()
    {
        PasswordScreeningResult result = PasswordScreeningResult.NotBreached;

        Assert.Equal(PasswordScreeningStatus.NotBreached, result.Status);
        Assert.Equal(0, result.Occurrences);
        Assert.Null(result.FailureReason);
        Assert.False(result.IsBreached);
    }

    [Fact]
    public void NoDecision_HasExpectedShape()
    {
        PasswordScreeningResult result = PasswordScreeningResult.NoDecision;

        Assert.Equal(PasswordScreeningStatus.NoDecision, result.Status);
        Assert.Equal(0, result.Occurrences);
        Assert.Null(result.FailureReason);
        Assert.False(result.IsBreached);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public void NotVerified_RejectsMissingFailureReason(string? failureReason)
    {
        if (failureReason is null)
        {
            var nullException = Assert.Throws<ArgumentNullException>(
                () => PasswordScreeningResult.NotVerified(failureReason!));
            Assert.Equal("failureReason", nullException.ParamName);
        }
        else
        {
            var exception = Assert.Throws<ArgumentException>(
                () => PasswordScreeningResult.NotVerified(failureReason));
            Assert.Equal("failureReason", exception.ParamName);
        }
    }

    [Theory]
    [InlineData(PasswordScreeningFailureReasons.Timeout)]
    [InlineData(PasswordScreeningFailureReasons.Unavailable)]
    [InlineData(PasswordScreeningFailureReasons.InvalidResponse)]
    [InlineData(PasswordScreeningFailureReasons.RateLimited)]
    public void NotVerified_PreservesFailureReasonAndHasNoOccurrences(string failureReason)
    {
        PasswordScreeningResult result = PasswordScreeningResult.NotVerified(failureReason);

        Assert.Equal(PasswordScreeningStatus.NotVerified, result.Status);
        Assert.Equal(0, result.Occurrences);
        Assert.Equal(failureReason, result.FailureReason);
        Assert.False(result.IsBreached);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(int.MinValue)]
    public void Breached_RejectsNonPositiveOccurrences(int occurrences)
    {
        var exception = Assert.Throws<ArgumentOutOfRangeException>(
            () => PasswordScreeningResult.Breached(occurrences));

        Assert.Equal("occurrences", exception.ParamName);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(42)]
    [InlineData(int.MaxValue)]
    public void Breached_PreservesOccurrencesAndHasNoFailureReason(int occurrences)
    {
        PasswordScreeningResult result = PasswordScreeningResult.Breached(occurrences);

        Assert.Equal(PasswordScreeningStatus.Breached, result.Status);
        Assert.Equal(occurrences, result.Occurrences);
        Assert.Null(result.FailureReason);
        Assert.True(result.IsBreached);
    }
}
