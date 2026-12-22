using System.Globalization;
using System.Text;
using BreachScreening.Password;
using BreachScreening.Password.Hibp.Internal;
using FsCheck;
using FsCheck.Xunit;

namespace BreachScreening.Password.Hibp.Tests.PropertyBased;

public sealed class HibpRangeSuffixMatcherPropertyTests
{
    [Property(MaxTest = 200)]
    public bool ArbitraryInput_NeverThrows_AndReturnsConsistentResult(string? body, string? suffix)
    {
        PasswordScreeningResult result = Match(body ?? string.Empty, suffix ?? string.Empty);

        return result.Status switch
        {
            PasswordScreeningStatus.Breached =>
                result.Occurrences > 0 && result.FailureReason is null,
            PasswordScreeningStatus.NotBreached =>
                result.Occurrences == 0 && result.FailureReason is null,
            PasswordScreeningStatus.NotVerified =>
                result.Occurrences == 0
                && result.FailureReason == PasswordScreeningFailureReasons.InvalidResponse,
            _ => false
        };
    }

    [Property(MaxTest = 100)]
    public bool BodyWithoutColon_ReturnsInvalidResponse(string? body)
    {
        string sanitized = (body ?? string.Empty).Replace(':', ' ');

        PasswordScreeningResult result = Match(sanitized, "ABCDE");

        return result.Status == PasswordScreeningStatus.NotVerified
            && result.FailureReason == PasswordScreeningFailureReasons.InvalidResponse;
    }

    [Property(MaxTest = 100)]
    public bool GarbageAndOverlongLines_AreSkipped_ValidEntryIsParsed(int seed, int count)
    {
        int positiveCount = checked((int)((count == int.MinValue ? 0L : Math.Abs((long)count)) % 100_000)) + 1;
        int garbageLength = (int)((seed == int.MinValue ? 0L : Math.Abs((long)seed)) % 64);

        var body = new StringBuilder();
        body.Append("garbage without colon\r\n");
        body.Append(new string('#', garbageLength)).Append(":not-a-count\r\n");
        body.Append("ABCDE:999")
            .Append(new string('A', HibpRangeSuffixMatcher.MaxLineLength + 1))
            .Append('\n');
        body.Append("FGHIJ:2\r");
        body.Append(CultureInfo.InvariantCulture, $"ABCDE:{positiveCount}");

        PasswordScreeningResult result = Match(body.ToString(), "ABCDE");

        return result.Status == PasswordScreeningStatus.Breached
            && result.Occurrences == positiveCount;
    }

    [Property(MaxTest = 50)]
    public bool OverlongLineOnly_IsSkipped_AndReturnsInvalidResponse(int seed)
    {
        int extra = (int)((seed == int.MinValue ? 0L : Math.Abs((long)seed)) % 256) + 1;
        string body = "ABCDE:1" + new string('B', HibpRangeSuffixMatcher.MaxLineLength + extra);

        PasswordScreeningResult result = Match(body, "ABCDE");

        return result.Status == PasswordScreeningStatus.NotVerified
            && result.FailureReason == PasswordScreeningFailureReasons.InvalidResponse;
    }

    private static PasswordScreeningResult Match(string body, string suffix)
    {
        using var stream = new MemoryStream(Encoding.UTF8.GetBytes(body));
        return new HibpRangeSuffixMatcher()
            .MatchAsync(stream, suffix, CancellationToken.None)
            .GetAwaiter()
            .GetResult();
    }
}
