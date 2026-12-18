using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using BreachScreening.Password;
using BreachScreening.Password.Hibp.Internal;

namespace BreachScreening.Password.Hibp.Tests.Contract;

public sealed class HibpRangeResponseContractTests
{
    private const string Sha1Suffix = "1E4C9B93F3F0682250B6CF8331B7EE68FD8";
    private const string NtlmSuffix = "7EAEE8FB117AD06BDD830B7586C";

    [Fact]
    public async Task PaddedSha1Fixture_MatchesSuffixAndIncludesZeroCountPaddingEntries()
    {
        byte[] fixture = LoadFixture("5BAA6-padded.txt");
        string body = Encoding.UTF8.GetString(fixture);
        string[] lines = SplitLines(body);
        // Line counts are stable across Git CRLF/LF checkout normalization.
        Assert.True(lines.Length > 1000);
        Assert.All(lines, line => Assert.Matches(new Regex("^[0-9A-F]{35}:[0-9]+$"), line));
        Assert.Contains(lines, line => line.EndsWith(":0", StringComparison.Ordinal));
        int expectedCount = GetExpectedCount(lines, Sha1Suffix);

        PasswordScreeningResult result = await MatchAsync(fixture, Sha1Suffix);

        Assert.Equal(PasswordScreeningStatus.Breached, result.Status);
        Assert.Equal(expectedCount, result.Occurrences);
    }

    [Fact]
    public async Task UnpaddedSha1Fixture_MatchesSuffixWithoutPaddingEntries()
    {
        byte[] fixture = LoadFixture("5BAA6-unpadded.txt");
        string body = Encoding.UTF8.GetString(fixture);
        string[] lines = SplitLines(body);
        Assert.All(lines, line => Assert.Matches(new Regex("^[0-9A-F]{35}:[0-9]+$"), line));
        Assert.DoesNotContain(lines, line => line.EndsWith(":0", StringComparison.Ordinal));
        int expectedCount = GetExpectedCount(lines, Sha1Suffix);

        PasswordScreeningResult result = await MatchAsync(fixture, Sha1Suffix);

        Assert.Equal(PasswordScreeningStatus.Breached, result.Status);
        Assert.Equal(expectedCount, result.Occurrences);
    }

    [Fact]
    public async Task NtlmModeFixture_Uses27CharacterSuffixesAndMatchesNtlmSuffix()
    {
        byte[] fixture = LoadFixture("8846F-ntlm-padded.txt");
        string body = Encoding.UTF8.GetString(fixture);
        string[] lines = SplitLines(body);
        Assert.All(lines, line => Assert.Matches(new Regex("^[0-9A-F]{27}:[0-9]+$"), line));
        Assert.Contains(lines, line => line.EndsWith(":0", StringComparison.Ordinal));
        int expectedCount = GetExpectedCount(lines, NtlmSuffix);

        PasswordScreeningResult result = await MatchAsync(fixture, NtlmSuffix);

        Assert.Equal(PasswordScreeningStatus.Breached, result.Status);
        Assert.Equal(expectedCount, result.Occurrences);
    }

    private static async Task<PasswordScreeningResult> MatchAsync(byte[] fixture, string suffix)
    {
        await using var stream = new MemoryStream(fixture);
        return await new HibpRangeSuffixMatcher()
            .MatchAsync(stream, suffix, CancellationToken.None);
    }

    private static byte[] LoadFixture(string fileName) =>
        File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, "Fixtures", "Hibp", fileName));

    private static string[] SplitLines(string body) =>
        body.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries);

    private static int GetExpectedCount(string[] lines, string suffix)
    {
        string prefix = $"{suffix}:";
        string? line = lines.FirstOrDefault(
            candidate => candidate.StartsWith(prefix, StringComparison.OrdinalIgnoreCase));
        Assert.NotNull(line);
        int count = int.Parse(line[(prefix.Length)..], NumberStyles.None, CultureInfo.InvariantCulture);
        Assert.True(count > 0);
        return count;
    }
}
