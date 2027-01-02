using System.Text;
using BreachScreening.Password;
using BreachScreening.Password.Hibp.Internal;
using Xunit.Abstractions;

namespace BreachScreening.Password.Hibp.Tests.Contract;

[CollectionDefinition("HibpAllocationGuardrail", DisableParallelization = true)]
public sealed class HibpAllocationGuardrailCollection;

[Collection("HibpAllocationGuardrail")]
public sealed class AllocationGuardrailTests(ITestOutputHelper output)
{
    private const string MatchingSuffix = "1E4C9B93F3F0682250B6CF8331B7EE68FD8";
    private const long AllocationBoundBytes = 64 * 1024;

    [Fact]
    public void MatchAsync_AtMaximumResponseSize_AllocatesUnderFixedBound()
    {
        string body = BuildMaximumSizePaddedBody();
        Assert.Equal(HibpRangeSuffixMatcher.MaxResponseChars, body.Length);
        byte[] bytes = Encoding.UTF8.GetBytes(body);

        // Warm up JIT and static state before measuring.
        PasswordScreeningResult warmup = Parse(bytes);
        Assert.Equal(PasswordScreeningStatus.Breached, warmup.Status);

        long before = GC.GetTotalAllocatedBytes(precise: true);
        PasswordScreeningResult result = Parse(bytes);
        long allocated = GC.GetTotalAllocatedBytes(precise: true) - before;

        output.WriteLine($"Maximum-size body parse allocated {allocated} bytes.");
        Assert.Equal(PasswordScreeningStatus.Breached, result.Status);
        Assert.Equal(1, result.Occurrences);
        Assert.True(
            allocated < AllocationBoundBytes,
            $"Parsing a {HibpRangeSuffixMatcher.MaxResponseChars}-char body allocated " +
            $"{allocated} bytes, exceeding the {AllocationBoundBytes}-byte guardrail.");
    }

    private static PasswordScreeningResult Parse(byte[] bytes)
    {
        using var stream = new MemoryStream(bytes, writable: false);
        return new HibpRangeSuffixMatcher()
            .MatchAsync(stream, MatchingSuffix, CancellationToken.None)
            .GetAwaiter()
            .GetResult();
    }

    private static string BuildMaximumSizePaddedBody()
    {
        const string matchingLine = MatchingSuffix + ":1\n";
        const string paddingLine = "00000000000000000000000000000000000:0\n";
        var builder = new StringBuilder(HibpRangeSuffixMatcher.MaxResponseChars);
        builder.Append(matchingLine);
        while (builder.Length + paddingLine.Length <= HibpRangeSuffixMatcher.MaxResponseChars)
        {
            builder.Append(paddingLine);
        }

        int remainder = HibpRangeSuffixMatcher.MaxResponseChars - builder.Length;
        if (remainder > 0)
        {
            builder.Append('A', remainder);
        }

        return builder.ToString();
    }
}
