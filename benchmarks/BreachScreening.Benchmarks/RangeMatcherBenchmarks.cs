using System.Text;
using BenchmarkDotNet.Attributes;
using BreachScreening.Password;
using BreachScreening.Password.Hibp.Internal;

namespace BreachScreening.Benchmarks;

[MemoryDiagnoser]
public class RangeMatcherBenchmarks
{
    private const string MatchingSuffix = "1E4C9B93F3F0682250B6CF8331B7EE68FD8";
    private const string PaddingLine = "00000000000000000000000000000000000:0\r\n";

    private readonly HibpRangeSuffixMatcher _matcher = new();
    private byte[] _responseBytes = [];

    [GlobalSetup]
    public void Setup()
    {
        var body = new StringBuilder();
        while (body.Length < 100_000)
        {
            body.Append(PaddingLine);
        }

        body.Append(MatchingSuffix).Append(":3");
        _responseBytes = Encoding.UTF8.GetBytes(body.ToString());
    }

    [Benchmark]
    public async Task<PasswordScreeningResult> Match100KBResponse()
    {
        await using var stream = new MemoryStream(_responseBytes, writable: false);
        return await _matcher.MatchAsync(stream, MatchingSuffix, CancellationToken.None);
    }
}
