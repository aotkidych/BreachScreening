using System.Globalization;
using BreachScreening.Password.Hibp;
using BreachScreening.Password.Hibp.Internal;
using FsCheck;
using FsCheck.Xunit;

namespace BreachScreening.Password.Hibp.Tests.PropertyBased;

public sealed class HibpRangeUriBuilderPropertyTests
{
    [Property(MaxTest = 200)]
    public bool Build_PreservesHostAndAppendsPrefix(bool useNtlm, string? segment, int prefixSeed)
    {
        string sanitizedSegment = new(
            (segment ?? string.Empty)
                .Where(char.IsLetterOrDigit)
                .Take(12)
                .ToArray());
        string baseAddress = sanitizedSegment.Length == 0
            ? "https://example.com/"
            : $"https://example.com/{sanitizedSegment}";
        var options = new HibpPasswordScreeningOptions
        {
            BaseAddress = new Uri(baseAddress),
            HashAlgorithm = useNtlm ? HibpHashAlgorithm.Ntlm : HibpHashAlgorithm.Sha1
        };
        var builder = new HibpRangeUriBuilder(options);
        string prefix = ((uint)prefixSeed % 0xFFFFF).ToString("X5", CultureInfo.InvariantCulture);

        Uri uri = builder.Build(prefix);

        string expectedPath = sanitizedSegment.Length == 0
            ? $"/range/{prefix}"
            : $"/{sanitizedSegment}/range/{prefix}";
        string expectedQuery = useNtlm ? "?mode=ntlm" : string.Empty;

        return uri.IsAbsoluteUri
            && uri.Scheme == Uri.UriSchemeHttps
            && uri.Host == "example.com"
            && uri.AbsolutePath == expectedPath
            && uri.Query == expectedQuery;
    }
}
