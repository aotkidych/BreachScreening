using BreachScreening.Password.Hibp.Internal;

namespace BreachScreening.Password.Hibp.Tests.Internal;

public sealed class HibpRangeUriBuilderTests
{
    [Theory]
    [InlineData("https://api.pwnedpasswords.com/", "https://api.pwnedpasswords.com/range/ABCDE")]
    [InlineData("https://api.pwnedpasswords.com", "https://api.pwnedpasswords.com/range/ABCDE")]
    [InlineData("https://api.pwnedpasswords.com/hibp", "https://api.pwnedpasswords.com/hibp/range/ABCDE")]
    [InlineData("https://api.pwnedpasswords.com/hibp/", "https://api.pwnedpasswords.com/hibp/range/ABCDE")]
    [InlineData("https://localhost:8443/proxy/hibp", "https://localhost:8443/proxy/hibp/range/ABCDE")]
    public void Build_Sha1_ResolvesRangeEndpoint(string baseAddress, string expected)
    {
        var builder = new HibpRangeUriBuilder(CreateOptions(baseAddress));

        Uri uri = builder.Build("ABCDE");

        Assert.Equal(expected, uri.AbsoluteUri);
    }

    [Theory]
    [InlineData("https://api.pwnedpasswords.com/", "https://api.pwnedpasswords.com/range/ABCDE?mode=ntlm")]
    [InlineData("https://api.pwnedpasswords.com/hibp", "https://api.pwnedpasswords.com/hibp/range/ABCDE?mode=ntlm")]
    [InlineData("https://api.pwnedpasswords.com/hibp/", "https://api.pwnedpasswords.com/hibp/range/ABCDE?mode=ntlm")]
    public void Build_Ntlm_ResolvesRangeEndpointWithNtlmMode(string baseAddress, string expected)
    {
        var builder = new HibpRangeUriBuilder(
            CreateOptions(baseAddress, HibpHashAlgorithm.Ntlm));

        Uri uri = builder.Build("ABCDE");

        Assert.Equal(expected, uri.AbsoluteUri);
    }

    [Fact]
    public void Constructor_ThrowsArgumentOutOfRangeException_WhenHashAlgorithmIsUnsupported()
    {
        HibpPasswordScreeningOptions options = CreateOptions("https://api.pwnedpasswords.com/");
        options.HashAlgorithm = (HibpHashAlgorithm)999;

        var exception = Assert.Throws<ArgumentOutOfRangeException>(
            () => new HibpRangeUriBuilder(options));

        Assert.Contains("Unsupported hash algorithm.", exception.Message);
    }

    private static HibpPasswordScreeningOptions CreateOptions(
        string baseAddress,
        HibpHashAlgorithm hashAlgorithm = HibpHashAlgorithm.Sha1) => new()
        {
            BaseAddress = new Uri(baseAddress, UriKind.Absolute),
            UserAgent = "BreachScreening.Tests/1.0",
            HashAlgorithm = hashAlgorithm
        };
}
