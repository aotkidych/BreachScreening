using BreachScreening.Password.Hibp.Internal.PasswordHashing;

namespace BreachScreening.Password.Hibp.Tests.Internal;

public sealed class HibpPasswordHasherFactoryTests
{
    [Fact]
    public void Create_Sha1_ReturnsSha1PasswordHasher()
    {
        IHibpPasswordHasher hasher = HibpPasswordHasherFactory.Create(HibpHashAlgorithm.Sha1);

        Assert.IsType<Sha1PasswordHasher>(hasher);
        Assert.Equal("5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8", hasher.ComputeHashHex("password"));
    }

    [Fact]
    public void Create_Ntlm_ReturnsNtlmPasswordHasher()
    {
        IHibpPasswordHasher hasher = HibpPasswordHasherFactory.Create(HibpHashAlgorithm.Ntlm);

        Assert.IsType<NtlmPasswordHasher>(hasher);
        Assert.Equal("8846F7EAEE8FB117AD06BDD830B7586C", hasher.ComputeHashHex("password"));
    }

    [Theory]
    [InlineData((HibpHashAlgorithm)(-1))]
    [InlineData((HibpHashAlgorithm)2)]
    [InlineData((HibpHashAlgorithm)999)]
    public void Create_UnsupportedAlgorithm_ThrowsArgumentOutOfRangeException(HibpHashAlgorithm algorithm)
    {
        var exception = Assert.Throws<ArgumentOutOfRangeException>(
            () => HibpPasswordHasherFactory.Create(algorithm));

        Assert.Equal("algorithm", exception.ParamName);
        Assert.Contains("Unsupported hash algorithm.", exception.Message);
    }
}
