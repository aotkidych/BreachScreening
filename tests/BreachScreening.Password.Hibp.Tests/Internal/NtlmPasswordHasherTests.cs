using BreachScreening.Password.Hibp.Internal.PasswordHashing;

namespace BreachScreening.Password.Hibp.Tests.Internal;

public sealed class NtlmPasswordHasherTests
{
    [Theory]
    [InlineData("", "31D6CFE0D16AE931B73C59D7E0C089C0")]
    [InlineData("abc", "E0FBA38268D0EC66EF1CB452D5885E53")]
    [InlineData("password", "8846F7EAEE8FB117AD06BDD830B7586C")]
    [InlineData("123456", "32ED87BDB5FDC5E9CBA88547376818D4")]
    [InlineData("Password", "A4F49C406510BDCAB6824EE7C30FD852")]
    [InlineData("pässwörd", "0553152250AC01ADB4213CB9938663E4")]
    public void ComputeHashHex_ReturnsExpectedUppercaseNtlmHex(string password, string expected)
    {
        var hasher = new NtlmPasswordHasher();

        string actual = hasher.ComputeHashHex(password);

        Assert.Equal(expected, actual);
        Assert.Equal(NtlmPasswordHasher.HashHexLength, actual.Length);
    }

    [Fact]
    public void ComputeHashHex_ThrowsArgumentNullException_WhenPasswordIsNull()
    {
        var hasher = new NtlmPasswordHasher();

        Assert.Throws<ArgumentNullException>(() => hasher.ComputeHashHex(null!));
    }
}
