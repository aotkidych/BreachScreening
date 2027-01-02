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
    [InlineData("\u5bc6\u7801", "F900556F89880C4084E3C644C6C20B9C")]
    [InlineData("\U0001F510", "73B0DE092278D86BD6AAF3FD92F577C3")]
    [InlineData("p\u00e4ssw\u00f6rd\U0001F600", "A395E2E215E896A8EC4B1657B229F081")]
    public void ComputeHashHex_ReturnsExpectedUppercaseNtlmHex(string password, string expected)
    {
        var hasher = new NtlmPasswordHasher();

        string actual = hasher.ComputeHashHex(password);

        Assert.Equal(expected, actual);
        Assert.Equal(32, actual.Length);
        Assert.Equal(32, NtlmPasswordHasher.HashHexLength);
    }

    [Fact]
    public void ComputeHashHex_ThrowsArgumentNullException_WhenPasswordIsNull()
    {
        var hasher = new NtlmPasswordHasher();

        var exception = Assert.Throws<ArgumentNullException>(() => hasher.ComputeHashHex(null!));

        Assert.Equal("password", exception.ParamName);
    }

    [Fact]
    public void ComputeHashHex_AcceptsPasswordAtMaxLength()
    {
        var hasher = new NtlmPasswordHasher();

        string actual = hasher.ComputeHashHex(
            new string('a', BreachScreening.Password.PasswordScreeningContext.MaxPasswordLength));

        Assert.Equal(32, actual.Length);
    }

    [Fact]
    public void ComputeHashHex_ThrowsArgumentOutOfRangeException_WhenPasswordExceedsMaxLength()
    {
        var hasher = new NtlmPasswordHasher();

        var exception = Assert.Throws<ArgumentOutOfRangeException>(
            () => hasher.ComputeHashHex(
                new string('a', BreachScreening.Password.PasswordScreeningContext.MaxPasswordLength + 1)));

        Assert.Equal("password", exception.ParamName);
    }
}
