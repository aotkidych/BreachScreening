using BreachScreening.Password.Hibp.Internal.PasswordHashing;

namespace BreachScreening.Password.Hibp.Tests.Internal;

public sealed class Sha1PasswordHasherTests
{
    [Theory]
    [InlineData("", "DA39A3EE5E6B4B0D3255BFEF95601890AFD80709")]
    [InlineData("abc", "A9993E364706816ABA3E25717850C26C9CD0D89D")]
    [InlineData("password", "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8")]
    [InlineData("123456", "7C4A8D09CA3762AF61E59520943DC26494F8941B")]
    [InlineData("Password", "8BE3C943B1609FFFBFC51AAD666D0A04ADF83C9D")]
    [InlineData("pässwörd", "F517DDF1D32A112FF1AD55C66D1B12CB38E7E8F7")]
    [InlineData("\u5bc6\u7801", "C839A8FF17885AF0B098662CCC3AC5E3111B3B3B")]
    [InlineData("\U0001F510", "0E524B4DA8A9E64C1380ACAAAF3CB03FAC830CDB")]
    [InlineData("p\u00e4ssw\u00f6rd\U0001F600", "39726414CBB541D559ABC64540D37B663BCC75DE")]
    public void ComputeHashHex_ReturnsExpectedUppercaseSha1Hex(string password, string expected)
    {
        var hasher = new Sha1PasswordHasher();

        string actual = hasher.ComputeHashHex(password);

        Assert.Equal(expected, actual);
        Assert.Equal(40, actual.Length);
        Assert.Equal(40, Sha1PasswordHasher.HashHexLength);
    }

    [Fact]
    public void ComputeHashHex_ThrowsArgumentNullException_WhenPasswordIsNull()
    {
        var hasher = new Sha1PasswordHasher();

        var exception = Assert.Throws<ArgumentNullException>(() => hasher.ComputeHashHex(null!));

        Assert.Equal("password", exception.ParamName);
    }

    [Fact]
    public void ComputeHashHex_AcceptsPasswordAtMaxLength()
    {
        var hasher = new Sha1PasswordHasher();

        string actual = hasher.ComputeHashHex(
            new string('a', BreachScreening.Password.PasswordScreeningContext.MaxPasswordLength));

        Assert.Equal(40, actual.Length);
    }

    [Fact]
    public void ComputeHashHex_ThrowsArgumentOutOfRangeException_WhenPasswordExceedsMaxLength()
    {
        var hasher = new Sha1PasswordHasher();

        var exception = Assert.Throws<ArgumentOutOfRangeException>(
            () => hasher.ComputeHashHex(
                new string('a', BreachScreening.Password.PasswordScreeningContext.MaxPasswordLength + 1)));

        Assert.Equal("password", exception.ParamName);
    }
}
