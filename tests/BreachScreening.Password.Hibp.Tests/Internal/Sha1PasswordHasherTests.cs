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
    public void ComputeHashHex_ReturnsExpectedUppercaseSha1Hex(string password, string expected)
    {
        var hasher = new Sha1PasswordHasher();

        string actual = hasher.ComputeHashHex(password);

        Assert.Equal(expected, actual);
        Assert.Equal(Sha1PasswordHasher.HashHexLength, actual.Length);
    }

    [Fact]
    public void ComputeHashHex_ThrowsArgumentNullException_WhenPasswordIsNull()
    {
        var hasher = new Sha1PasswordHasher();

        Assert.Throws<ArgumentNullException>(() => hasher.ComputeHashHex(null!));
    }
}
