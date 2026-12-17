using System.Text;
using BreachScreening.Password.Hibp.Internal.PasswordHashing;

namespace BreachScreening.Password.Hibp.Tests.Internal;

public sealed class Md4Tests
{
    [Theory]
    [InlineData("", "31D6CFE0D16AE931B73C59D7E0C089C0")]
    [InlineData("a", "BDE52CB31DE33E46245E05FBDBD6FB24")]
    [InlineData("abc", "A448017AAF21D8525FC10AE87AA6729D")]
    [InlineData("message digest", "D9130A8164549FE818874806E1C7014B")]
    [InlineData("abcdefghijklmnopqrstuvwxyz", "D79E1C308AA5BBCDEEA8ED63DF412DA9")]
    [InlineData(
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
        "043F8582F241DB351CE627E153E7F0E4")]
    [InlineData(
        "12345678901234567890123456789012345678901234567890123456789012345678901234567890",
        "E33B4DDC9C38F2199C3E7B164FCC0536")]
    public void Hash_ReturnsExpectedRfc1320Vector(string input, string expected)
    {
        byte[] source = Encoding.ASCII.GetBytes(input);
        byte[] destination = new byte[Md4.HashSizeInBytes];

        Md4.Hash(source, destination);

        Assert.Equal(expected, Convert.ToHexString(destination));
    }

    [Fact]
    public void Hash_ThrowsArgumentException_WhenDestinationIsTooSmall()
    {
        byte[] source = Encoding.ASCII.GetBytes("abc");
        byte[] destination = new byte[Md4.HashSizeInBytes - 1];

        var exception = Assert.Throws<ArgumentException>(
            () => Md4.Hash(source, destination));

        Assert.Equal("destination", exception.ParamName);
    }

    [Fact]
    public void Hash_WritesOnlyHashSizeBytes_WhenDestinationIsLarger()
    {
        byte[] source = Encoding.ASCII.GetBytes("abc");
        byte[] destination = new byte[Md4.HashSizeInBytes + 4];
        destination.AsSpan(Md4.HashSizeInBytes).Fill(0xAA);

        Md4.Hash(source, destination);

        Assert.Equal(
            "A448017AAF21D8525FC10AE87AA6729D",
            Convert.ToHexString(destination.AsSpan(0, Md4.HashSizeInBytes)));
        Assert.All(destination.AsSpan(Md4.HashSizeInBytes).ToArray(), b => Assert.Equal(0xAA, b));
    }
}
