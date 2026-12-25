using System.Buffers.Binary;
using System.Globalization;
using BreachScreening.Password.Blacklist.Internal;

namespace BreachScreening.Password.Blacklist.Tests;

public sealed class BlacklistPasswordHashBuilderTests
{
    private const string CustomPassword = "Custom-Blacklist-Password-2026!";

    [Theory]
    [InlineData("password", "5E884898DA28047151D0E56F8DC62927")]
    [InlineData("pässwörd", "46970BEF70ACED8123F0D5D094717E2A")]
    public void ComputeHash_MatchesExpectedTruncatedSha256(string password, string expected)
    {
        UInt128 expectedHash = UInt128.Parse(
            expected,
            NumberStyles.HexNumber,
            CultureInfo.InvariantCulture);

        Assert.Equal(expectedHash, BlacklistPasswordHashBuilder.ComputeHash(password));
    }

    [Fact]
    public void Create_ReturnsEmbeddedHashes_WhenPasswordsAreEmpty()
    {
        HashSet<UInt128> hashes = BlacklistPasswordHashBuilder.Create([]);

        Assert.Equal(1000, hashes.Count);
        Assert.Contains(BlacklistPasswordHashBuilder.ComputeHash("password"), hashes);
    }

    [Fact]
    public void Create_IncludesAdditionalPasswordsAndIgnoresEmptyEntries()
    {
        HashSet<UInt128> hashes = BlacklistPasswordHashBuilder.Create([CustomPassword, ""]);

        Assert.Equal(1001, hashes.Count);
        Assert.Contains(BlacklistPasswordHashBuilder.ComputeHash(CustomPassword), hashes);
        Assert.Contains(BlacklistPasswordHashBuilder.ComputeHash("password"), hashes);
        Assert.DoesNotContain(BlacklistPasswordHashBuilder.ComputeHash(""), hashes);
    }

    [Fact]
    public void Create_DoesNotMutateEmbeddedHashes()
    {
        HashSet<UInt128> withAdditional = BlacklistPasswordHashBuilder.Create([CustomPassword]);
        HashSet<UInt128> embedded = BlacklistPasswordHashBuilder.Create([]);

        Assert.Equal(1001, withAdditional.Count);
        Assert.Equal(1000, embedded.Count);
        Assert.DoesNotContain(BlacklistPasswordHashBuilder.ComputeHash(CustomPassword), embedded);
    }
}
