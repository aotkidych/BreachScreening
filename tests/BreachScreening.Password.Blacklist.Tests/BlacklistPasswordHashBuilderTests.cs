using BreachScreening.Password.Blacklist.Internal;

namespace BreachScreening.Password.Blacklist.Tests;

public sealed class BlacklistPasswordHashBuilderTests
{
    private const string CustomPassword = "Custom-Blacklist-Password-2026!";

    [Theory]
    [InlineData("password", "ED9B583DE18C089B0DB8522033C7B658A867F74CD48CFAC2CFA9A696F5A13252")]
    [InlineData("pässwörd", "F9D9F300A15F2DBF893F82748F6B29104C433A9384EA4EBDE172425A568D0CA8")]
    public void ComputeHashHex_MatchesExpectedUtf8HmacSha256(string password, string expected)
    {
        Assert.Equal(expected, BlacklistPasswordHashBuilder.ComputeHashHex(password));
    }

    [Fact]
    public void Create_ReturnsEmbeddedHashes_WhenPasswordsAreEmpty()
    {
        HashSet<string> hashes = BlacklistPasswordHashBuilder.Create([]);

        Assert.Equal(1000, hashes.Count);
        Assert.Contains(BlacklistPasswordHashBuilder.ComputeHashHex("password"), hashes);
    }

    [Fact]
    public void Create_IncludesAdditionalPasswordsAndIgnoresEmptyEntries()
    {
        HashSet<string> hashes = BlacklistPasswordHashBuilder.Create([CustomPassword, ""]);

        Assert.Equal(1001, hashes.Count);
        Assert.Contains(BlacklistPasswordHashBuilder.ComputeHashHex(CustomPassword), hashes);
        Assert.Contains(BlacklistPasswordHashBuilder.ComputeHashHex("password"), hashes);
        Assert.DoesNotContain(BlacklistPasswordHashBuilder.ComputeHashHex(""), hashes);
    }

    [Fact]
    public void Create_DoesNotMutateEmbeddedHashes()
    {
        HashSet<string> withAdditional = BlacklistPasswordHashBuilder.Create([CustomPassword]);
        HashSet<string> embedded = BlacklistPasswordHashBuilder.Create([]);

        Assert.Equal(1001, withAdditional.Count);
        Assert.Equal(1000, embedded.Count);
        Assert.DoesNotContain(BlacklistPasswordHashBuilder.ComputeHashHex(CustomPassword), embedded);
    }
}
