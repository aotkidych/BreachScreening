using System.Collections.Frozen;
using System.Globalization;
using BreachScreening.Password.Blacklist.Internal;

namespace BreachScreening.Password.Blacklist.Tests;

public sealed class BlacklistPasswordHashBuilderTests
{
    private const string CustomPassword = "Custom-Blacklist-Password-2026!";

    [Theory]
    [InlineData("password", "9CFA9055952177DA0B120BE86072A8F0")]
    [InlineData("pässwörd", "84B5F5B1D960D198690EF105FC7B18C0")]
    public void ComputeHash_MatchesExpectedXxHash128(string password, string expected)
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
        FrozenSet<UInt128> hashes = BlacklistPasswordHashBuilder.Create([]);

        Assert.Equal(1000, hashes.Count);
        Assert.Contains(BlacklistPasswordHashBuilder.ComputeHash("password"), (IEnumerable<UInt128>)hashes);
    }

    [Fact]
    public void Create_IncludesAdditionalPasswordsAndIgnoresEmptyEntries()
    {
        FrozenSet<UInt128> hashes = BlacklistPasswordHashBuilder.Create([CustomPassword, ""]);

        Assert.Equal(1001, hashes.Count);
        Assert.Contains(BlacklistPasswordHashBuilder.ComputeHash(CustomPassword), (IEnumerable<UInt128>)hashes);
        Assert.Contains(BlacklistPasswordHashBuilder.ComputeHash("password"), (IEnumerable<UInt128>)hashes);
        Assert.DoesNotContain(BlacklistPasswordHashBuilder.ComputeHash(""), (IEnumerable<UInt128>)hashes);
    }

    [Fact]
    public void Create_DeduplicatesAdditionalPasswordsAndPasswordsAlreadyEmbedded()
    {
        FrozenSet<UInt128> hashes = BlacklistPasswordHashBuilder.Create(
            [CustomPassword, CustomPassword, "password", ""]);

        Assert.Equal(1001, hashes.Count);
        Assert.Contains(BlacklistPasswordHashBuilder.ComputeHash(CustomPassword), (IEnumerable<UInt128>)hashes);
        Assert.Contains(BlacklistPasswordHashBuilder.ComputeHash("password"), (IEnumerable<UInt128>)hashes);
    }

    [Fact]
    public void Create_WithOnlyEmptyEntries_ReturnsEmbeddedHashes()
    {
        FrozenSet<UInt128> hashes = BlacklistPasswordHashBuilder.Create(["", "", ""]);

        Assert.Equal(1000, hashes.Count);
        Assert.Contains(BlacklistPasswordHashBuilder.ComputeHash("password"), (IEnumerable<UInt128>)hashes);
        Assert.DoesNotContain(BlacklistPasswordHashBuilder.ComputeHash(""), (IEnumerable<UInt128>)hashes);
    }

    [Fact]
    public void Create_ThrowsArgumentOutOfRangeException_WhenPasswordExceedsMaximumLength()
    {
        string tooLong = new('a', PasswordScreeningContext.MaxPasswordLength + 1);

        var exception = Assert.Throws<ArgumentOutOfRangeException>(
            () => BlacklistPasswordHashBuilder.Create([tooLong]));

        Assert.Contains(
            $"Password must not exceed {PasswordScreeningContext.MaxPasswordLength} characters.",
            exception.Message);
    }

    [Fact]
    public void Create_AcceptsPasswordAtMaximumLength()
    {
        string password = new('a', PasswordScreeningContext.MaxPasswordLength);

        FrozenSet<UInt128> hashes = BlacklistPasswordHashBuilder.Create([password]);

        Assert.Equal(1001, hashes.Count);
        Assert.Contains(BlacklistPasswordHashBuilder.ComputeHash(password), (IEnumerable<UInt128>)hashes);
    }

    [Fact]
    public void ComputeHash_ThrowsArgumentOutOfRangeException_WhenPasswordExceedsMaximumLength()
    {
        string tooLong = new('a', PasswordScreeningContext.MaxPasswordLength + 1);

        Assert.Throws<ArgumentOutOfRangeException>(
            () => BlacklistPasswordHashBuilder.ComputeHash(tooLong));
    }

    [Fact]
    public void Create_DoesNotMutateEmbeddedHashes()
    {
        FrozenSet<UInt128> withAdditional = BlacklistPasswordHashBuilder.Create([CustomPassword]);
        FrozenSet<UInt128> embedded = BlacklistPasswordHashBuilder.Create([]);

        Assert.Equal(1001, withAdditional.Count);
        Assert.Equal(1000, embedded.Count);
        Assert.DoesNotContain(
            BlacklistPasswordHashBuilder.ComputeHash(CustomPassword),
            (IEnumerable<UInt128>)embedded);
        Assert.IsNotType<HashSet<UInt128>>(embedded);
    }
}
