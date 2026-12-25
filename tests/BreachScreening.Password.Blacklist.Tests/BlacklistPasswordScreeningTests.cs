using BreachScreening.Password.Blacklist.Internal;
using Microsoft.Extensions.DependencyInjection;

namespace BreachScreening.Password.Blacklist.Tests;

public sealed class BlacklistPasswordScreeningTests
{
    private const string SafePassword = "BreachScreening-Safe-Not-In-Top-1000-2026!";

    [Theory]
    [InlineData("password")]
    [InlineData("123456")]
    [InlineData("qwerty")]
    public async Task ScreenAsync_ReturnsBreachedWithOneOccurrence_WhenPasswordIsInEmbeddedList(
        string password)
    {
        var provider = new BlacklistPasswordScreeningProvider();

        PasswordScreeningResult result = await provider.ScreenAsync(
            new PasswordScreeningContext(password));

        Assert.Equal(PasswordScreeningStatus.Breached, result.Status);
        Assert.Equal(1, result.Occurrences);
        Assert.Null(result.FailureReason);
    }

    [Fact]
    public async Task ScreenAsync_ReturnsNoDecision_WhenPasswordIsNotInEmbeddedList()
    {
        var provider = new BlacklistPasswordScreeningProvider();

        PasswordScreeningResult result = await provider.ScreenAsync(
            new PasswordScreeningContext(SafePassword));

        Assert.Same(PasswordScreeningResult.NoDecision, result);
    }

    [Fact]
    public async Task ScreenAsync_ThrowsOperationCanceledException_WhenTokenIsCanceled()
    {
        var provider = new BlacklistPasswordScreeningProvider();
        using var cts = new CancellationTokenSource();
        cts.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => provider.ScreenAsync(new PasswordScreeningContext("password"), cts.Token));
    }

    [Fact]
    public async Task ScreenAsync_ThrowsArgumentNullException_WhenContextIsNull()
    {
        var provider = new BlacklistPasswordScreeningProvider();

        await Assert.ThrowsAsync<ArgumentNullException>(
            () => provider.ScreenAsync(null!));
    }

    [Fact]
    public void EmbeddedCommonPasswordHashes_HasExpectedShape()
    {
        string[] hashes = EmbeddedCommonPasswordHashes.HmacSha256Hex;

        Assert.Equal(1000, hashes.Length);
        Assert.Equal(1000, hashes.Distinct(StringComparer.Ordinal).Count());
        Assert.All(hashes, hash =>
        {
            Assert.Equal(64, hash.Length);
            Assert.All(hash, character => Assert.True(Uri.IsHexDigit(character)));
        });
        Assert.Equal(hashes.OrderBy(static hash => hash, StringComparer.Ordinal), hashes);
    }

    [Fact]
    public async Task AddBlacklistPasswordScreening_RegistersProviderAndComposite_Idempotently()
    {
        var services = new ServiceCollection();
        services.AddBlacklistPasswordScreening();
        services.AddBlacklistPasswordScreening();

        await using ServiceProvider provider = services.BuildServiceProvider();

        Assert.Single(provider.GetServices<IPasswordScreeningProvider>());
        IPasswordScreeningService service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult blocked = await service.ScreenAsync(
            new PasswordScreeningContext("password"));
        PasswordScreeningResult allowed = await service.ScreenAsync(
            new PasswordScreeningContext(SafePassword));

        Assert.Equal(PasswordScreeningStatus.Breached, blocked.Status);
        Assert.Equal(1, blocked.Occurrences);
        Assert.Same(PasswordScreeningResult.NotBreached, allowed);
    }

    [Fact]
    public async Task AddBlacklistPasswordScreening_ContinuesToLaterProvider_OnMiss()
    {
        var fallback = new StubProvider(PasswordScreeningResult.Breached(7));
        var services = new ServiceCollection();
        services.AddBlacklistPasswordScreening();
        services.AddSingleton<IPasswordScreeningProvider>(fallback);

        await using ServiceProvider provider = services.BuildServiceProvider();
        IPasswordScreeningService service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult blocked = await service.ScreenAsync(
            new PasswordScreeningContext("password"));
        Assert.Equal(PasswordScreeningStatus.Breached, blocked.Status);
        Assert.Equal(1, blocked.Occurrences);
        Assert.Equal(0, fallback.CallCount);

        PasswordScreeningResult next = await service.ScreenAsync(
            new PasswordScreeningContext(SafePassword));
        Assert.Equal(PasswordScreeningStatus.Breached, next.Status);
        Assert.Equal(7, next.Occurrences);
        Assert.Equal(1, fallback.CallCount);
    }

    [Fact]
    public void AddBlacklistPasswordScreening_ThrowsArgumentNullException_WhenServicesIsNull()
    {
        IServiceCollection? services = null;

        Assert.Throws<ArgumentNullException>(
            () => services!.AddBlacklistPasswordScreening());
    }

    private sealed class StubProvider(PasswordScreeningResult result) : IPasswordScreeningProvider
    {
        public int CallCount { get; private set; }

        public Task<PasswordScreeningResult> ScreenAsync(
            PasswordScreeningContext context,
            CancellationToken cancellationToken = default)
        {
            CallCount++;
            return Task.FromResult(result);
        }
    }
}
