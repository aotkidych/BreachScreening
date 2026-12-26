using System.Buffers.Binary;
using BreachScreening.Password.Blacklist.Internal;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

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
        using Stream stream = typeof(BlacklistPasswordHashBuilder).Assembly
            .GetManifestResourceStream(BlacklistPasswordHashBuilder.EmbeddedHashesResourceName)
            ?? throw new InvalidOperationException("Embedded hashes resource was not found.");
        byte[] bytes = new byte[stream.Length];
        stream.ReadExactly(bytes);
        Assert.Equal(1000 * 16, bytes.Length);

        var hashes = new UInt128[1000];
        for (int index = 0; index < hashes.Length; index++)
        {
            hashes[index] = BinaryPrimitives.ReadUInt128BigEndian(
                bytes.AsSpan(index * 16, 16));
        }

        Assert.Equal(1000, hashes.Distinct().Count());
        Assert.Equal(hashes.Order(), hashes);
    }

    [Fact]
    public async Task AddBlacklistPasswordScreening_RegistersProviderAndComposite_Idempotently()
    {
        var services = new ServiceCollection();
        services.AddBlacklistPasswordScreening();
        services.AddBlacklistPasswordScreening();

        await using ServiceProvider provider = services.BuildServiceProvider();

        Assert.Single(provider.GetServices<IPasswordScreeningProvider>());
        Assert.Single(provider.GetServices<IPasswordScreeningService>());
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

    [Fact]
    public void AddBlacklistPasswordScreening_ThrowsArgumentNullException_WhenConfigureOptionsIsNull()
    {
        var services = new ServiceCollection();

        Assert.Throws<ArgumentNullException>(
            () => services.AddBlacklistPasswordScreening(
                (Action<BlacklistPasswordScreeningOptions>)null!));
    }

    [Fact]
    public void AddBlacklistPasswordScreening_RegistersOptionsValidator_Idempotently()
    {
        var services = new ServiceCollection();
        services.AddBlacklistPasswordScreening();
        services.AddBlacklistPasswordScreening();

        using ServiceProvider provider = services.BuildServiceProvider();

        Assert.Single(
            provider.GetServices<IValidateOptions<BlacklistPasswordScreeningOptions>>(),
            validator => validator is BlacklistPasswordScreeningOptionsValidator);
    }

    [Fact]
    public async Task AddBlacklistPasswordScreening_WithConfigureOptions_LoadsConfiguredOptions()
    {
        var services = new ServiceCollection();
        services.AddBlacklistPasswordScreening(options =>
            options.AdditionalPasswords = new[] { SafePassword });

        await using ServiceProvider provider = services.BuildServiceProvider();
        IOptions<BlacklistPasswordScreeningOptions> options =
            provider.GetRequiredService<IOptions<BlacklistPasswordScreeningOptions>>();
        provider.GetRequiredService<IStartupValidator>().Validate();
        IPasswordScreeningService service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult blocked = await service.ScreenAsync(
            new PasswordScreeningContext(SafePassword));

        Assert.Equal(new[] { SafePassword }, options.Value.AdditionalPasswords);
        Assert.Equal(PasswordScreeningStatus.Breached, blocked.Status);
        Assert.Equal(1, blocked.Occurrences);
    }

    [Fact]
    public void AddBlacklistPasswordScreening_ValidatesOptionsOnStart()
    {
        var services = new ServiceCollection();
        services.AddBlacklistPasswordScreening(options =>
            options.AdditionalPasswords = new string[] { "safe", null! });

        using ServiceProvider provider = services.BuildServiceProvider();
        IStartupValidator startupValidator = provider.GetRequiredService<IStartupValidator>();

        OptionsValidationException exception = Assert.Throws<OptionsValidationException>(
            () => startupValidator.Validate());
        Assert.Contains("Additional passwords must not contain null values", exception.Message);
    }

    [Fact]
    public void AddBlacklistPasswordScreening_ResolvingService_FailsValidation_WhenAdditionalPasswordsIsNull() =>
        AssertServiceResolutionFails(
            options => options.AdditionalPasswords = null!,
            "AdditionalPasswords must not be null.");

    [Fact]
    public void AddBlacklistPasswordScreening_ResolvingService_FailsValidation_WhenAdditionalPasswordIsNull() =>
        AssertServiceResolutionFails(
            options => options.AdditionalPasswords = new string[] { "safe", null! },
            "Additional passwords must not contain null values");

    [Fact]
    public void AddBlacklistPasswordScreening_ResolvingService_FailsValidation_WhenAdditionalPasswordIsTooLong() =>
        AssertServiceResolutionFails(
            options => options.AdditionalPasswords = new[]
            {
                new string('a', PasswordScreeningContext.MaxPasswordLength + 1)
            },
            "exceeds the maximum supported length");

    [Fact]
    public void AddBlacklistPasswordScreening_ResolvingService_FailsValidation_WhenAdditionalPasswordsExceedMaximum() =>
        AssertServiceResolutionFails(
            options => options.AdditionalPasswords = Enumerable.Repeat(
                "",
                BlacklistPasswordScreeningOptions.MaxAdditionalPasswords + 1).ToArray(),
            "AdditionalPasswords must not contain more than");

    [Fact]
    public async Task AddBlacklistPasswordScreening_DeduplicatesAdditionalAndEmbeddedPasswords()
    {
        const string customPassword = "Custom-Blacklist-Password-2026!";
        var services = new ServiceCollection();
        services.AddBlacklistPasswordScreening(options =>
            options.AdditionalPasswords = new List<string>
            {
                customPassword,
                customPassword,
                "password",
                ""
            });

        await using ServiceProvider provider = services.BuildServiceProvider();
        IPasswordScreeningService service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult custom = await service.ScreenAsync(
            new PasswordScreeningContext(customPassword));
        PasswordScreeningResult embedded = await service.ScreenAsync(
            new PasswordScreeningContext("password"));
        PasswordScreeningResult unknown = await service.ScreenAsync(
            new PasswordScreeningContext(SafePassword));

        Assert.Equal(PasswordScreeningStatus.Breached, custom.Status);
        Assert.Equal(1, custom.Occurrences);
        Assert.Equal(PasswordScreeningStatus.Breached, embedded.Status);
        Assert.Equal(1, embedded.Occurrences);
        Assert.Same(PasswordScreeningResult.NotBreached, unknown);
    }

    [Fact]
    public async Task AddBlacklistPasswordScreening_LoadsSeparatelyConfiguredOptions()
    {
        var services = new ServiceCollection();
        services.AddBlacklistPasswordScreening();
        services.Configure<BlacklistPasswordScreeningOptions>(options =>
            options.AdditionalPasswords = new[] { SafePassword });

        await using ServiceProvider provider = services.BuildServiceProvider();
        IPasswordScreeningService service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult blocked = await service.ScreenAsync(
            new PasswordScreeningContext(SafePassword));

        Assert.Equal(PasswordScreeningStatus.Breached, blocked.Status);
        Assert.Equal(1, blocked.Occurrences);
    }

    [Fact]
    public async Task AddBlacklistPasswordScreening_AdditionalPasswordAtMaximumLength_IsBlocked()
    {
        string password = new('a', PasswordScreeningContext.MaxPasswordLength);
        var services = new ServiceCollection();
        services.AddBlacklistPasswordScreening(options =>
            options.AdditionalPasswords = new[] { password });

        await using ServiceProvider provider = services.BuildServiceProvider();
        IPasswordScreeningService service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult blocked = await service.ScreenAsync(
            new PasswordScreeningContext(password));

        Assert.Equal(PasswordScreeningStatus.Breached, blocked.Status);
        Assert.Equal(1, blocked.Occurrences);
    }

    [Fact]
    public async Task AddBlacklistPasswordScreening_AdditionalPasswords_MatchExactCaseAndWhitespace()
    {
        const string mixedCase = "MiXeD-Case-Password-2026!";
        var services = new ServiceCollection();
        services.AddBlacklistPasswordScreening(options =>
            options.AdditionalPasswords = new[] { mixedCase });

        await using ServiceProvider provider = services.BuildServiceProvider();
        IPasswordScreeningService service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult exact = await service.ScreenAsync(
            new PasswordScreeningContext(mixedCase));
        PasswordScreeningResult lowercase = await service.ScreenAsync(
            new PasswordScreeningContext("mixed-case-password-2026!"));
        PasswordScreeningResult trimmed = await service.ScreenAsync(
            new PasswordScreeningContext($" {mixedCase} "));

        Assert.Equal(PasswordScreeningStatus.Breached, exact.Status);
        Assert.Equal(1, exact.Occurrences);
        Assert.Same(PasswordScreeningResult.NotBreached, lowercase);
        Assert.Same(PasswordScreeningResult.NotBreached, trimmed);
    }

    [Fact]
    public async Task AddBlacklistPasswordScreening_IsCalledBeforePreviouslyRegisteredProviders()
    {
        var fallback = new StubProvider(PasswordScreeningResult.Breached(7));
        var services = new ServiceCollection();
        services.AddSingleton<IPasswordScreeningProvider>(fallback);
        services.AddBlacklistPasswordScreening();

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
    public async Task AddBlacklistPasswordScreening_PreservesRelativeOrderOfOtherProviders()
    {
        var calls = new List<string>();
        var first = new RecordingProvider("first", PasswordScreeningResult.NoDecision, calls);
        var second = new RecordingProvider("second", PasswordScreeningResult.Breached(2), calls);
        var services = new ServiceCollection();
        services.AddSingleton<IPasswordScreeningProvider>(first);
        services.AddSingleton<IPasswordScreeningProvider>(second);
        services.AddBlacklistPasswordScreening();

        await using ServiceProvider provider = services.BuildServiceProvider();
        IPasswordScreeningService service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult result = await service.ScreenAsync(
            new PasswordScreeningContext(SafePassword));

        Assert.Equal(PasswordScreeningStatus.Breached, result.Status);
        Assert.Equal(2, result.Occurrences);
        Assert.Equal(["first", "second"], calls);
    }

    [Fact]
    public void BlacklistProvider_Order_IsLowest()
    {
        IPasswordScreeningProvider provider = new BlacklistPasswordScreeningProvider();

        Assert.Equal(PasswordScreeningProviderOrders.First, provider.Order);
    }

    [Fact]
    public async Task AddBlacklistPasswordScreening_WithOnlyEmptyAdditionalPasswords_UsesEmbeddedList()
    {
        var services = new ServiceCollection();
        services.AddBlacklistPasswordScreening(options =>
            options.AdditionalPasswords = new List<string> { "", "", "" });

        await using ServiceProvider provider = services.BuildServiceProvider();
        IPasswordScreeningService service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult embedded = await service.ScreenAsync(
            new PasswordScreeningContext("password"));
        PasswordScreeningResult unknown = await service.ScreenAsync(
            new PasswordScreeningContext(SafePassword));

        Assert.Equal(PasswordScreeningStatus.Breached, embedded.Status);
        Assert.Equal(1, embedded.Occurrences);
        Assert.Same(PasswordScreeningResult.NotBreached, unknown);
    }

    [Fact]
    public async Task AddBlacklistPasswordScreening_WithAdditionalPasswords_BlocksListedAndEmbeddedPasswords()
    {
        var services = new ServiceCollection();
        services.AddBlacklistPasswordScreening(
            options => options.AdditionalPasswords = new[] { SafePassword, "" });

        await using ServiceProvider provider = services.BuildServiceProvider();
        IOptions<BlacklistPasswordScreeningOptions> options =
            provider.GetRequiredService<IOptions<BlacklistPasswordScreeningOptions>>();
        IPasswordScreeningService service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult additional = await service.ScreenAsync(
            new PasswordScreeningContext(SafePassword));
        PasswordScreeningResult embedded = await service.ScreenAsync(
            new PasswordScreeningContext("password"));
        PasswordScreeningResult unknown = await service.ScreenAsync(
            new PasswordScreeningContext("Another-Safe-Password-2026!"));

        Assert.Equal(new[] { SafePassword, "" }, options.Value.AdditionalPasswords);
        Assert.Equal(PasswordScreeningStatus.Breached, additional.Status);
        Assert.Equal(1, additional.Occurrences);
        Assert.Equal(PasswordScreeningStatus.Breached, embedded.Status);
        Assert.Equal(1, embedded.Occurrences);
        Assert.Same(PasswordScreeningResult.NotBreached, unknown);
    }

    [Fact]
    public async Task AddBlacklistPasswordScreening_WithAdditionalPasswords_ContinuesToLaterProvider_OnMiss()
    {
        var fallback = new StubProvider(PasswordScreeningResult.Breached(7));
        var services = new ServiceCollection();
        services.AddBlacklistPasswordScreening(
            options => options.AdditionalPasswords = new[] { SafePassword });
        services.AddSingleton<IPasswordScreeningProvider>(fallback);

        await using ServiceProvider provider = services.BuildServiceProvider();
        IPasswordScreeningService service = provider.GetRequiredService<IPasswordScreeningService>();

        PasswordScreeningResult listed = await service.ScreenAsync(
            new PasswordScreeningContext(SafePassword));
        Assert.Equal(PasswordScreeningStatus.Breached, listed.Status);
        Assert.Equal(1, listed.Occurrences);
        Assert.Equal(0, fallback.CallCount);

        PasswordScreeningResult unlisted = await service.ScreenAsync(
            new PasswordScreeningContext("Another-Safe-Password-2026!"));
        Assert.Equal(PasswordScreeningStatus.Breached, unlisted.Status);
        Assert.Equal(7, unlisted.Occurrences);
        Assert.Equal(1, fallback.CallCount);
    }

    [Fact]
    public void AddBlacklistPasswordScreening_ValidatesTooLongAdditionalPasswordOnStart()
    {
        var services = new ServiceCollection();
        services.AddBlacklistPasswordScreening(options =>
            options.AdditionalPasswords = new[]
            {
                new string('a', PasswordScreeningContext.MaxPasswordLength + 1)
            });

        using ServiceProvider provider = services.BuildServiceProvider();
        IStartupValidator startupValidator = provider.GetRequiredService<IStartupValidator>();

        OptionsValidationException exception = Assert.Throws<OptionsValidationException>(
            () => startupValidator.Validate());
        Assert.Contains("exceeds the maximum supported length", exception.Message);
    }

    private static void AssertServiceResolutionFails(
        Action<BlacklistPasswordScreeningOptions> configureOptions,
        string expectedMessage)
    {
        var services = new ServiceCollection();
        services.AddBlacklistPasswordScreening(configureOptions);

        using ServiceProvider provider = services.BuildServiceProvider();

        OptionsValidationException exception = Assert.Throws<OptionsValidationException>(
            () => provider.GetRequiredService<IPasswordScreeningService>());
        Assert.Contains(expectedMessage, exception.Message);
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

    private sealed class RecordingProvider(
        string name,
        PasswordScreeningResult result,
        List<string> calls) : IPasswordScreeningProvider
    {
        public Task<PasswordScreeningResult> ScreenAsync(
            PasswordScreeningContext context,
            CancellationToken cancellationToken = default)
        {
            calls.Add(name);
            return Task.FromResult(result);
        }
    }
}
