using Microsoft.Extensions.Options;

namespace BreachScreening.Password.Blacklist.Internal;

internal sealed class BlacklistPasswordScreeningProvider : IPasswordScreeningProvider
{
    private const int BlacklistOccurrences = 1;

    private static readonly PasswordScreeningResult BlacklistedResult =
        PasswordScreeningResult.Breached(BlacklistOccurrences);

    private readonly HashSet<string> _hashes;

    public int Order => PasswordScreeningProviderOrders.First;

    internal BlacklistPasswordScreeningProvider()
        : this(new BlacklistPasswordScreeningOptions())
    {
    }

    public BlacklistPasswordScreeningProvider(IOptions<BlacklistPasswordScreeningOptions> options)
        : this(GetOptions(options))
    {
    }

    private BlacklistPasswordScreeningProvider(BlacklistPasswordScreeningOptions options)
    {
        BlacklistPasswordScreeningOptionsValidator.Validate(options);
        string[] passwords = options.AdditionalPasswords.ToArray();
        _hashes = BlacklistPasswordHashBuilder.Create(passwords);
    }

    private static BlacklistPasswordScreeningOptions GetOptions(
        IOptions<BlacklistPasswordScreeningOptions> options)
    {
        ArgumentNullException.ThrowIfNull(options);
        return options.Value;
    }

    public Task<PasswordScreeningResult> ScreenAsync(
        PasswordScreeningContext context,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(context);
        cancellationToken.ThrowIfCancellationRequested();

        PasswordScreeningResult result = _hashes.Contains(
                BlacklistPasswordHashBuilder.ComputeHashHex(context.Password))
            ? BlacklistedResult
            : PasswordScreeningResult.NoDecision;
        return Task.FromResult(result);
    }
}
