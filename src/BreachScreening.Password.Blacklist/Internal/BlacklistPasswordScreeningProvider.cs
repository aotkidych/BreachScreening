using System.Collections.Frozen;
using Microsoft.Extensions.Options;

namespace BreachScreening.Password.Blacklist.Internal;

internal sealed class BlacklistPasswordScreeningProvider : IPasswordScreeningProvider
{
    private const int BlacklistOccurrences = 1;

    private static readonly PasswordScreeningResult BlacklistedResult =
        PasswordScreeningResult.Breached(BlacklistOccurrences);
    private static readonly Task<PasswordScreeningResult> BreachedTask =
        Task.FromResult(BlacklistedResult);
    private static readonly Task<PasswordScreeningResult> NoDecisionTask =
        Task.FromResult(PasswordScreeningResult.NoDecision);

    private readonly FrozenSet<UInt128> _hashes;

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
        string[] passwords = options.AdditionalPasswords
            .Where(static password => password.Length > 0)
            .ToArray();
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

        return _hashes.Contains(BlacklistPasswordHashBuilder.ComputeHash(context.Password))
            ? BreachedTask
            : NoDecisionTask;
    }
}
