namespace BreachScreening.Password.Internal;

/// <summary>
/// Composes multiple <see cref="IPasswordScreeningProvider"/> instances into a single
/// <see cref="IPasswordScreeningService"/>.
/// </summary>
/// <remarks>
/// Providers are invoked by ascending <see cref="IPasswordScreeningProvider.Order"/> as a
/// priority chain, with registration order breaking ties. The first provider returning
/// <see cref="PasswordScreeningStatus.Breached"/> or
/// <see cref="PasswordScreeningStatus.NotBreached"/> result is returned immediately.
/// <see cref="PasswordScreeningStatus.NoDecision"/> continues to the next provider without
/// recording a failure. Later providers are consulted only when earlier providers return
/// <see cref="PasswordScreeningStatus.NotVerified"/> or
/// <see cref="PasswordScreeningStatus.NoDecision"/>. If every provider returns
/// <see cref="PasswordScreeningStatus.NotVerified"/> or
/// <see cref="PasswordScreeningStatus.NoDecision"/>, the first
/// <see cref="PasswordScreeningStatus.NotVerified"/> result is returned, or
/// <see cref="PasswordScreeningStatus.NotBreached"/> when no provider reported a failure.
/// </remarks>
internal sealed class CompositePasswordScreeningService : IPasswordScreeningService
{
    private readonly IPasswordScreeningProvider[] _providers;

    /// <summary>
    /// Initializes a new instance of the <see cref="CompositePasswordScreeningService"/> class.
    /// </summary>
    /// <param name="providers">The screening providers to invoke in order.</param>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="providers"/> is null.</exception>
    /// <exception cref="ArgumentException">
    /// Thrown when <paramref name="providers"/> is empty or contains a null provider.
    /// </exception>
    public CompositePasswordScreeningService(IEnumerable<IPasswordScreeningProvider> providers)
    {
        ArgumentNullException.ThrowIfNull(providers);

        IPasswordScreeningProvider[] registeredProviders = providers.ToArray();
        if (registeredProviders.Length == 0)
        {
            throw new ArgumentException(
                "At least one password screening provider must be registered.",
                nameof(providers));
        }

        if (Array.Exists(registeredProviders, static provider => provider is null))
        {
            throw new ArgumentException(
                "Password screening providers must not be null.",
                nameof(providers));
        }

        _providers = registeredProviders
            .OrderBy(static provider => provider.Order)
            .ToArray();
    }

    /// <inheritdoc />
    public async Task<PasswordScreeningResult> ScreenAsync(
        PasswordScreeningContext context,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(context);
        cancellationToken.ThrowIfCancellationRequested();

        PasswordScreeningResult? firstNotVerified = null;
        foreach (IPasswordScreeningProvider provider in _providers)
        {
            PasswordScreeningResult result = await provider
                .ScreenAsync(context, cancellationToken)
                .ConfigureAwait(false);
            if (result is null)
            {
                throw new InvalidOperationException(
                    $"Password screening provider '{provider.GetType().FullName}' returned a null result.");
            }

            switch (result.Status)
            {
                case PasswordScreeningStatus.Breached:
                    return result;
                case PasswordScreeningStatus.NotVerified:
                    firstNotVerified ??= result;
                    break;
                case PasswordScreeningStatus.NoDecision:
                    break;
                case PasswordScreeningStatus.NotBreached:
                    return result;
                default:
                    throw new InvalidOperationException(
                        $"Password screening provider returned unsupported status '{result.Status}'.");
            }
        }

        return firstNotVerified ?? PasswordScreeningResult.NotBreached;
    }
}
