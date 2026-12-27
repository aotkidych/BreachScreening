namespace BreachScreening.Password.Internal;

/// <summary>
/// Composes providers into one <see cref="IPasswordScreeningService"/>.
/// </summary>
/// <remarks>
/// Runs providers by ascending <see cref="IPasswordScreeningProvider.Order"/> (registration order breaks ties).
/// Returns the first Breached/NotBreached; continues on NotVerified/NoDecision; returns the first
/// NotVerified if all abstain or fail, or NotBreached if none failed.
/// </remarks>
internal sealed class CompositePasswordScreeningService : IPasswordScreeningService
{
    private readonly IPasswordScreeningProvider[] _providers;

    /// <summary>
    /// Creates the composite service.
    /// </summary>
    /// <param name="providers">Providers to invoke in order.</param>
    /// <exception cref="ArgumentNullException"><paramref name="providers"/> is null.</exception>
    /// <exception cref="ArgumentException"><paramref name="providers"/> is empty or contains null.</exception>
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
