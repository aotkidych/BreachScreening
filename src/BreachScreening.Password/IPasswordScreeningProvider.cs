namespace BreachScreening.Password;

/// <summary>
/// Marks a password screening implementation that can be composed with others into
/// the built-in composite <see cref="IPasswordScreeningService"/>.
/// </summary>
public interface IPasswordScreeningProvider : IPasswordScreeningService
{
    /// <summary>
    /// The order in which the provider is invoked by the composite service. Lower values run first;
    /// providers with the same value run in registration order. Defaults to
    /// <see cref="PasswordScreeningProviderOrders.Default"/>.
    /// </summary>
    int Order => PasswordScreeningProviderOrders.Default;
}
