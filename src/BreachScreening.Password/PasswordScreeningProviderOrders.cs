namespace BreachScreening.Password;

/// <summary>
/// Common values for <see cref="IPasswordScreeningProvider.Order"/>.
/// </summary>
public static class PasswordScreeningProviderOrders
{
    /// <summary>
    /// Runs before all normally ordered providers. Ties preserve registration order.
    /// </summary>
    public const int First = int.MinValue;

    /// <summary>
    /// Default provider order. Ties preserve registration order.
    /// </summary>
    public const int Default = 0;

    /// <summary>
    /// Runs after all normally ordered providers. Ties preserve registration order.
    /// </summary>
    public const int Last = int.MaxValue;
}
