namespace BreachScreening.Password;

/// <summary>
/// Marks a password screening implementation that can be composed with others into
/// the built-in composite <see cref="IPasswordScreeningService"/>.
/// </summary>
public interface IPasswordScreeningProvider : IPasswordScreeningService
{
}
