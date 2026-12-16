namespace BreachScreening.Password.Hibp.Internal;

internal interface IPasswordHasher
{
    /// <summary>
    /// Returns the uppercase hexadecimal hash of <paramref name="password"/>.
    /// </summary>
    string Hash(string password);
}
