namespace BreachScreening.Password.Hibp.Internal.PasswordHashing;

internal interface IHibpPasswordHasher
{
    /// <summary>
    /// Returns the uppercase hexadecimal HIBP hash of <paramref name="password"/>.
    /// </summary>
    string ComputeHashHex(string password);
}
