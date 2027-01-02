namespace BreachScreening.Password.Hibp.Internal.PasswordHashing;

internal static class HibpPasswordHasherFactory
{
    public static IHibpPasswordHasher Create(HibpHashAlgorithm algorithm)
    {
        return algorithm switch
        {
            HibpHashAlgorithm.Sha1 => new Sha1PasswordHasher(),
            HibpHashAlgorithm.Ntlm => new NtlmPasswordHasher(),
            _ => throw new ArgumentOutOfRangeException(nameof(algorithm), algorithm, "Unsupported hash algorithm.")
        };
    }
}
