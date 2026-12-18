using BenchmarkDotNet.Attributes;
using BreachScreening.Password;
using BreachScreening.Password.Hibp.Internal.PasswordHashing;

namespace BreachScreening.Benchmarks;

[MemoryDiagnoser]
public class PasswordHashingBenchmarks
{
    private readonly string _password = new('a', PasswordScreeningContext.MaxPasswordLength);
    private readonly Sha1PasswordHasher _sha1 = new();
    private readonly NtlmPasswordHasher _ntlm = new();

    [Benchmark]
    public string Sha1_1024Chars() => _sha1.ComputeHashHex(_password);

    [Benchmark]
    public string Ntlm_1024Chars() => _ntlm.ComputeHashHex(_password);
}
