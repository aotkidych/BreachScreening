using System.Reflection;
using BreachScreening.Password.Hibp;
using BreachScreening.Password.Hibp.Cache;

namespace BreachScreening.Password.Hibp.Cache.Tests.Contract;

public sealed class ResponseSizeLimitContractTests
{
    private const int ExpectedLimit = 1024 * 1024;

    [Fact]
    public void ProviderAndCacheResponseSizeLimitsStayInSync()
    {
        Type matcherType = GetType(
            typeof(HibpPasswordScreeningServiceCollectionExtensions).Assembly,
            "BreachScreening.Password.Hibp.Internal.HibpRangeSuffixMatcher");
        Type cacheHandlerType = GetType(
            typeof(HibpRangeCacheDiagnostics).Assembly,
            "BreachScreening.Password.Hibp.Cache.Internal.CachingHibpPrefixRangeHandler");

        int providerMaxResponseChars = ReadConstantInt(matcherType, "MaxResponseChars");
        int cacheMaxResponseBodyBytes = ReadConstantInt(cacheHandlerType, "MaxResponseBodyBytes");

        Assert.Equal(ExpectedLimit, providerMaxResponseChars);
        Assert.Equal(ExpectedLimit, cacheMaxResponseBodyBytes);
        Assert.Equal(providerMaxResponseChars, cacheMaxResponseBodyBytes);
    }

    private static Type GetType(Assembly assembly, string fullName) =>
        assembly.GetType(fullName, throwOnError: true)!;

    private static int ReadConstantInt(Type type, string fieldName)
    {
        FieldInfo field = type.GetField(
            fieldName,
            BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Static)
            ?? throw new InvalidOperationException(
                $"Constant field '{type.FullName}.{fieldName}' was not found.");

        return Assert.IsType<int>(field.GetRawConstantValue());
    }
}
