using System.Reflection;
using BreachScreening.Password.Hibp;
using BreachScreening.Password.Hibp.Cache;

namespace BreachScreening.Password.Hibp.Cache.Tests.Contract;

public sealed class ResponseSizeLimitContractTests
{
    private const int ExpectedLimit = 1024 * 1024;
    private const int ExpectedMaxLineLength = 128;

    [Fact]
    public void ProviderAndCacheResponseSizeLimitsStayInSync()
    {
        (Type matcherType, Type cacheHandlerType) = GetTypes();

        int providerMaxResponseChars = ReadConstantInt(matcherType, "MaxResponseChars");
        int cacheMaxResponseBodyBytes = ReadConstantInt(cacheHandlerType, "MaxResponseBodyBytes");

        Assert.Equal(ExpectedLimit, providerMaxResponseChars);
        Assert.Equal(ExpectedLimit, cacheMaxResponseBodyBytes);
        Assert.Equal(providerMaxResponseChars, cacheMaxResponseBodyBytes);
    }

    [Fact]
    public void ProviderLineLengthLimitIsExpected()
    {
        (Type matcherType, _) = GetTypes();

        int providerMaxLineLength = ReadConstantInt(matcherType, "MaxLineLength");

        // The cache validator references HibpRangeSuffixMatcher.MaxLineLength directly.
        Assert.Equal(ExpectedMaxLineLength, providerMaxLineLength);
    }

    private static (Type MatcherType, Type CacheHandlerType) GetTypes()
    {
        Type matcherType = GetType(
            typeof(HibpPasswordScreeningServiceCollectionExtensions).Assembly,
            "BreachScreening.Password.Hibp.Internal.HibpRangeSuffixMatcher");
        Type cacheHandlerType = GetType(
            typeof(HibpRangeCacheDiagnostics).Assembly,
            "BreachScreening.Password.Hibp.Cache.Internal.CachingHibpPrefixRangeHandler");

        return (matcherType, cacheHandlerType);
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
