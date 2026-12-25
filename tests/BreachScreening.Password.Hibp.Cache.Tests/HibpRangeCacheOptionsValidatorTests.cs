using BreachScreening.Password.Hibp.Cache;
using System.IO.Compression;
using BreachScreening.Password.Hibp.Cache.Internal;
using Microsoft.Extensions.Options;

namespace BreachScreening.Password.Hibp.Cache.Tests;

public sealed class HibpRangeCacheOptionsValidatorTests
{
    [Fact]
    public void Validate_ReturnsSuccess_WhenSettingsAreValid()
    {
        var validator = new HibpRangeCacheOptionsValidator();

        ValidateOptionsResult result = validator.Validate(null, new HibpRangeCacheOptions());

        Assert.True(result.Succeeded);
        Assert.False(result.Failed);
    }

    [Fact]
    public void Validate_ReturnsFailed_WhenSettingsAreNull()
    {
        var validator = new HibpRangeCacheOptionsValidator();

        ValidateOptionsResult result = validator.Validate(null, null!);

        Assert.True(result.Failed);
        Assert.Equal("HibpRangeCacheOptions must not be null.", result.FailureMessage);
    }

    [Theory]
    [InlineData(" ")]
    [InlineData("")]
    public void Validate_ReturnsFailed_WhenKeyPrefixIsMissing(string keyPrefix)
    {
        var validator = new HibpRangeCacheOptionsValidator();
        var settings = new HibpRangeCacheOptions { KeyPrefix = keyPrefix };

        ValidateOptionsResult result = validator.Validate(null, settings);

        Assert.True(result.Failed);
        Assert.Contains("KeyPrefix must be provided.", result.FailureMessage);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    public void Validate_ReturnsFailed_WhenMaxEntriesIsNotPositive(int maxEntries)
    {
        var validator = new HibpRangeCacheOptionsValidator();
        var settings = new HibpRangeCacheOptions { MaxEntries = maxEntries };

        ValidateOptionsResult result = validator.Validate(null, settings);

        Assert.True(result.Failed);
        Assert.Contains("MaxEntries must be between 1 and 1000000.", result.FailureMessage);
    }

    [Fact]
    public void Validate_ReturnsFailed_WhenMaxEntriesExceedsMaximum()
    {
        var validator = new HibpRangeCacheOptionsValidator();
        var settings = new HibpRangeCacheOptions
        {
            MaxEntries = HibpRangeCacheOptions.MaxAllowedEntries + 1
        };

        ValidateOptionsResult result = validator.Validate(null, settings);

        Assert.True(result.Failed);
        Assert.Contains("MaxEntries must be between 1 and 1000000.", result.FailureMessage);
    }

    [Fact]
    public void Validate_ReturnsFailed_WhenDurationIsNotPositive()
    {
        var validator = new HibpRangeCacheOptionsValidator();
        var settings = new HibpRangeCacheOptions { Duration = TimeSpan.Zero };

        ValidateOptionsResult result = validator.Validate(null, settings);

        Assert.True(result.Failed);
        Assert.Contains("Duration must be positive and no longer than 365 days.", result.FailureMessage);
    }

    [Fact]
    public void Validate_ReturnsFailed_WhenDurationExceedsMaximum()
    {
        var validator = new HibpRangeCacheOptionsValidator();
        var settings = new HibpRangeCacheOptions
        {
            Duration = HibpRangeCacheOptions.MaxAllowedDuration + TimeSpan.FromTicks(1)
        };

        ValidateOptionsResult result = validator.Validate(null, settings);

        Assert.True(result.Failed);
        Assert.Contains("Duration must be positive and no longer than 365 days.", result.FailureMessage);
    }

    [Fact]
    public void Validate_ReturnsSuccess_WhenValuesAreAtMinimums()
    {
        var validator = new HibpRangeCacheOptionsValidator();
        var settings = new HibpRangeCacheOptions
        {
            KeyPrefix = "x",
            MaxEntries = 1,
            Duration = TimeSpan.FromTicks(1)
        };

        ValidateOptionsResult result = validator.Validate(null, settings);

        Assert.True(result.Succeeded);
    }

    [Fact]
    public void Validate_ReturnsFailed_WhenFailSafeMaxDurationIsLessThanDuration()
    {
        var validator = new HibpRangeCacheOptionsValidator();
        var settings = new HibpRangeCacheOptions
        {
            Duration = TimeSpan.FromHours(12),
            FailSafeMaxDuration = TimeSpan.FromHours(1)
        };

        ValidateOptionsResult result = validator.Validate(null, settings);

        Assert.True(result.Failed);
        Assert.Contains(
            "FailSafeMaxDuration must be greater than or equal to Duration and no longer than 365 days.",
            result.FailureMessage);
    }

    [Fact]
    public void Validate_ReturnsFailed_WhenFailSafeMaxDurationExceedsMaximum()
    {
        var validator = new HibpRangeCacheOptionsValidator();
        var settings = new HibpRangeCacheOptions
        {
            FailSafeMaxDuration = HibpRangeCacheOptions.MaxAllowedDuration + TimeSpan.FromTicks(1)
        };

        ValidateOptionsResult result = validator.Validate(null, settings);

        Assert.True(result.Failed);
        Assert.Contains(
            "FailSafeMaxDuration must be greater than or equal to Duration and no longer than 365 days.",
            result.FailureMessage);
    }

    [Fact]
    public void Validate_ReturnsSuccess_WhenValuesAreAtMaximums()
    {
        var validator = new HibpRangeCacheOptionsValidator();
        var settings = new HibpRangeCacheOptions
        {
            MaxEntries = HibpRangeCacheOptions.MaxAllowedEntries,
            Duration = HibpRangeCacheOptions.MaxAllowedDuration,
            FailSafeMaxDuration = HibpRangeCacheOptions.MaxAllowedDuration
        };

        ValidateOptionsResult result = validator.Validate(null, settings);

        Assert.True(result.Succeeded);
    }

    [Fact]
    public void Validate_ReportsAllFailures_WhenMultipleValuesAreInvalid()
    {
        var validator = new HibpRangeCacheOptionsValidator();
        var settings = new HibpRangeCacheOptions
        {
            KeyPrefix = " ",
            MaxEntries = 0,
            Duration = TimeSpan.FromSeconds(-1),
            FailSafeMaxDuration = TimeSpan.FromSeconds(-2)
        };

        ValidateOptionsResult result = validator.Validate(null, settings);

        Assert.True(result.Failed);
        string message = Assert.IsType<string>(result.FailureMessage);
        Assert.Contains("KeyPrefix must be provided.", message);
        Assert.Contains("MaxEntries must be between 1 and 1000000.", message);
        Assert.Contains("Duration must be positive and no longer than 365 days.", message);
        Assert.Contains(
            "FailSafeMaxDuration must be greater than or equal to Duration and no longer than 365 days.",
            message);
    }

    [Theory]
    [InlineData(CompressionLevel.Optimal)]
    [InlineData(CompressionLevel.Fastest)]
    [InlineData(CompressionLevel.NoCompression)]
    [InlineData(CompressionLevel.SmallestSize)]
    public void Validate_ReturnsSuccess_ForDefinedCompressionLevels(CompressionLevel level)
    {
        var validator = new HibpRangeCacheOptionsValidator();
        var settings = new HibpRangeCacheOptions { CompressionLevel = level };

        ValidateOptionsResult result = validator.Validate(null, settings);

        Assert.True(result.Succeeded);
    }

    [Fact]
    public void Validate_ReturnsFailed_WhenCompressionLevelIsUndefined()
    {
        var validator = new HibpRangeCacheOptionsValidator();
        var settings = new HibpRangeCacheOptions
        {
            CompressionLevel = (CompressionLevel)99
        };

        ValidateOptionsResult result = validator.Validate(null, settings);

        Assert.True(result.Failed);
        Assert.Contains(
            "CompressionLevel must be a defined CompressionLevel value.",
            result.FailureMessage);
    }
}
