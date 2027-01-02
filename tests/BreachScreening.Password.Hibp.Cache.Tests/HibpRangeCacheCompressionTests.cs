using System.Buffers.Binary;
using System.IO.Compression;
using System.Text;
using BreachScreening.Password.Hibp.Cache.Internal;

namespace BreachScreening.Password.Hibp.Cache.Tests;

public sealed class HibpRangeCacheCompressionTests
{
    [Fact]
    public void Compress_CompressesLargeTextResponse_AndDecompressRoundTrips()
    {
        string line = "003CD215739D7C1B2218670D26F81408237:2\r\n";
        byte[] raw = Encoding.UTF8.GetBytes(string.Concat(Enumerable.Repeat(line, 500)));

        byte[] stored = HibpRangeCacheCompression.Compress(
            raw,
            HibpRangeCacheCompressionSettings.Default);

        Assert.True(HibpRangeCacheCompression.IsCompressed(stored));
        Assert.True(stored.Length < raw.Length);
        Assert.Equal(raw.Length, HibpRangeCacheCompression.GetOriginalLength(stored));
        Assert.Equal(raw, HibpRangeCacheCompression.Decompress(stored));
    }

    [Fact]
    public void Compress_ReturnsRawBody_WhenCompressionDoesNotShrink()
    {
        byte[] raw = Encoding.UTF8.GetBytes("short");

        byte[] stored = HibpRangeCacheCompression.Compress(
            raw,
            HibpRangeCacheCompressionSettings.Default);

        Assert.Same(raw, stored);
        Assert.False(HibpRangeCacheCompression.IsCompressed(stored));
        Assert.Equal(raw.Length, HibpRangeCacheCompression.GetOriginalLength(stored));
        Assert.Same(raw, HibpRangeCacheCompression.Decompress(stored));
    }

    [Fact]
    public void Decompress_ReturnsRawBody_ForLegacyUncompressedEntry()
    {
        byte[] raw = Encoding.UTF8.GetBytes("Alpha:1\r\nBeta:2");

        Assert.False(HibpRangeCacheCompression.IsCompressed(raw));
        Assert.Same(raw, HibpRangeCacheCompression.Decompress(raw));
    }

    [Fact]
    public void OpenGZipDecompressedStream_ReadsCompressedBody()
    {
        byte[] raw = CreateRawBody();
        byte[] stored = HibpRangeCacheCompression.Compress(
            raw,
            HibpRangeCacheCompressionSettings.Default);

        using Stream stream = HibpRangeCacheCompression.OpenGZipDecompressedStream(stored);
        using var output = new MemoryStream();
        stream.CopyTo(output);

        Assert.Equal(raw, output.ToArray());
    }

    [Fact]
    public void DecompressToStream_ReadsCompressedBody()
    {
        byte[] raw = CreateRawBody();
        byte[] stored = HibpRangeCacheCompression.Compress(
            raw,
            HibpRangeCacheCompressionSettings.Default);

        using Stream stream = HibpRangeCacheCompression.DecompressToStream(stored);
        using var output = new MemoryStream();
        stream.CopyTo(output);

        Assert.Equal(raw, output.ToArray());
    }

    [Fact]
    public void DecompressToStream_ThrowsInvalidDataException_WhenDecompressedBodyExceedsDeclaredLength()
    {
        byte[] raw = CreateRawBody();
        byte[] stored = HibpRangeCacheCompression.Compress(
            raw,
            HibpRangeCacheCompressionSettings.Default);
        byte[] mutated = stored.ToArray();
        BinaryPrimitives.WriteUInt32LittleEndian(
            mutated.AsSpan(mutated.Length - 4),
            (uint)raw.Length - 1);

        Assert.Throws<InvalidDataException>(
            () => HibpRangeCacheCompression.DecompressToStream(mutated));
    }

    [Fact]
    public void DecompressToStream_ThrowsInvalidDataException_WhenDecompressedBodyIsShorterThanDeclaredLength()
    {
        byte[] raw = CreateRawBody();
        byte[] stored = HibpRangeCacheCompression.Compress(
            raw,
            HibpRangeCacheCompressionSettings.Default);
        byte[] mutated = stored.ToArray();
        BinaryPrimitives.WriteUInt32LittleEndian(
            mutated.AsSpan(mutated.Length - 4),
            (uint)raw.Length + 1);

        Assert.Throws<InvalidDataException>(
            () => HibpRangeCacheCompression.DecompressToStream(mutated));
    }

    [Fact]
    public void Compress_DisabledOrNoCompression_ReturnsRawBody()
    {
        string line = "003CD215739D7C1B2218670D26F81408237:2\r\n";
        byte[] raw = Encoding.UTF8.GetBytes(string.Concat(Enumerable.Repeat(line, 500)));

        Assert.Same(
            raw,
            HibpRangeCacheCompression.Compress(
                raw,
                new HibpRangeCacheCompressionSettings(
                    Enabled: false,
                    CompressionLevel.Optimal)));
        Assert.Same(
            raw,
            HibpRangeCacheCompression.Compress(
                raw,
                new HibpRangeCacheCompressionSettings(
                    Enabled: true,
                    CompressionLevel.NoCompression)));
    }

    [Fact]
    public void FromOptions_UsesDefaults_WhenOptionsAreAbsent()
    {
        Assert.Equal(
            HibpRangeCacheCompressionSettings.Default,
            HibpRangeCacheCompressionSettings.FromOptions(null));
        Assert.Equal(
            HibpRangeCacheCompressionSettings.Default,
            HibpRangeCacheCompressionSettings.FromOptions(new HibpRangeCacheOptions()));
    }

    [Fact]
    public void FromOptions_CopiesConfiguredCompressionSettings()
    {
        var options = new HibpRangeCacheOptions
        {
            CompressionEnabled = false,
            CompressionLevel = CompressionLevel.Fastest
        };

        HibpRangeCacheCompressionSettings settings =
            HibpRangeCacheCompressionSettings.FromOptions(options);

        Assert.False(settings.Enabled);
        Assert.Equal(CompressionLevel.Fastest, settings.Level);
    }

    [Theory]
    [InlineData(CompressionLevel.Fastest)]
    [InlineData(CompressionLevel.Optimal)]
    [InlineData(CompressionLevel.SmallestSize)]
    public void Compress_RequestedLevel_ProducesDecompressibleGzip(CompressionLevel level)
    {
        string line = "003CD215739D7C1B2218670D26F81408237:2\r\n";
        byte[] raw = Encoding.UTF8.GetBytes(string.Concat(Enumerable.Repeat(line, 500)));

        byte[] stored = HibpRangeCacheCompression.Compress(
            raw,
            new HibpRangeCacheCompressionSettings(
                Enabled: true,
                level));

        Assert.True(HibpRangeCacheCompression.IsCompressed(stored));
        Assert.True(stored.Length < raw.Length);
        Assert.Equal(raw, HibpRangeCacheCompression.Decompress(stored));
    }

    [Fact]
    public void Compress_ReturnsEmptyBody_AsIs()
    {
        byte[] raw = [];

        byte[] stored = HibpRangeCacheCompression.Compress(
            raw,
            HibpRangeCacheCompressionSettings.Default);

        Assert.Same(raw, stored);
        Assert.False(HibpRangeCacheCompression.IsCompressed(stored));
        Assert.Same(raw, HibpRangeCacheCompression.Decompress(raw));
    }

    [Fact]
    public void IsCompressed_RequiresBothGzipMagicBytes()
    {
        Assert.False(HibpRangeCacheCompression.IsCompressed([]));
        Assert.False(HibpRangeCacheCompression.IsCompressed([0x1F]));
        Assert.False(HibpRangeCacheCompression.IsCompressed([0x1F, 0x00]));
        Assert.False(HibpRangeCacheCompression.IsCompressed([0x00, 0x8B]));
        Assert.True(HibpRangeCacheCompression.IsCompressed([0x1F, 0x8B]));
    }

    [Fact]
    public void Decompress_ThrowsInvalidDataException_WhenExpandedBodyExceedsLimit()
    {
        byte[] oversized = new byte[CachingHibpPrefixRangeHandler.MaxResponseBodyBytes + 1];
        byte[] stored = HibpRangeCacheCompression.Compress(
            oversized,
            HibpRangeCacheCompressionSettings.Default);

        Assert.True(HibpRangeCacheCompression.IsCompressed(stored));
        Assert.Throws<InvalidDataException>(
            () => HibpRangeCacheCompression.Decompress(stored));
    }

    [Fact]
    public void Decompress_AllowsBodyAtMaximumLimit()
    {
        byte[] raw = new byte[CachingHibpPrefixRangeHandler.MaxResponseBodyBytes];
        byte[] stored = HibpRangeCacheCompression.Compress(
            raw,
            HibpRangeCacheCompressionSettings.Default);

        Assert.True(HibpRangeCacheCompression.IsCompressed(stored));
        Assert.Equal(raw, HibpRangeCacheCompression.Decompress(stored));
    }

    [Fact]
    public void Decompress_ThrowsInvalidDataException_WhenGzipPayloadIsCorrupt()
    {
        byte[] corrupt =
        [
            0x1F, 0x8B, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
        ];

        Assert.True(HibpRangeCacheCompression.IsCompressed(corrupt));
        Assert.Throws<InvalidDataException>(
            () => HibpRangeCacheCompression.Decompress(corrupt));
    }

    [Fact]
    public void Decompress_ThrowsInvalidDataException_WhenGzipTrailerIsMissing()
    {
        byte[] raw = CreateRawBody();
        byte[] stored = HibpRangeCacheCompression.Compress(
            raw,
            HibpRangeCacheCompressionSettings.Default);
        byte[] truncated = stored[..^8];

        Assert.Throws<InvalidDataException>(
            () => HibpRangeCacheCompression.Decompress(truncated));
    }

    [Fact]
    public void Decompress_ThrowsInvalidDataException_WhenGzipCrcIsCorrupted()
    {
        byte[] raw = CreateRawBody();
        byte[] stored = HibpRangeCacheCompression.Compress(
            raw,
            HibpRangeCacheCompressionSettings.Default);
        byte[] corrupted = stored.ToArray();
        corrupted[^8] ^= 0xFF;

        Assert.Throws<InvalidDataException>(
            () => HibpRangeCacheCompression.Decompress(corrupted));
    }

    [Fact]
    public void Decompress_ThrowsInvalidDataException_WhenExtraDataFollowsGzipMember()
    {
        byte[] raw = CreateRawBody();
        byte[] stored = HibpRangeCacheCompression.Compress(
            raw,
            HibpRangeCacheCompressionSettings.Default);
        byte[] withTrailingData = [.. stored, 0x00];

        Assert.Throws<InvalidDataException>(
            () => HibpRangeCacheCompression.Decompress(withTrailingData));
    }

    [Fact]
    public void Decompress_ThrowsInvalidDataException_WhenExtraGzipMemberFollows()
    {
        byte[] raw = CreateRawBody();
        byte[] stored = HibpRangeCacheCompression.Compress(
            raw,
            HibpRangeCacheCompressionSettings.Default);
        byte[] concatenated = [.. stored, .. stored];

        Assert.Throws<InvalidDataException>(
            () => HibpRangeCacheCompression.Decompress(concatenated));
    }

    private static byte[] CreateRawBody()
    {
        const string line = "003CD215739D7C1B2218670D26F81408237:2\r\n";
        return Encoding.UTF8.GetBytes(string.Concat(Enumerable.Repeat(line, 500)));
    }
}
