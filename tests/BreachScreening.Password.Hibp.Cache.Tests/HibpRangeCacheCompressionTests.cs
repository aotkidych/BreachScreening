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

        byte[] stored = HibpRangeCacheCompression.Compress(raw);

        Assert.True(HibpRangeCacheCompression.IsCompressed(stored));
        Assert.True(stored.Length < raw.Length);
        Assert.Equal(raw.Length, HibpRangeCacheCompression.GetOriginalLength(stored));
        Assert.Equal(raw, HibpRangeCacheCompression.Decompress(stored));
    }

    [Fact]
    public void Compress_ReturnsRawBody_WhenCompressionDoesNotShrink()
    {
        byte[] raw = Encoding.UTF8.GetBytes("short");

        byte[] stored = HibpRangeCacheCompression.Compress(raw);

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
    public void Compress_ReturnsEmptyBody_AsIs()
    {
        byte[] raw = [];

        byte[] stored = HibpRangeCacheCompression.Compress(raw);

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
        byte[] stored = HibpRangeCacheCompression.Compress(oversized);

        Assert.True(HibpRangeCacheCompression.IsCompressed(stored));
        Assert.Throws<InvalidDataException>(
            () => HibpRangeCacheCompression.Decompress(stored));
    }

    [Fact]
    public void Decompress_AllowsBodyAtMaximumLimit()
    {
        byte[] raw = new byte[CachingHibpPrefixRangeHandler.MaxResponseBodyBytes];
        byte[] stored = HibpRangeCacheCompression.Compress(raw);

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
}
