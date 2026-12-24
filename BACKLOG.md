# Backlog

## HIBP range cache: migrate L1/L2 to MemoryPack

Replace the current L1 gzip-compressed raw body and generic L2 serialization with a compact
MemoryPack-based representation.

- **L1**
  - Parse canonical HIBP range responses once into compact records (packed suffix bytes + occurrence count).
  - Store the parsed record array/structs directly in the L1 entry and match suffixes directly without per-hit gzip decompression or text reparsing.
  - Preserve non-canonical/legacy raw fallback and the public privacy model (only public range data; never store passwords or full password hashes).
- **L2**
  - Use `ZiggyCreatures.FusionCache.Serialization.CysharpMemoryPack` 2.10.0 (matching FusionCache) or a custom MemoryPack formatter for `HibpRangeCacheEntry`.
  - Serialize the parsed record representation efficiently and avoid base64/JSON overhead.
  - Evaluate rolling-deployment compatibility and key/prefix rollover for old raw/gzip vs new packed entries.
- **Validation**
  - Compare L1 memory, L2 payload size, hit latency, allocations/GC, and trim/AOT behavior against the current gzip approach.
  - Keep canonical response validation, 1 MiB decompressed-size bounds, occurrence count semantics, stale fallback, and `bytes_saved` reporting intact.
  - Update `docs/technical.md`, package README, contract/integration tests, and the package smoke test before switching defaults.
