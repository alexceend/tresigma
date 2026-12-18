Upstream: image-webp 0.2.5 from crates.io (MIT OR Apache-2.0), unmodified except `src/lossy/mod.rs`:
`first_partition_size` (19 bit) and each DCT partition size (24 bit, up to 7 of them) came from the file header and
were allocated (`vec![[0;4]; size.div_ceil(4)]`) BEFORE the bytes were read, so a 100-byte file could demand ~100 MB
(an allocation failure aborts the process on the 3DS). They now go through `read_part`, which allocates only what the
input really holds and fails with UnexpectedEof otherwise. Valid files decode identically.

Second patch (`src/lossy/mod.rs`, VP8 frame header): the frame's own width*height (up to 16383x16383, ~1 GB of buffers) is rejected above 1 MP (2^20)
before any buffer is allocated. A VP8X canvas of 4x4 wrapping a 16383x16383 VP8 frame used to pass the caller's canvas cap and abort the process.
