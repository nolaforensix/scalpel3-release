# Known Limitations

## 1. Block-Aligned Nested Executables

A Windows PE executable can contain another complete executable, for example
as an embedded resource. If the embedded executable's header falls on a carving
block boundary in the disk image, Scalpel3 may detect and recover it independently.
Alignment depends on the block size selected with `-q`; embedded executable
headers are not generally guaranteed to align with carving blocks.

If the embedded executable is recovered first, its blocks may be marked as
covered and excluded from subsequent reassembly searches. The enclosing
executable can then be recovered incompletely or missed, even when all of its
bytes are present in the image. The outcome depends on alignment and recovery
order; not every nested executable is affected.

Excluding covered blocks keeps the search space manageable on large images.
Scalpel3 does not currently guarantee recovery of both an embedded executable
and its enclosing executable when they share those blocks.

## 2. Ambiguous Fragmented ELF Content

ELF metadata and internal references can establish that parts of a reconstruction
are consistent, but cannot prove that every code or application-data block belongs
to that executable. Difficult out-of-order fragmentation, including tested cases
with 512-byte carving blocks, can still produce incorrect reconstructions that
pass validation. This is a known accuracy limitation, not a guarantee that all
such files are recovered incorrectly.

Treat validation as evidence of format consistency, not proof of byte-for-byte
identity. Independently verify recovered executables whenever a trusted original,
hash or other external evidence is available.

## 3. File-Size Limits And Memory

SQLite, ZIP (including Office packages), RAR, AVI, MPEG and
PFF-family files (PST/OST/PAB) have a default recovery limit of 256 MiB
(268,435,456 bytes). MOV/MP4 and ASF/WMV default to 1 GiB (1,073,741,824
bytes). Files exceeding the applicable limit cannot be recovered
in full and may be truncated or rejected. These are conservative recovery
defaults, not limits of the file formats themselves.

For larger files, increase the corresponding `MAXIMUMSIZE` in `src/scalpelconf.c`
or the named constant it uses in the validator header, then rebuild. Increasing
these limits can substantially increase memory use: candidates may be allocated
before their true length is known, and concurrent workers and validator scratch
buffers add to the total. A per-file limit is not a process-wide RAM budget.

## 4. Graphics Fragment Ambiguity

JPG, GIF, BMP and TIFF data can sometimes be assembled incorrectly while still
passing structural or decoding checks. Raw pixel data offers little evidence
of which image it belongs to; even individually valid compressed TIFF strips
can come from different images. Known incorrect validations remain possible.

Some ambiguous fragmented BMP and TIFF reconstructions are retained as
non-covering candidates rather than validated files. Review recovered images
and use independent evidence where available; successful decoding alone does
not prove that every fragment belongs to the original file.

HEIC recovery determines the file extent from its referenced content. Trailing
unreferenced boxes or other unused bytes may be omitted, so a complete decoded
image does not always imply a byte-for-byte copy of the original file.
