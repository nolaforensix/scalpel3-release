# DFRWS Carving Challenges

From `src`, run:

```sh
TESTS/cmdline.dfrws2006

or

TESTS/cmdline.dfrws2007
```

Each script downloads the official image if needed, verifies its checksum,
creates a fresh blockmap, runs Scalpel3 with `-b -w`, and checks the recovered
files against the challenge references. A banner announces when all complete files
have been recovered correctly and reports their recovery time. Recovery continues
to search for partial files. There is no execution time limit; press Ctrl-C to
request a clean checkpoint and stop, then check the final output.
Python 3.9 or later and a compiled Scalpel3 toolchain are required.

The first run may spend several minutes downloading and verifying inputs before
recovery starts. Download progress, extraction, and checksum checks are reported
separately. Recovery then reports progress every 30 seconds; its duration depends
on the machine and the candidates still being examined.

Images are stored in `TESTS`. Each run creates a new directory under
`TESTS/dfrws-results` containing the logs, recovered files, blockmap, timings,
and per-file scoring reports. Existing results are retained. Downloads and
results are ignored by Git.

Scalpel3 options can be supplied normally, for example `-e 16`. The challenge
sector size is fixed at 512 bytes. `-o DIRECTORY` selects a new results
directory. `--download-only` obtains the inputs without running recovery;
`--score-only DIRECTORY` checks an existing Scalpel3 output directory.
Use `--stop-when-complete` to checkpoint and exit at the completion banner instead.
MoDiCo can be selected explicitly with `-y true` or `-y false`.

Exact files in PROMISING and VALIDATED count equally--this is because some Scalpel3
file validators err on the side of not permanently owning blocks, to prevent stealing
blocks from other validators. The reports distinguish complete files from files with
missing fragments and identify unmatched output. The complete-file totals are 32 for
2006 and 85 for 2007. Reference data is used only for scoring and is not used in
reconstruction logic.  Reports separate recovery of all complete files from total runtime.
Recovery times use the earliest observed write timestamps of correct outputs, excluding
the delay in checking them.

Official images and reference data:

[DFRWS 2006](https://github.com/dfrws/dfrws2006-challenge) and

[DFRWS 2007](https://github.com/dfrws/dfrws2007-challenge).

## DFRWS 2006 disk visualization

After the DFRWS 2006 inputs have been downloaded, run
`TESTS/cmdline.diskviz.dfrws2006`. The script creates `actual.img.key` under
`${SCALPEL3_DATA}/WORK/diskviz-dfrws2006` and opens one `diskviz` window.
Its first four views group the mapped file blocks contiguously; the last four
use the actual disk-sector order. Press `3` and `7` to compare the block views,
or use the arrow keys to walk through all eight views. No random layout is
generated. The optional `--variant actual` spelling remains accepted.

The key matches the 32 complete reference files against the 512-byte image.
Only unique matches are assigned; ambiguous and non-reference sectors are
marked UNMAPPED and drawn dark, preserving their real positions. No partial
files are added. The unfragmented comparison groups the same mapped blocks;
it does not restore ambiguous blocks. This is a reference-based visualization,
not an authoritative map of every sector's original ownership.

## DFRWS 2007 disk visualization

Run `TESTS/cmdline.diskviz.dfrws2007` from `src`. The script reuses verified
local inputs or downloads missing ones, then opens the same eight diskviz
views. Views 1-4 group file blocks contiguously for comparison; views 5-8
retain the real sector order from the official layout table. No random layout
is generated.

All 85 complete files are mapped, including their actual fragment boundaries.
The 34 incomplete files and other sectors are left UNMAPPED. Previews are
reconstructed from the image in the official file-block order; all 83 published
complete-file MD5s must match before diskviz opens. The two complete ZIPs have
layout entries but no published hashes or exact lengths, so their previews
retain final-sector padding.

The key, previews and `mapping.json` are written under
`${SCALPEL3_DATA}/WORK/diskviz-dfrws2007` (about 220 MiB). `SCALPEL3_DATA`
defaults to `~/SCALPEL3_DATA`. The source image is not changed, and this does
not run a carving test. Non-image files use large file-type labels.
