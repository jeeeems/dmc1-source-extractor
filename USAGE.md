# slackscan

Recovers leftover text — C source, linker maps, build files — from the
slack space of disc images, and combines what it finds across every image
you scan into one workspace.

Requires Python 3.9+, no third-party packages.

## Scan an image

```sh
python3 -m slackscan scan "Devil May Cry (USA).iso" \
    --symbols data/dmc1_trial2_symbols.csv
```

- Input: a 2048-byte-sector `.iso`, or a `.zip` containing one (unpacked
  to a temporary file and deleted afterwards). Convert `.bin/.cue`,
  `.chd`, `.cso` etc. to `.iso` first.
- Several images can be given at once. An image already in the workspace
  (same SHA-1) is skipped; `--force` rescans it.
- `--symbols` (optional, repeatable) adds a symbol→file CSV for
  attribution; the workspace remembers it. `data/dmc1_trial2_symbols.csv`
  is the function→source-file list from the DMC1 Trial 2 debug info.
- Default workspace: `./slackscan-workspace` (`-w DIR` to change).

Each scan prints the path of its report. Scanning another image adds to
the same workspace and regenerates everything combined.

## What you get

| path | contents | shareable? |
|---|---|---|
| `images/<id>/report.md` | what this image held: source files, maps, other text, bytes outside files, embedded binaries | yes — names, offsets, counts only |
| `images/<id>/extracted/` | this image's fragments, one file each, UTF-8 | **no** |
| `summary.md` | running summary over all scanned images | yes |
| `combined/<file>` | each source file reconstructed from every fragment of it, across all images | **no** |
| `combined/_unattributed/` | C fragments no evidence could place | **no** |
| `text/` | other leftover text (scripts, lists, tool output) | **no** |
| `maps/map_table.csv`, `maps/map_tree.csv` | linker-map entries found in slack | yes |
| `catalog.json`, `fragments/` | the workspace's database | **no** |

Image ids look like `SLUS_202.16_1a2b3c4d`: boot file from `SYSTEM.CNF`
plus the start of the image's SHA-1. Reports include MD5/SHA-1 so they can
be checked against Redump.

`python3 -m slackscan rebuild` regenerates all outputs from the catalog
without rescanning (e.g. after adding `--symbols`).

## How it works

1. Reads the ISO9660 file table and scans every file's bytes (`.pss`
   movies skipped by default; `--skip-ext` to change). Files that are
   mostly text are ordinary text files on the disc and are listed, not
   extracted.
2. Finds runs of bytes plausible as ASCII/Shift-JIS text, trims them to
   whole text lines, splits them at source-file banners, and keeps runs
   that read as human text (word and hiragana density — binary data that
   happens to fall in printable ranges doesn't).
3. Classifies each run: C source, linker map (table or reference-tree
   format), or other text.
4. Checks every byte outside file extents (file tails, unused sectors,
   end of disc); ISO9660/UDF structures are recognised and set aside.
5. Attributes C runs to source files: `End of "x.c"` / `"x.c"
   Programming by` banners, then the functions and tables each run
   defines, looked up in linker maps found in any scanned image plus
   `--symbols` CSVs, then module-prefix naming (`Pl_damage_em08_00` →
   `em08.c`). A run whose evidence switches file is split at the sector
   boundary before the switch.
6. Combines everything per source file: identical fragments once,
   overlapping ones joined by line alignment, differing versions kept as
   labelled variants, the rest as separate sections with seams marked.

## Limits

- Seams between deleted files inside one run are found only where the
  two sides define known symbols or carry banners; otherwise the run
  goes to one file.
- Section order uses map addresses when known, else discovery order.
- Shift-JIS lines are transcoded to UTF-8 in outputs; original bytes are
  in `fragments/<id>.bin`.
