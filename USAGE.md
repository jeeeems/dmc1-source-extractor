# slackscan

slackscan finds text that stays in the unused space ("slack") of files on a disc image. This text can be C source code, linker maps, or other build files.

slackscan keeps the results of all the images that you scan in one workspace. It combines the results of each new image with the results of the images that you scanned before.

## Requirements

- Python 3.9 or higher.
- No other packages.

## Warning

The workspace contains recovered source code that is the property of other persons. Do not publish the workspace. You can publish the reports and the map tables only. Refer to the table in "Output".

## Scan an image

1. Get a disc image. Use an `.iso` file with 2048-byte sectors, or a `.zip` file that contains one `.iso` file.
2. If you have a `.bin/.cue`, `.chd` or `.cso` file, change it to an `.iso` file before you start.
3. Go to the directory of this repository.
4. Type this command:

   ```sh
   python3 -m slackscan scan "Devil May Cry (USA).iso" --symbols data/dmc1_trial2_symbols.csv
   ```

   The `--symbols` option is optional. The file `data/dmc1_trial2_symbols.csv` is in this repository. You do not have to supply a symbol file. Without this option, slackscan uses only the linker maps that it finds on the discs.

5. Read the report. The command shows the path of the report when it is complete.

To scan more images, do the procedure again for each image. You can also give more than one image in one command.

### Options

| Option | Function |
|---|---|
| `-w DIR` | Sets the workspace directory. The default is `./slackscan-workspace`. |
| `--symbols FILE` | Adds a CSV file with symbol names and source file names. slackscan uses this file to find the source file of each fragment. The workspace keeps this setting. You can use this option more than one time. |
| `--force` | Scans an image again. Without this option, slackscan does not scan an image that is already in the workspace. slackscan uses the SHA-1 value to identify an image. |
| `--skip-ext EXT` | Sets the file extensions that slackscan does not scan. The default is `.pss` (movie files). The workspace keeps this setting. |

A symbol file can also contain the local variable names of each function, with the columns `function`, `file` and `local`. slackscan uses these names only for a fragment that has no other evidence. This repository does not contain such a file.

The file `data/dmc1_trial2_symbols.csv` contains the names of the functions and data, their source file names, and their linkage (global or static). The data comes from the debug data of Devil May Cry Trial 2 (Japan).

### Make the output again

To make all the output again from the workspace data, type this command:

```sh
python3 -m slackscan rebuild
```

Use this command after you add a symbol file. This command does not scan the images again.

## Output

| Path | Contents | Can you publish it? |
|---|---|---|
| `images/<id>/report.md` | The report for one image. It shows names, offsets and quantities only. | Yes |
| `images/<id>/extracted/` | The fragments from one image, with one file for each fragment. | No |
| `summary.md` | The summary of all the images in the workspace. | Yes |
| `combined/<file>` | One source file, made from all its fragments in all the images. | No |
| `combined/_unattributed/` | C fragments that slackscan cannot connect to a source file. | No |
| `text/` | Other text, for example scripts, lists and tool output. | No |
| `maps/map_table.csv` | Linker map lines in table format. | Yes |
| `maps/map_tree.csv` | Linker map lines in tree format. | Yes |
| `catalog.json`, `fragments/` | The data of the workspace. | No |

The image identifier has two parts: the name of the boot file from `SYSTEM.CNF`, and the first 8 characters of the SHA-1 value. An example is `SLUS_202.16_1a2b3c4d`.

Each report shows the MD5 and SHA-1 values of the image. You can compare these values with the Redump database.

## Operation

slackscan does these steps for each image:

1. It reads the ISO9660 file table. Then it examines the data of each file.
2. It finds sequences of bytes that can be ASCII or Shift-JIS text. It removes the incomplete lines at the start and at the end of each sequence.
3. It divides a sequence at a source file banner, for example `End of "x.c"`.
4. It keeps only text that has the properties of human text: words and hiragana. Binary data that looks like text does not have these properties.
5. It puts each text sequence into one class: C source, linker map (table or tree format), or other text.
6. It examines all the bytes that are not in a file. It identifies the ISO9660 and UDF structures and does not report them.

When a file starts with text and is mostly text, it is a usual text file on the disc. slackscan shows the name of the file in the report, but does not keep its text. slackscan keeps the text that it finds after the end of the file content.

slackscan uses this data to find the source file of each C fragment, in this sequence:

1. The banners in the fragment, for example `End of "x.c"` or `"x.c" Programming by`.
2. The functions and tables that the fragment defines. slackscan finds these names in the linker maps from all the scanned images and in the symbol files.
3. The static symbols that the fragment uses. A static symbol is visible only in its own file. slackscan uses this data only when steps 1 and 2 give no result, because some static symbols moved to different files between builds.
4. The local variable names in the fragment, if a symbol file contains local variable names. slackscan compares them with the local variable names of each function. A file must match clearly better than all other files.
5. The names of the functions. For example, the name `Pl_damage_em08_00` points to the file `em08.c`.

The evidence can change from one source file to a different source file in one fragment. In this condition, slackscan divides the fragment at the last sector boundary before the change.

slackscan then combines the fragments of each source file:

- It keeps one copy of fragments that are the same.
- It joins fragments that overlap.
- It keeps different versions of the same text as variants, with a label.
- It keeps all other fragments as separate sections. A mark shows each gap between sections.

## Limits

- slackscan finds a boundary between two deleted files in one sequence only when there are banners or known symbols on the two sides. If not, all of the sequence goes to one source file.
- slackscan puts sections in the sequence of their map addresses. If there are no addresses, it uses the sequence in which it found the sections.
- The output files contain UTF-8 text. slackscan changes Shift-JIS lines to UTF-8. The original bytes are in `fragments/<id>.bin`.
