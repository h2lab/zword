# Explain a Cortex-M register access

`zword svd-explain` takes a linked ELF, an exact function entry and a CMSIS-SVD file. The Rust library performs the analysis. It does not import SVD-Loader, start Python, run the firmware, or use another decompiler’s export.

```sh
zword svd-explain access.elf 0x08000034 --svd aliases.svd --export access.json
```

The JSON separates what the instruction does from what the SVD calls it. In the regression fixture a `strh` at `0x08000038` writes `0x31` to `0x40002000`; the SVD interprets that as `ALIASPORT.WRITE16`, with `ENABLE[0]=1` and `MODE[5:4]=3 (RUN)`. The label describes the bits written, not the hardware state. Unknown pointers and incompatible widths do not get a register name. The SVD digest identifies the exact input bytes.

Add `--comments --store /path/to/store` to append address comments without replacing existing notes. The write belongs to `0x08000038`, even though the fixture's decompiled assignment cites `0x08000034`. An address comment need not appear on a pseudocode line anchored elsewhere.

## Check the native command

Build the modified `zword` binary first. From this checkout:

```sh
cargo build --locked --bin zword
python3 examples/svd/check.py --zword "$PWD/target/debug/zword"
```

Only the test harness uses Python (standard library). It compiles the seven synthetic Thumb functions in `fixture/` with `arm-none-eabi-gcc` (`ARM_GCC` overrides it), invokes the native Rust subcommand, and checks its JSON and persistent comments against independent expectations. `--evidence-dir DIR` retains the macro-write export for comparison with other engines.

The native reader handles byte-addressed registers, same-address aliases, fields, exact write enumerations and locally or fully qualified field inheritance. It rejects peripheral/register inheritance, clusters and register arrays instead of silently flattening them. The instruction pass examines a straight-line prefix of one sized Thumb function in a linked ARMv7-M ELF. It is not a general all-path ARM analyzer.
