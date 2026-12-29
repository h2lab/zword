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

The native reader handles nested clusters, same-address register views and exact write enumerations. It resolves `derivedFrom` before expanding arrays, so an inherited layout can be instantiated at a new base address. A cluster's offset is relative to its parent, and a field array's `dimIncrement` is measured in bits, not bytes. Qualified names retain the cluster and index, so two clusters can both have a `STATUS` register without colliding. Cyclic or unresolved references, inconsistent dimensions and address overflows are errors.

The instruction pass still examines a straight-line prefix of one sized Thumb function in a linked ARMv7-M ELF. It is not a general all-path ARM analyzer.

## Check a local CMSIS-SVD corpus

```sh
cargo run --locked --example svd_corpus -- /path/to/cmsis-svd-data /tmp/svd-report.jsonl --jobs 4
```

Use a new report path. The runner parses every tracked `.svd` file with the same Rust catalogue used by `svd-explain`. Each row includes the Git-relative path, file digest and either the catalogue counts or an error. `registers` counts named views, `addresses` counts distinct register start addresses, and `fields` counts fields across those views. Compare reports by path rather than row order; corpus coverage alone does not establish that each field is correct.

A successful row may also have a `warnings` object, shared with the JSON output of `svd-explain`. Its counts distinguish usable hardware layouts with incomplete metadata from files read without qualification. For example, an out-of-range enumeration cannot label a write; the numeric field value is still available. A one-bit register is not silently treated as an eight-bit access. When alternate groups distinguish multiple views with the same name, the qualified spelling is `PERIPHERAL.REGISTER@GROUP`. Conflicting base addresses and fields extending beyond their register remain errors.
