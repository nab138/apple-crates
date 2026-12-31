# Porting `firmware-patch`

This crate re-implements vphone-cli 2.17.1's firmware pipeline as a Rust library. It is a straight
port of the tool's public algorithms, verified by diffing its byte output against vphone-cli's own
`--records-out` files. vphone-cli is MIT-licensed; every ported file begins with a one-line comment
naming the upstream Swift file it ports.

This document is the contract between the people filling in the component patchers. The shared
foundation — the instruction set, the binary primitives, the record model, the oracle and the
module skeletons — is done; the component bodies are not.

## Where code goes

```
src/
  arm64/            AArch64 encoding, raw decoding, disassembly  (VPhonePatchKit/ARM64)
  binary/           Buffer, Mach-O helpers, trust-cache parser   (FirmwarePatcher/Binary)
  component.rs      the shared patcher shape and the Records emitter
  <component>.rs    one module per component, listed below
  record.rs         PatchRecord and its byte-exact JSON
  context.rs        Context / Gate / Version — what a patcher knows about the plan
  oracle.rs         the diff against vphone-cli's records
```

Each file is `foo.rs` next to a `foo/` directory, never `foo/mod.rs`. Add nothing to `src/lib.rs`:
every component module is already declared there. Fill the file you are assigned and its
submodules; if you genuinely need a new submodule, add its `pub mod` line to the parent `foo.rs`,
not to `lib.rs`.

Only touch a shared file (`lib.rs`, `binary.rs`, `Cargo.toml`, `arm64.rs`, `component.rs`) when your
task names it. Re-read it immediately before editing and make small edits, never a whole-file
rewrite.

## The component signature

Every component patcher is a plain function, not a type. The shared shape is:

```rust
pub fn patch(buffer: &mut Buffer, context: &Context) -> Patches;
```

where `Patches = Result<Vec<PatchRecord>, PatchError>`. This replaces upstream's
`BufferedPatcher.findAll()` + `apply()`: find the sites and write them in one pass. `buffer` is the
decoded component payload (the pipeline handles IM4P wrap/unwrap and signing); `buffer.data` is the
working image and `buffer.original` is the untouched copy every anchor search reads, exactly as
upstream's `buffer.original`.

Two components differ in shape, because they do not emit records the same way:

* `manifest::patch` and `trustcache::patch` keep the component signature, but operate on the build
  manifest and the static trust cache respectively.
* `pipeline::run(context)` orchestrates the whole run across components; `prepare::prepare(context)`
  stages the workspace and returns `Result<(), PatchError>`.

### Emitting records: the `Records` helper

Build one `Records`, push each site through it, then `finish()`:

```rust
pub fn patch(buffer: &mut Buffer, context: &Context) -> Patches {
    let mut records = Records::new("ibss", context);
    // ... locate `offset` and build `patch_bytes` ...
    records.emit(buffer, offset, &patch_bytes, virtual_address, "ibss-cfw-serial_label", "serial label")?;
    Ok(records.finish())
}
```

`emit` gates the site on the context (`Gate::allows_reporting`), reads the original bytes,
disassembles before/after for the log, writes the patch into `buffer`, and records it — or, when
the plan has the patch ID off, does nothing and leaves the buffer untouched. `emit_string` is the
same for a non-disassemblable string/data patch. `virtual_address` is the site's VA for a Mach-O
component and `None` for a raw image (iBoot family), which is also how `PatchRecord` decides whether
to write the `virtualAddress` field. Call `records.allows(id)` to skip expensive location work for a
disabled patch before doing it.

## The NotPorted convention — never fake success

An unfinished patch returns a typed error, never `Ok`. A stub is literally:

```rust
pub fn patch(_buffer: &mut Buffer, _context: &Context) -> Patches {
    Err(PatchError::not_ported("kernelcache", "kernel-cfw-sandbox"))
}
```

When you implement a patch, the component must still refuse the parts it cannot do: a missing site,
an unexpected image shape, or a patch whose algorithm is not written returns `PatchError` (use
`NotPorted` for an un-ported path, `Format`/`Message` for a bad input), not a silently-empty record
set. Unimplemented behaviour is visibly unavailable; the pipeline surfaces the error.

## The ID is the unit

A patch is identified by its upstream patch-ID string, kept **exactly** as vphone-cli spells it
(`kernel-boot-bsd_init_rootvp`, `ibss-cfw-serial_label`). A patch that writes several sites names
its sub-records `"<id>.<sub>"`; `Gate` and the oracle already understand that a declaration covers
its own `<id>.<sub>` records (`oracle::covers`). The gate is keyed on these IDs: emit a record only
through `Records`, which consults the gate per ID, so a preset that turns a patch off turns off
exactly its records and no others.

## Strict shape first, fallbacks after

Port faithfully in the order upstream tries things: match the strict, expected instruction shape
first, then the fallbacks, exactly as the Swift does. Do not collapse a strict-then-loose sequence
into one loose match — the byte output must match vphone-cli including which site it picks. When
upstream disassembles to decide, use `arm64::Disassembler` and the typed `Instruction`; when it
scans raw words, use `arm64::inst` and `arm64::encoder`'s decode helpers. The encoder and `inst`
are byte-exact and pinned by tests; the disassembler strings are not compared by the oracle, so
never gate a decision on a disassembly string.

## Running the oracle diff

The oracle inputs are Apple firmware, which no repository may carry, so the oracle tests skip unless
`FIRMWARE_PATCH_ORACLE` names the oracle directory:

```
FIRMWARE_PATCH_ORACLE=/home/dadoum/vphone-setup-work/oracle-2.17.1 \
  cargo test -p firmware-patch
```

(Build only this crate — `cargo test -p firmware-patch` — never the workspace, and set
`CARGO_BUILD_JOBS=2`.)

The oracle directory holds:

* `pristine/` — the unpatched component inputs (`Firmware/all_flash/…`).
* `catalog.json` — `fw patches --json`: the declared patch IDs and which are enabled in the standard
  preset. Build the `Gate` from it (see `src/device_tree/tests.rs::standard_gate`).
* the records files, each the `--records-out` of one `fw patch` run. Which file maps to which
  component:

  | records file | components (the `component` field inside) |
  | --- | --- |
  | `records-standard-26.6.2.json` | `ibss`, `ibec`, `llb`, `txm`, `kernelcache`, `devicetree` |
  | `records-kernel-base.json` | `kernelcache` — the base patches only |
  | `records-kernel-cfw-26.6.json`, `records-kernel-cfw-27.2.json` | `kernelcache` — the CFW patches, per cloudOS |

The comparison is on bytes only (`original_bytes`, `patched_bytes`), keyed by `(patch_id,
file_offset)`: `OracleDiff::compare(expected, actual)` sorts every site into match / differ / missing
/ extra, `for_patch(id)` narrows to one declaration, and `report()` prints the failures. The
disassembly strings come from a different Capstone release and are not compared.

## Adding a golden test

Model it on `src/device_tree/tests.rs::matches_vphone_cli_on_iphone17_3`:

1. Return early when `oracle::oracle_directory()` is `None`, printing that the oracle is unset — the
   test must pass on a checkout with no firmware.
2. Read the pristine input for your component.
3. Build the `Context` with `standard_gate(&oracle)` (or the right gate for your records file).
4. Run your `patch`, collect its records.
5. Load the expected records with `oracle::load_records`, filter to your `component`, and compare —
   either in file order (byte-exact, like the device-tree test) or with `OracleDiff` when you want
   the four-way breakdown. The target is zero differ / missing / extra for every declared patch.

## Reusing what exists

* Mach-O parsing is the `macho` crate (already a dependency) — do not hand-roll load commands.
  `binary::symbol_targets::SymbolTargets` resolves a symbol to a file offset through it.
* `binary::fat_slice`, `binary::build_platform`, `binary::trust_cache` and `binary::Buffer` are
  done and tested.
* The AArch64 caves' fixed words are in `arm64::constants` (`c23`, `syscallmask`); the
  position-dependent branches are built at patch time with `arm64::encoder`.

## Known gaps left for later

* `binary::trust_cache` has no `cd_hashes(of_macho)`: it needs the Mach-O code-signature parser
  (`CustomFirmwareMachOCodeSignature`), which is not in this crate yet.
* `binary::symbol_targets` resolves against an image's own symbol table and segments (every thin
  image here); a symbol that lives only in a fileset *member*'s local table is a `NotPorted` gap, so
  the type does not copy gigabytes of member bodies into memory.
* `VPhoneArm64eX1Lowering` (the arm64e → arm64 X1 instruction lowering) is not ported; it belongs to
  the CryptexFilesystem executable patchers, which are outside this crate's component list.
