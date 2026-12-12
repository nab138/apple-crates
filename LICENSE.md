# Licensing

The crates in this workspace are licensed under the **Mozilla Public License 2.0** (`LICENSES/MPL-2.0.txt`), except as listed below.

| Crate | Licence | Why |
| --- | --- | --- |
| `kernel-collection` | APSL-2.0 (`kernel-collection/LICENSE`, `LICENSES/APSL-2.0.txt`) | derived from Apple's dyld |
| `pcs` | SSPL-1.0 (`pcs/LICENSE`, `LICENSES/SSPL-1.0.txt`) | partly derived from rustpush |
| all other crates | MPL-2.0 | project default |

`kcjoining` is MPL-2.0.

## APSL "Larger Work"

The APSL is a file-level licence. `kernel-collection`'s files stay APSL-2.0, but crates that depend on it, such as `kernelcache-mix` here and `antarctic-virtd` in the Antarctic workspace, are MPL-2.0 Larger Works and keep their own licence.

## SSPL scope

Anything that links `pcs` is SSPL-1.0. `icloud` is MPL-2.0 and depends on `pcs` only through its off-by-default `pcs` feature (Drive/PCS key recovery and name decryption). A binary built with that feature is SSPL-1.0. Keep the SSPL code unmixed: do not add `pcs` as a dependency of other crates.

## Third-party material

- vphone-cli (MIT): derived parts of `kernelcache-unlink` and `kernelcache-mix` (`LICENSE-vphone-cli`).
- omdrop-plugin (MIT): derived parts of `airdrop` (`airdrop/LICENSE-omdrop-plugin`).
- Code derived from ipsw keeps the notice of its source file.
