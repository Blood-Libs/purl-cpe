# `purl_cpe`

<!-- blood-libs:header:start -->
<p align="left"><a href="https://github.com/Blood-Libs/purl-cpe/actions/workflows/ci.yml"><img src="https://github.com/Blood-Libs/purl-cpe/actions/workflows/ci.yml/badge.svg" alt="CI"></a> <img src="https://raw.githubusercontent.com/Blood-Libs/.github/main/assets/badges/blood-v0026.svg" alt="Blood v0.0.26"> <img src="https://raw.githubusercontent.com/Blood-Libs/.github/main/assets/badges/caps-empty.svg" alt="caps: []"> <img src="https://raw.githubusercontent.com/Blood-Libs/.github/main/assets/badges/unsafe-zero.svg" alt="0 unsafe"> <img src="https://raw.githubusercontent.com/Blood-Libs/.github/main/assets/badges/wasm-freestanding.svg" alt="wasm32 0 imports"> <img src="https://raw.githubusercontent.com/Blood-Libs/.github/main/assets/badges/license-mit.svg" alt="MIT"> <a href="https://nerdofertas.com/"><img src="https://raw.githubusercontent.com/Blood-Libs/.github/main/assets/badges/sponsor-nerd-ofertas.svg" alt="sponsor: Nerd Ofertas"></a></p>

> **Install (`Blood v0.0.26`):** `blood pkg add github:Blood-Libs/purl-cpe@v0.1.0 --name purl_cpe`
> **Docs & Benchmarks:** [blood-libs.github.io/purl-cpe/](https://blood-libs.github.io/purl-cpe/) · **Catalog:** [Blood-Libs Catalog](https://github.com/Blood-Libs/.github/blob/main/CATALOG.md) · **All 340 benchmarks:** [Blood-Libs/benchmarks](https://github.com/Blood-Libs/benchmarks) · **Category:** Web, HTTP & Wire Protocols

| Target | Blood `v0.0.26` | Rust `1.101` | Delta |
|---|---:|---:|---|
| Native x86_64 | 0.345 ms | 0.765 ms | **Blood 2.22× faster** |
| WASM32 `Oz` gz | 27.7 KiB | 39.0 KiB | -29% |
| Native ELF / RSS | 221.3 KiB / 1892 KiB | 390.2 KiB / 2236 KiB | -43% ELF |
| LLVM Tests | 73/73 passed (0.86s) | N/A | `0 failed` |
<!-- blood-libs:header:end -->

Pure Blood `v0.0.26` implementation of **Package URL (PURL 1.0 / ECMA-427 2nd Edition)**, **NIST CPE 2.3 Naming & Name Matching (NIST IR 7695 & 7696)**, and **CycloneDX / SPDX SBOM vulnerability reference utilities**.

- **Zero capabilities (`caps: []`)**, **0 `unsafe`**, **0 external dependencies** (standard library `std` only).
- **Freestanding `wasm32-unknown-unknown` & native LLVM compatible** — no filesystem, network, clock, or OS assumptions.
- **Performance-first zero-allocation hot paths** — O(1) 256-byte lookup tables, 6-state wildcard DFA, streaming RFC 3629 UTF-8 percent-decode validation, and **`@budget(max_heap_allocs: 0)`** proofs covering `is_valid_purl`, `is_valid_purl_strict`, `is_valid_cpe_*`, `cpe_compare`, `compare_avstring`, `Cpe.matches`, `is_valid_cve`, and `is_valid_ghsa`.
- **100% official `package-url/purl-spec` conformance** — passes all **613/613** test cases across `specification-test.json` and all 44 registered type test suites (`alpm` through `yocto`).

## Installation

```sh
blood pkg add github:Blood-Libs/purl-cpe@v0.1.0
```

## Quick Examples

### Package URL (PURL 1.0 / ECMA-427)

```blood
// Parse & canonicalize (lenient / normalizing per how-to-parse.md)
let p: purl_cpe.Purl = purl_cpe.Purl.parse("pkg:PYPI/My.PyPI_.--._Package@1.11.1.dev1")?
assert p.pkg_type == "pypi"
assert p.name == "my-pypi-package"
assert p.to_canonical() == "pkg:pypi/my-pypi-package@1.11.1.dev1"

// Strict ECMA-427 Clause 5 parsing (rejects uppercase qualifier keys, redundant slashes, etc.)
let strict_p: purl_cpe.Purl = purl_cpe.Purl.parse_strict("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1?classifier=sources")?

// Fluent builder
let built: purl_cpe.Purl = purl_cpe.PurlBuilder.new("npm", "core")
    .r#namespace("@babel")
    .version("7.24.0")
    .qualifier("vcs_url", "git+https://github.com/babel/babel")
    .subpath("packages/babel-core")
    .build()?
assert built.to_canonical() == "pkg:npm/%40babel/core@7.24.0?vcs_url=git%2Bhttps:%2F%2Fgithub.com%2Fbabel%2Fbabel#packages/babel-core"

// Semantic matching (versionless pattern matches specific release)
let pattern: purl_cpe.Purl = purl_cpe.Purl.parse("pkg:maven/org.apache.logging.log4j/log4j-core")?
assert pattern.matches(strict_p)

// Zero-allocation validation (@budget(max_heap_allocs: 0))
assert purl_cpe.is_valid_purl("pkg:deb/debian/curl@7.50.3-1?arch=i386&distro=jessie")
```

### NIST CPE 2.3 Naming & Matching (NIST IR 7695 / 7696)

```blood
// Parse any of the 3 official bindings (FS, URI 2.2, or WFN)
let ie: purl_cpe.Cpe = purl_cpe.Cpe.parse("cpe:2.3:a:hp:insight_diagnostics:7.4.0.1570:-:*:*:online:win2003:x64:*")?

// Lossless bidirectional conversion across all 3 bindings (including ~edition~sw_edition~target_sw~target_hw~other packing)
assert ie.to_uri() == "cpe:/a:hp:insight_diagnostics:7.4.0.1570:-:~~online~win2003~x64~"
assert ie.to_wfn() == "wfn:[part=\"a\",vendor=\"hp\",product=\"insight_diagnostics\",version=\"7\\.4\\.0\\.1570\",update=NA,sw_edition=\"online\",target_sw=\"win2003\",target_hw=\"x64\"]"

// Exact NIST IR 7696 set-theoretic matching (zero heap allocations!)
let vuln: purl_cpe.Cpe = purl_cpe.Cpe.parse_fs("cpe:2.3:a:microsoft:internet_explorer:8.*:*:*:*:*:*:*:*")?
let asset: purl_cpe.Cpe = purl_cpe.Cpe.parse_uri("cpe:/a:Microsoft:Internet_Explorer:8.0.6001:beta")?
assert purl_cpe.cpe_compare(vuln, asset) == .Superset
assert vuln.matches(asset)
assert purl_cpe.cpe_compare(asset, vuln) == .Subset
assert !asset.matches(vuln)
```

### SBOM JSON, Vulnerability References & PURL → CPE Correlation

```blood
// Parse CVE, GHSA, and OSV vulnerability advisories
let cve: purl_cpe.VulnRef = purl_cpe.VulnRef.parse("cve-2021-44228")?
let ghsa: purl_cpe.VulnRef = purl_cpe.VulnRef.parse("GHSA-jfh8-c2jp-5v3q")?
let osv: purl_cpe.VulnRef = purl_cpe.VulnRef.parse("RUSTSEC-2023-0001")?
assert cve.to_canonical() == "CVE-2021-44228"

// Correlate SBOM PURL with ranked NVD CPE 2.3 candidates
let log4j: purl_cpe.Purl = purl_cpe.Purl.parse("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1")?
let candidates: Vec<purl_cpe.Cpe> = purl_cpe.purl_to_cpe_candidates(log4j)
let nvd: purl_cpe.Cpe = purl_cpe.Cpe.parse_fs("cpe:2.3:a:apache:log4j_core:2.14.1:*:*:*:*:*:*:*")?
assert nvd.matches(candidates[1u64])

// Compact RFC 8259 JSON export for CycloneDX / SPDX pipelines
let purl_json: str = log4j.to_json()
let cpe_json: str = nvd.to_json()
```

## API Surface

| Module | Key Types & Functions |
|---|---|
| `purl.blood` | `Purl`, `PurlBuilder`, `Purl.parse`, `Purl.parse_strict`, `Purl.from_components`, `Purl.to_canonical`, `Purl.write_canonical`, `Purl.matches`, `Purl.qualifier`, `Purl.checksums`, `Purl.without_version`, `Purl.without_qualifiers`, `is_valid_purl` *(0-alloc)*, `is_valid_purl_strict` *(0-alloc)* |
| `purl_types.blood` | `NamespaceRule`, `PurlTypeInfo`, `purl_type_info` *(0-alloc)*, `is_registered_purl_type` *(0-alloc)* — all 45 registered ECMA-427 types |
| `cpe.blood` | `Cpe`, `CpePart`, `CpeValue`, `CpeBuilder`, `Cpe.parse`, `Cpe.parse_fs`, `Cpe.parse_uri`, `Cpe.parse_wfn`, `Cpe.to_fs`, `Cpe.to_uri`, `Cpe.to_wfn`, `Cpe.to_wfn_full`, `is_valid_cpe_fs` *(0-alloc)*, `is_valid_cpe_uri` *(0-alloc)*, `is_valid_cpe_wfn` *(0-alloc)*, `is_valid_cpe` *(0-alloc)* |
| `cpe_match.blood` | `CpeRelation`, `CpeRelation.invert`, `cpe_compare` *(0-alloc)*, `compare_avstring` *(0-alloc)*, `compare_value` *(0-alloc)*, `compare_part` *(0-alloc)*, `Cpe.compare`, `Cpe.is_equal`, `Cpe.is_superset`, `Cpe.is_subset`, `Cpe.is_disjoint`, `Cpe.matches` *(0-alloc)*, `Cpe.overlaps` *(0-alloc)* |
| `sbom.blood` | `Purl.to_json`, `Cpe.to_json`, `VulnRef`, `VulnRef.parse`, `VulnRef.to_canonical`, `VulnRef.to_json`, `is_valid_cve` *(0-alloc)*, `is_valid_ghsa` *(0-alloc)*, `purl_to_cpe_candidates` |
| `error.blood` | `PurlError`, `CpeError`, `VulnRefError` (all `@derive(Copy, Eq, Show)` with `.format()`) |

## Specification Parity & Coverage

| Specification / Standard | Coverage | Verification |
|---|---|---|
| **ECMA-427 2nd Edition / `package-url/purl-spec`** (`08c6a3bb`) | **100%** (all 7 components, percent-encoding with unencoded `:`, strict & lenient modes, all 45 registered types, unregistered custom types) | **613 / 613** official test cases ported in `purl_spec_tests.blood` + unit & `std.Tape` fuzz tests |
| **NIST IR 7695 (CPE 2.3 Naming)** | **100%** (all 11 WFN attributes, Table 6-1 quoting/unquoting, FS `cpe:2.3:`, URI 2.2 `cpe:/` with `~...` packing & `%01`/`%02` wildcards, WFN `wfn:[...]`, 6-state wildcard DFA) | Official NIST vectors + exhaustive Table 6-1 roundtrip + `std.Tape` FS↔URI↔WFN property tests |
| **NIST IR 7696 (CPE 2.3 Name Matching)** | **100%** (Table 6-2, §6.3.2 `?` 0-or-1 & escaped logical-char counting, Table 7-2 11-attribute combination, plus symmetric wildcard-vs-wildcard language inclusion) | Full Table 6-2 / 7-1 / 7-2 matrix + algebraic law property tests (reflexivity, symmetry, `Subset↔Superset` duality) |
| **Zero-Allocation Hot Paths** | All validators (`is_valid_purl*`, `is_valid_cpe*`, `is_valid_cve`, `is_valid_ghsa`) and CPE matching (`cpe_compare`, `compare_avstring`, `Cpe.matches`, `Cpe.overlaps`) | Verified under Blood `@budget(max_heap_allocs: 0)` |
| **SBOM & Vulnerability Refs** | RFC 8259 JSON export, CVE/GHSA/OSV parsers, deterministic `purl_to_cpe_candidates` | Roundtrip JSON tests via `std.json.Cursor` + ecosystem NVD correlation tests |

## Known Limitations & Scope Notes

- **VERS (`vers:...` version range evaluation):** The `vers` qualifier is preserved and percent-encoded per ECMA-427 Annex B.3.6, while full ECMA-436 version-range evaluation (`vers:pypi/>=1.0|<2.0`) is out of scope for `v0.1.0`.
- **CPE Applicability Language (NIST IR 7698):** Boolean CPE logic trees (`AND`/`OR`/`NEGATE` `cpe-lang:logical-test`) are not included in `v0.1.0`; callers compose them directly over `Cpe.matches`.
- **PURL → CPE correlation:** `purl_to_cpe_candidates` is heuristic and deterministic (pure offline, zero external dictionaries); authoritative mapping against NVD requires matching candidates against an NVD CPE dictionary feed.
- **Blood keyword escape:** Because `namespace` is a reserved keyword in Blood, the struct field and builder method are spelled `r#namespace`.

<!-- blood-libs:benchmarks:start -->
## Benchmarks (Blood `v0.0.26` / pkg `v0.1.0` vs Rust `1.101`)

Measured on Linux x86_64 (AMD Ryzen 9 9950X3D, Ubuntu 24.04 Docker, Clang 18.1.3, LLD/`wasm-ld` 18.1.3, `rustc 1.101.0`, Node.js v22.24.0 V8, `wasm-opt` 108, `gzip -9 -n`) against `packageurl` 0.7.1 + `cpe-nistir` 0.1.0 using identical fixtures, identical FNV-1a 64-bit output checksums (`18245214925072023268`), ABBA interleaving, and `5×` liveness gates. Full harness and all 340 libraries: [`Blood-Libs/benchmarks`](https://github.com/Blood-Libs/benchmarks).

**Workload:** 61-purl-cpe Benchmark Workload (PURL 1.0 / ECMA-427 + NIST CPE 2.3 Naming & Matching)

| Metric | Blood `v0.0.26` (`0 unsafe`) | Rust `1.101` (`lto=fat`) | Comparison |
|---|---:|---:|---|
| **Native x86_64 speed** (median, 15 ABBA) | 0.345 ms/call | 0.765 ms/call | **Blood 2.22× faster** |
| **Native Peak RSS** (`/usr/bin/time -v`) | 1892 KiB | 2236 KiB | -15% |
| **Native ELF binary** (stripped release) | 221.3 KiB | 390.2 KiB | -43% |
| **Release build time** (cold) | 1.8s | 4.8s | 2.7× faster Blood build |
| **WASM32 speed** (Node V8, 0 host imports) | 0.731 ms/call | 1.078 ms/call | **Blood 1.47× faster** |
| **WASM32 `speed` size** (raw / `gzip -9 -n`) | 99.4 KiB / **35.9 KiB** | 112.0 KiB / 44.2 KiB | -19% gzip |
| **WASM32 `size + wasm-opt -Oz`** (raw / gz) | 63.0 KiB / **27.7 KiB** | 83.3 KiB / 39.0 KiB | -29% gzip |
| **Native LLVM test suite** (`--engine native`) | `ok listed=0 picked=73 executed=73 passed=73 failed=0 skipped=0 refused=0` (0.86s) | — | 0 failed, 0 refused |

> **Honest note:** **Blood is 2.22× faster natively** (`0.345 ms` vs `0.765 ms`) and **Blood is 1.47× faster in WASM32** (-29% `Oz` gz), with `0 unsafe`, `caps: []`, -43% native ELF, and -15% Peak RSS.
<!-- blood-libs:benchmarks:end -->

<!-- blood-libs:sponsor:start -->
## Sponsor

<p align="center">
  <a href="https://nerdofertas.com/">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/Blood-Libs/.github/main/assets/sponsor-strip-dark.svg">
      <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/Blood-Libs/.github/main/assets/sponsor-strip-light.svg">
      <img alt="Maintained and sponsored by Nerd Ofertas (nerdofertas.com)" src="https://raw.githubusercontent.com/Blood-Libs/.github/main/assets/sponsor-strip-light.svg" width="100%">
    </picture>
  </a>
</p>

Maintained and sponsored by [Nerd Ofertas](https://nerdofertas.com/).
<!-- blood-libs:sponsor:end -->

## License & Attribution

Licensed under the **MIT License** — see [LICENSE](LICENSE) and [NOTICE.md](NOTICE.md).
