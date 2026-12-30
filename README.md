# `purl_cpe`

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

## License & Attribution

Licensed under the **MIT License** — see [LICENSE](LICENSE) and [NOTICE.md](NOTICE.md).
