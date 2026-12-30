# Changelog

All notable changes to `purl_cpe` are documented in this file.

## [0.1.0] - 2026-12-30

### Added
- **Package URL (`purl.blood`, `purl_types.blood`):**
  - Full ECMA-427 2nd Edition / `package-url/purl-spec` parser (`Purl.parse`), strict ECMA-427 parser (`Purl.parse_strict`), component builder (`Purl.from_components`, `PurlBuilder`), canonical emitter (`Purl.to_canonical`, `Purl.write_canonical`), and semantic matcher (`Purl.matches`).
  - Complete registry and normalization rules for all **45 registered ECMA-427 PURL types** (`alpm`, `apk`, `bazel`, `bitbucket`, `bitnami`, `brew`, `cargo`, `chrome-extension`, `cocoapods`, `composer`, `conan`, `conda`, `cpan`, `cran`, `deb`, `docker`, `gem`, `generic`, `git`, `github`, `golang`, `hackage`, `hex`, `huggingface`, `julia`, `luarocks`, `maven`, `mlflow`, `nix`, `npm`, `nuget`, `oci`, `opam`, `otp`, `pub`, `pypi`, `qpkg`, `rpm`, `spack`, `swid`, `swift`, `vcpkg`, `virtual`, `vscode-extension`, `yocto`) plus unregistered custom type support per Clause 5.7.
  - Zero-allocation validators `is_valid_purl`, `is_valid_purl_strict`, and `is_registered_purl_type` verified under `@budget(max_heap_allocs: 0)` with streaming RFC 3629 UTF-8 percent-decode verification.
  - **100% conformance (`613/613` official cases)** with the upstream `package-url/purl-spec` test suite (`tests/spec/specification-test.json` + all 44 `tests/types/*-test.json`).
- **NIST CPE 2.3 Naming (`cpe.blood`):**
  - Full 11-attribute Well-Formed Name (`Cpe`, `CpePart`, `CpeValue`, `CpeBuilder`) implementing NIST IR 7695.
  - Lossless bidirectional parsers and formatters for all three official bindings: Formatted String (`cpe:2.3:...`), CPE 2.2 URI (`cpe:/...`, including Table 6-1 percent-encoding, `%01`/`%02` wildcards, standalone `\-` <-> `%2d`, and packed `~edition~sw_edition~target_sw~target_hw~other`), and WFN (`wfn:[...]`), plus auto-detecting `Cpe.parse`.
  - Zero-allocation validators `is_valid_cpe_fs`, `is_valid_cpe_uri`, `is_valid_cpe_wfn`, and `is_valid_cpe` verified under `@budget(max_heap_allocs: 0)`.
- **NIST CPE 2.3 Name Matching (`cpe_match.blood`):**
  - Full NIST IR 7696 4-valued set-theoretic matching (`CpeRelation`: `Equal`, `Superset`, `Subset`, `Disjoint`), `cpe_compare`, `compare_avstring`, `compare_value`, `compare_part`, `Cpe.matches`, `Cpe.overlaps`, and `CpeRelation.invert`.
  - Exact case-insensitive logical-character wildcard matching (`?` 0-or-1 semantics, `*` 0..∞, escaped punctuation counted as 1 logical character, and exact wildcard-vs-wildcard language inclusion preserving universal symmetry and `Subset <-> Superset` duality).
  - Verified zero heap allocations under `@budget(max_heap_allocs: 0)`.
- **SBOM & Vulnerability Reference Utilities (`sbom.blood`):**
  - RFC 8259 JSON serialization (`Purl.to_json`, `Cpe.to_json`, `VulnRef.to_json`) backed by `std.json.Writer`.
  - Strict parsers and zero-allocation validators for `CVE-YYYY-NNNN+`, `GHSA-xxxx-xxxx-xxxx` (20-char unambiguous alphabet), and OSV advisory IDs (`RUSTSEC`, `PYSEC`, `GO`, `DSA`, `RHSA`, etc.).
  - Deterministic `purl_to_cpe_candidates(purl)` SBOM-to-NVD correlation helper across major ecosystems.
- **Verification Suite:** 73 Blood tests (including all 613 upstream `purl-spec` cases, NIST IR 7695/7696 vectors, `@budget(max_heap_allocs: 0)` proofs, and 6 `std.Tape` property/fuzz test suites).
