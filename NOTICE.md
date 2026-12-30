# Third-Party Notices and Attribution

This package (`purl_cpe`) is an independent, clean-room implementation of **Package URL (PURL 1.0 / ECMA-427 2nd Edition)**, **NIST CPE 2.3 Naming (NIST IR 7695)**, **NIST CPE 2.3 Name Matching (NIST IR 7696)**, and **CycloneDX / SPDX SBOM vulnerability reference utilities** written in pure Blood `v0.0.26` (`caps: []`, zero `unsafe`, zero I/O, zero external dependencies, compatible with native LLVM targets, the Blood BIR VM, and freestanding `wasm32-unknown-unknown`).

## Upstream References Studied

### 1. `package-url/purl-spec` (ECMA-427 2nd Edition)
- **Repository:** <https://github.com/package-url/purl-spec>
- **Commit studied:** `08c6a3bbb36acdc284fda8270c805ba76e43f16a`
- **Original License:** MIT (`SPDX-License-Identifier: MIT`)
- **Original Copyright:** Copyright (c) the purl authors

The ECMA-427 Package-URL specification (`Clause-5-Package-URL-Specification.md`, `Annex-B-Recommended-Qualifiers.md`, `Annex-C-ABNF-Grammar.md`, `how-to-parse.md`, `how-to-build.md`), all 45 registered PURL type definitions (`types/*-definition.json`, `purl-types-index.json`), and all 613 official conformance test cases (`tests/spec/specification-test.json` and all 44 `tests/types/*-test.json` files) were studied from `package-url/purl-spec` and ported cleanly to pure Blood.

### 2. NIST IR 7695 — Common Platform Enumeration: Naming Specification Version 2.3
- **Publisher:** National Institute of Standards and Technology (NIST), August 2011
- **Status:** Public domain U.S. Government technical specification (<https://csrc.nist.gov/pubs/ir/7695/final>)

All 11 WFN attributes, AVSTRING quoting/wildcard rules (§5.3.2), CPE 2.2 URI binding & Table 6-1 percent-encoding with packed `~edition~sw_edition~target_sw~target_hw~other` fields (§6.1), Formatted String `cpe:2.3:` binding (§6.2), and `wfn:[...]` binding were implemented clean-room from NIST IR 7695.

### 3. NIST IR 7696 — Common Platform Enumeration: Name Matching Specification Version 2.3
- **Publisher:** National Institute of Standards and Technology (NIST), August 2011
- **Status:** Public domain U.S. Government technical specification (<https://csrc.nist.gov/pubs/ir/7696/final>)

The 4-valued set-theoretic matching relations (`Equal`, `Superset`, `Subset`, `Disjoint`), Table 6-2 single-attribute comparison matrix, Section 6.3.2 case-insensitive logical-character wildcard matching (`?` 0-or-1 semantics and escaped literal character counting), and Section 7 Table 7-2 multi-attribute WFN combination rules were implemented clean-room from NIST IR 7696.

### 4. SBOM & Vulnerability Advisory Standards
- **CVE Record Format:** CVE Program (`CVE-YYYY-NNNN+`)
- **GitHub Security Advisory (GHSA):** 20-character unambiguous alphabet `[23456789cfghjmpqrvwx]`
- **OSV Schema:** Open Source Vulnerability schema (<https://ossf.github.io/osv-schema/>)
- **CycloneDX / SPDX:** SBOM package/CPE/vulnerability identifier interoperability conventions
