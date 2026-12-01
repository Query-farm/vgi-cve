<p align="center">
  <a href="https://query.farm">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://query.farm/media-kit/logo/wordmark-dark.svg">
      <img src="https://query.farm/media-kit/logo/wordmark-light.svg" alt="Query.Farm" width="300">
    </picture>
  </a>
</p>

<h1 align="center">CVE Lookup, Exploit Prioritization & CVSS Scoring in DuckDB</h1>

<p align="center">
  <a href="https://github.com/Query-farm/vgi-cve/actions/workflows/ci.yml"><img src="https://github.com/Query-farm/vgi-cve/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"></a>
  <a href="https://github.com/Query-farm/vgi-cve/releases/latest"><img src="https://img.shields.io/github/v/release/Query-farm/vgi-cve?sort=semver&color=45632F" alt="Latest release"></a>
  <a href="https://query.farm/products/orchard/connectors/cve/"><img src="https://img.shields.io/badge/docs-Orchard-D9A441" alt="Documentation on Orchard"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="License: MIT"></a>
  <a href="https://query.farm/vgi/"><img src="https://query.farm/media-kit/shields/vgi-worker.svg" alt="vgi worker: query.farm" height="20"></a>
</p>

<p align="center"><b>vgi-cve</b> · a <a href="https://query.farm/vgi/">VGI</a> worker by <a href="https://query.farm">Query.Farm</a></p>

A [VGI](https://query.farm) worker, written in **Go**, that looks up
**CVE / vulnerability data** from the [NVD 2.0 API](https://nvd.nist.gov/developers/vulnerabilities),
flags **known-exploited CVEs** from the [CISA KEV catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog),
scores **exploit likelihood** with [FIRST EPSS](https://www.first.org/epss/),
finds **open-source package advisories** on [OSV.dev](https://osv.dev), and
computes **CVSS v3.1 scores** — all exposed as DuckDB/SQL functions. It is a
defensive vulnerability-management tool.

<p align="center">
  <a href="https://query.farm/products/orchard/connectors/cve/">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://query.farm/media-kit/products/orchard/orchard-banner-dark.png">
      <img src="https://query.farm/media-kit/products/orchard/orchard-banner-light.png" alt="Documentation and hosting on Orchard: every function and table with runnable examples; run it yourself or let Query.Farm host it" width="640">
    </picture>
  </a>
</p>

## Quick start

```sql
SET allow_extension_repositories = 'allowed';

CREATE EXTENSION REPOSITORY IF NOT EXISTS query_farm
    WITH PREFIX 'https://duckdb-extensions.query.farm';

INSTALL vgi FROM query_farm;
LOAD vgi FROM query_farm;

ATTACH 'cve' AS cve (
  TYPE vgi,
  LOCATION 'github-auto://Query-farm/vgi-cve'
);

-- Compute the CVSS v3.1 base score for the Log4Shell vector (9.8).
SELECT cve.main.cvss_base_score(
  'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'
);

-- Map a numeric CVSS base score to its qualitative severity band
-- (CRITICAL).
SELECT cve.main.cvss_severity(9.8);

-- Score a vector and bucket it into a severity band in one query.
SELECT cve.main.cvss_severity(
  cve.main.cvss_base_score('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H')
);
```

## Documentation

- **[Orchard: CVE Lookup, Exploit Prioritization & CVSS Scoring](https://query.farm/products/orchard/connectors/cve/)**: every function and table, with examples you can run, and setup for each way to run the worker (release binary, signed Docker image, or your own server).
- [Catalog reference](https://query.farm/products/orchard/connectors/cve/#catalog): the full list of functions and tables with their arguments and columns.
- [Executed notebooks](notebooks/README.md): worked analyses using the published worker.
- [What is VGI?](https://query.farm/vgi/): the protocol that connects workers like this one to DuckDB.

<p align="center">
  <a href="https://query.farm/vgi/"><img src="https://query.farm/media-kit/products/vgi/vgi-logo.png" alt="VGI: Vector Gateway Interface" width="160"></a>
</p>

## Development

```sh
make build        # builds ./vgi-cve-worker and ./mockserver
```

## License

MIT, see [LICENSE](LICENSE). Written by [Query.Farm](https://query.farm).

Copyright 2026 Query Farm LLC - https://query.farm
