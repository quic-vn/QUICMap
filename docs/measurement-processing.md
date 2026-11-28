# Measurement processing

## Scope and implementation provenance

Each connection row represents an attempt. Coverage and protocol-feature distributions count distinct IP addresses within each country, address family and round. Several attempts can reach the same address with different hostnames or outcomes.

The acquisition code cited here was inspected at `52606726cd6c505040e48f8a35bddb9e414c14ee`. The study's offline scripts are identified by digest below. The public [regional summary script](../analyze_asean_outputs.py) uses a simpler blank-error test in `analyze_run`. Reproducing the study's counts requires the full predicate below.

## Hostname selection

The [IPv4 generator](../ipv4/quic_scanner_ipv4/qscanner_input.py) and [IPv6 generator](../ipv6/quic_scanner_ipv6/qscanner_input.py) initially write one row per distinct valid address string in input order. In `load_ptr_map`, both take the first PTR answer, preferring `answer` over `rdata`, trim whitespace and trailing dots, and keep the last usable record for an address. IPv4 requires `NOERROR`. IPv6 reads the nested PTR answer without a separate status test. An unresolved name leaves the hostname field blank. The optional IPv4 file fallback is omitted in the pipeline invocation.

The [IPv4 database builder](../ipv4/build_domain_ip_db.py) parses local text, CSV and JSON domain/address observations and validates IP addresses. Its `norm_domain` trims whitespace, lowercases the name and removes a final dot. The builder groups by domain and address and creates a unique index on that pair.

When enrichment is enabled, every IPv4 input row with an address is eligible, including rows with PTR names. The [IPv4 pipeline](../ipv4/scan_pipeline.sh) passes a configurable limit of 300 by default. In the [enrichment script](../ipv4/quic_scanner_ipv4/domain_enrichment.py), `lookup_domains_stream` executes `SELECT domain FROM domain_ip WHERE ip = ? LIMIT ?`. Each nonempty match replaces the original hostname in a new input row. Without a match the original row survives, including a blank name. The limit applies per lookup. Above the limit SQLite's retrieval order determines the subset, with no explicit ordering or ranking. The [IPv6 pipeline](../ipv6/scan_pipeline.sh) uses its PTR-derived CSV directly.

Both pipelines pass `test_input.csv` to QScanner. In the inspected scanner source, `scanning/scan.go` assigns the input hostname to the per-attempt TLS configuration's `ServerName` and to the target metadata. Establishing the SNI actually transmitted during a historical attempt requires corresponding ClientHello evidence.

## Handshake validation and IP-level accounting

Read `qscanner/output/quic_connection_info.csv` within each run. In `audit_revision.py`, `ip` strips surrounding whitespace and square brackets, parses the address using Python's `ipaddress.ip_address`, and uses the canonical string as the set key. The audit asserts that every connection row has a valid address. Alternate spellings of the same IPv6 address therefore count once.

The predicate `ok` requires all of the following:

- `errorMessage` is empty after trimming whitespace.
- `port` is the literal string `443` and `quicVersion` differs from the empty string and the literal `0`.
- `startTime` and `handshakeTime` parse as positive integers with `handshakeTime >= startTime`. An unparsable timestamp fails the predicate.

**A** contains the canonical addresses in the connection file. **H** contains addresses with at least one qualifying row. **F = A minus H** contains failed-only addresses. Inclusion in scanner input alone does not establish an attempt. An IP with one success and three failures contributes one confirmed IP, zero failed-only IPs and three failed attempt rows. Per run, attempted IPs equal confirmed plus failed-only IPs. TLS metadata availability is assessed after confirmation.

## Representative-record selection

For each confirmed IP in a run, `supplementary_checks.py::main` takes the smallest tuple **(integer startTime, integer targetid, hostname string)** among successful rows. An exact tie retains the first row in file order. This gives each confirmed IP one vote per feature even when multiple hostnames succeed.

Read the negotiated version from that connection row. Join it within the run to `qscanner/output/tls_shared_config.csv` on **(targetid string, canonical address, port string, hostname string)** using `audit_revision.py::key`. Identical duplicate TLS rows supply one observation. Zero matches or conflicting row contents leave TLS features unresolved. The analysis keeps the selected connection even if a later attempt has more complete metadata. The matched row supplies `ciphersuite` and negotiated ALPN from extension 16 (`audit_revision.py::alpn`).

## Transport-parameter extraction

The statistic measures whether the peer advertised `disable_active_migration` during the selected handshake. It does not test a path change. In `supplementary_checks.py`, `migration` parses `serverEncryptedExtensions` in the matched TLS row as a JSON list of ID/payload pairs. It requires exactly one extension with ID 57, restores Base64 padding and decodes with validation. It consumes the complete payload as successive parameter IDs, lengths and value bytes. Both ID and length are QUIC variable-length integers whose leading two bits specify the encoded width of 1, 2, 4 or 8 bytes (`varint`).

| Result | Evidence in the selected record |
| --- | --- |
| Present | The complete payload parses, IDs are unique, and ID `0x0c` occurs with length zero. |
| Absent | The complete payload parses and contains no `0x0c`. An extension with an empty decoded payload also takes this branch. |
| Unavailable | No unambiguous TLS match, empty or missing extension field, or zero or multiple entries for extension 57. |
| Malformed | The supplementary decoder detects an error such as invalid JSON or Base64, a truncated integer or value, a duplicate parameter ID, or a nonempty value for `0x0c`. Its counter preserves this distinct label. |

The later IPv6 cross-check (`verify_raw_20261008.py::state` and its caller) uses the same parameter encoding. A missing extension in a valid list yields unavailable. Missing or conflicting TLS matches, duplicate extension 57 and invalid encodings interrupt verification. None establishes parameter absence. Neither decoder branches on the negotiated QUIC version or uses the Boolean in `quic_shared_config.csv` as wire evidence.

## Known provenance gaps

Individual retained IPv4 logs document a limit of 300. The evidence does not identify every historical scanner build, database snapshot or effective configuration. Recovering the exact over-limit subset requires the historical scanner input or equivalent database and retrieval conditions. Negotiated features depend on the scanner offer.

The following archive-relative paths and SHA-256 digests identify the offline code inspected. These scripts and the historical raw observations are outside the cited public revision.

| Archive-relative script | SHA-256 |
| --- | --- |
| `revision/audit_revision.py` | `fe1156f575c49118ee3994b4653d1a4f12fe9f4f62df18a9305c3f0a9373d8ee` |
| `revision/supplementary_checks.py` | `9f16d2dfeaea301c5c4dbdc6339a9191ba15a7b1973e9e80c00ed9446df64e90` |
| `output/reply-letter-review/qa/verify_raw_20261008.py` | `630a59a8229325574173412f7e37e78741c3db69ecd2f00a92ea3d6a6a9d5a0d` |
