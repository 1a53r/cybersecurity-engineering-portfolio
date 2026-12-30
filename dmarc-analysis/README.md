# Offline DMARC aggregate-report analysis

An AI-assisted, standalone Python standard-library demonstration of aggregate email-authentication reporting. All samples are invented, use reserved example domains and documentation-only IP addresses, and do not represent actual mail traffic or an organization. This demonstration is not validated on a production system.

## Run

Requires Python 3.10+; no dependencies or network access.

```bash
python dmarc_cli.py --known-source 192.0.2.10 samples/aggregate.xml
python dmarc_cli.py --known-source 192.0.2.10 samples/aggregate.xml > report.csv
python -m unittest discover -s tests -v
```

The first command emits CSV; diagnostic messages go to standard error. Provide additional XML paths to analyze more than one report. Repeat `--known-source IP` to supply explicit exact IPs for this run. An absent source inventory means every source is unclassified; this is a prompt to investigate, not an abuse verdict.

## Data and interpretation

The example contains 100 synthetic messages: 80 with aligned pass on both mechanisms, 15 with reported raw DKIM and SPF authentication pass but neither aligned (a local-policy override is reported), and five with neither passing. The overall aligned pass rate is **80.00%**. The raw DKIM and SPF pass counts are each 95; these are not interchangeable with alignment. Disposition is reported separately: 95 messages have `none` and five have `reject`. A disposition of `none` does not establish successful DMARC evaluation or delivery; it means that was the receiver's reported disposition.

The CLI weights each record's outcomes by its message count. Raw mechanism passes count each message represented by a record once if at least one result for that mechanism reports pass. For alignment, the reported standard-format policy-evaluated DKIM and SPF statuses are used as supplied; either passing qualifies as a DMARC aligned pass. Both passing is counted once. Pass percentage uses all represented messages as denominator; a zero-message input produces N/A. The CSV has per-IP metrics followed by a weighted overall TOTAL. Inspect the deterministic expected result at `samples/expected.csv`.

Sources are grouped across supplied reports. A known IP can still be flagged for alignment failures; absence of a review flag does not prove legitimacy. Authentication failures and unidentified sources have benign as well as malicious explanations. An analyst should establish provenance and context before determining whether corrective action is appropriate. No enforcement recommendation or policy change is automated.

## Validation and safe processing

- Reads only local XML files explicitly named on the command line; no network, DNS, mailbox, compressed archive, or external file lookup.
- Caps each XML input at 2,000,000 bytes. Requires UTF-8 (optional BOM), rejects NUL, DTD and entity declarations before parsing. Does not resolve external entities or process XInclude. Unknown elements are ignored rather than executed.
- Implements a deliberately conservative subset of the legacy RFC 7489 unnamespaced aggregate format; validates required fields and cardinality, selected enums, numeric ranges, date range order, IP identifiers, ASCII domain names and a restricted subset of reporter emails and report IDs. Individual rows may represent zero messages. Unsupported versions, encodings, namespaced documents, or malformed required fields fail with exit code 2 and no partial CSV. Optional schema fields and unknown extensions are not comprehensively validated; this is not a complete XSD validator.
- Uses the tuple (normalized reporter email, policy domain, report ID) as a local dedup key. Identical file bytes are skipped; any other bytes for that key are a conflict and abort the run, even if only formatting differs. No cross-run persistence or cross-reporter overlap detection is implemented.
- CSV values are restricted to canonical IPs, fixed labels and numeric fields (no untrusted free-text metadata written to CSV).

## Standards references and limitations

Design target: the legacy aggregate report schema and evaluation semantics defined by [RFC 7489 (DMARC)](https://www.rfc-editor.org/rfc/rfc7489), particularly sections 3.1, 6.6.2 and 7.2 and Appendix C. Related official standards: [RFC 7208 (SPF)](https://www.rfc-editor.org/rfc/rfc7208), [RFC 6376 (DKIM)](https://www.rfc-editor.org/rfc/rfc6376), [RFC 2606 (reserved example domains)](https://www.rfc-editor.org/rfc/rfc2606), [RFC 5737 (documentation IPs)](https://www.rfc-editor.org/rfc/rfc5737). This implementation intentionally targets a narrow, historical format and makes no claim of conformance to later standards.

No independent DNS/public suffix lookups, organizational-domain calculation, message-level cryptographic verification, mail-flow investigation, report signature/provenance checks, or recomputation of alignment is performed. The tool trusts reported statuses, which may be inconsistent or fabricated. It does not infer message deliveries, message-level uniqueness, source ownership, or receiver enforcement. Reporting periods may overlap across distinct report IDs, and totals therefore describe report observations rather than necessarily distinct messages. Header From and policy domain are validated syntactically but not related by policy discovery. Mixed-domain analysis combines sources, so process one policy domain at a time when interpreting the output. A production pipeline would require resource limits on total input count, operational error handling, full schema/version support, dedup storage, report-source authentication, monitoring, and human review. No real traffic was used or processed.

## Tests

The local test suite covers weighted counts, raw vs aligned authentication, disposition independence, one-mechanism alignment, zero denominator, review labels, duplicate and conflicting reports, malformed XML, DTD and entity declarations, input cap, unsupported encoding and NUL bypass, unknown fields, invalid required values, multiple authentication results, and success/failure CLI behavior.
