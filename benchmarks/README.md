# Benchmark harness

Score a run against a seeded corpus without executing real tools on the host.

1. Record the expected findings for the lab (OWASP Juice Shop, DVWA, a
   deliberately vulnerable API, one lab host) in `expected.json`:

   ```json
   [
     {"title": "SQL injection in id", "target": "https://lab.test/item?id=1", "cwe": ["CWE-89"]}
   ]
   ```

2. Export the findings from a run (store JSON or a `--formats json` report) as
   `findings.json`.

3. Score:

   ```bash
   python -m vuln_scanner.benchmark benchmarks/expected.json benchmarks/findings.json
   ```

Metrics: expected, detected, unique, true/false positives, duplicates,
evidence-backed findings, recall and precision. Real scans still run only
inside the container; this harness only reads results.

Run the same corpus three times to measure determinism, and compare the
result with and without LLM enrichment.
