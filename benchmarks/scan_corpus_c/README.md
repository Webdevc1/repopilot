# Held-out C/C++ scanner corpus

Written separately from `tests/scan_cases_c` (which the C/C++ scanner was built against), in the
style of small real programs: a CGI tool, a socket server, an image loader, a database client.
Vulnerable lines carry `// expect: CWE-xx`. Each file also has safe versions, some protected by
validation a static analyzer can't see (`valid_host()`, a `..` check), so false alarms there are
expected and counted. Score with:

    python -m repopilot scan-bench --corpus benchmarks/scan_corpus_c --tools flawfinder
