# Held-out JavaScript/TypeScript scanner corpus

Small programs in the styles the scanner is meant for (Express, Koa-free plain Node `http`,
Electron main processes, browser and socket.io clients, CLI scripts, TypeScript with knex and
Prisma), each with real vulnerabilities marked `// expect: CWE-xx` and safe look-alikes next to
them. Written after the scanner's development cases (`tests/scan_cases_js`) and not used to tune it.

    python -m repopilot scan-bench --corpus benchmarks/scan_corpus_js --tools eslint,njsscan
