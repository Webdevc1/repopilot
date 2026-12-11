# Held-out scanner corpus

Written separately from `tests/scan_cases/` (which the scanner was developed against), to get an
honest precision/recall number. Every vulnerable line ends with `# expect: CWE-xx`; every other
line is supposed to be safe. Some cases are deliberately beyond what static taint analysis can
prove (an allow-list check, state stored on `self`), so a perfect score is not expected.
