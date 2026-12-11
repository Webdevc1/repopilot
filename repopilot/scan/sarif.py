"""SARIF 2.1.0 output: the standard format GitHub code scanning and IDEs understand."""


def to_sarif(findings, version="0.1.0"):
    rules = {}
    for f in findings:
        rules.setdefault(f.cwe, {"id": f.cwe, "name": f.title.replace(" ", ""), "shortDescription": {"text": f.title},
                                 "helpUri": f"https://cwe.mitre.org/data/definitions/{f.cwe.split('-')[1]}.html"})
    results = []
    for f in findings:
        flow = [{"location": {"physicalLocation": {"artifactLocation": {"uri": s.file}, "region": {"startLine": s.line}},
                              "message": {"text": s.note}}} for s in f.path]
        results.append({
            "ruleId": f.cwe, "level": "error",
            "message": {"text": f"{f.title}: untrusted input reaches {f.sink} in {f.function}()"},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.file},
                                                "region": {"startLine": f.line, "startColumn": f.col + 1}}}],
            "codeFlows": [{"threadFlows": [{"locations": flow}]}],
        })
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "RepoPilot Scan", "version": version, "rules": list(rules.values())}},
                      "results": results}]}
