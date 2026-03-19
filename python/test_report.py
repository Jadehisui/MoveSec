import sys
sys.path.insert(0, ".")
from report_generator import ReportGenerator

results = {
    "file_path": "test.move",
    "language": "sui_move",
    "vulnerabilities": [
        {
            "severity": "high",
            "type": "Unprotected AdminCap",
            "description": "AdminCap is shared, any address can call admin functions.",
            "line": 12, "column": 1,
            "code_snippet": "transfer::share_object(AdminCap { id: object::new(ctx) });",
            "recommendation": "Use transfer::transfer to send AdminCap to a trusted address.",
            "cwe_id": "CWE-284",
            "source": "static",
        }
    ],
    "summary": "One high severity issue found.",
    "detailed_analysis": "",
    "risk_score": 7.0,
    "statistics": {"total": 1, "critical": 0, "high": 1, "medium": 0, "low": 0, "info": 0},
    "active_skills": ["Access Control"],
    "lsp_errors": [
        {"message": "Unused variable: x", "severity": 1, "line": 8, "code": None, "source": "move-analyzer"},
        {"message": "Type mismatch: expected u64, got u8", "severity": 0, "line": 15, "code": None, "source": "move-analyzer"},
    ],
}

rg = ReportGenerator()
html = rg.generate_html(results)
checks = [
    ("doc link",     "docs.sui.io" in html),
    ("lsp section",  "Move Analyzer Diagnostics" in html),
    ("lsp error",    "Type mismatch" in html),
    ("skills badge", "Access Control" in html),
    ("vuln card",    "Unprotected AdminCap" in html),
]
for name, ok in checks:
    print(f"  {'OK  ' if ok else 'FAIL'} {name}")

md = rg.generate_markdown(results)
ok_md = "Move Analyzer Diagnostics" in md
print(f"  {'OK  ' if ok_md else 'FAIL'} markdown lsp")
