"""
MoveSec — Security report generator.
Produces self-contained HTML and Markdown reports from analysis results.
"""
from __future__ import annotations

import html as _html
import os
from datetime import datetime, timezone
from typing import Any

from sui_docs import SuiDocsProvider

_docs = SuiDocsProvider()


# ── Colour palette ────────────────────────────────────────────────────────────
_SEV_COLOR = {
    "critical": "#ff4757",
    "high":     "#ff6348",
    "medium":   "#ffa502",
    "low":      "#2ed573",
    "info":     "#1e90ff",
}

_SEV_BG = {
    "critical": "#2d0a0a",
    "high":     "#2d1800",
    "medium":   "#2d2000",
    "low":      "#0a2d14",
    "info":     "#0a1a2d",
}


class ReportGenerator:

    # ─── HTML report ──────────────────────────────────────────────────────────
    def generate_html(self, results: dict[str, Any]) -> str:
        vulns   = results.get("vulnerabilities", [])
        stats   = results.get("statistics", self._calc_stats(vulns))
        risk    = results.get("risk_score", 0.0)
        lang    = results.get("language", "move").replace("_", " ").title()
        fpath   = _html.escape(os.path.basename(results.get("file_path", "unknown.move")))
        summary = _html.escape(results.get("summary", ""))
        detail  = _html.escape(results.get("detailed_analysis", ""))
        ts      = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        skills  = results.get("active_skills", [])

        risk_color = (
            "#ff4757" if risk >= 7 else
            "#ffa502" if risk >= 4 else
            "#2ed573"
        )

        vuln_cards = "\n".join(self._vuln_card(v, results.get("language", "sui_move")) for v in vulns)
        stat_bars  = self._stat_bars(stats)
        skills_html = ""
        if skills:
            badges = "".join(
                f'<span style="background:#1f2937;border:1px solid #374151;border-radius:4px;'
                f'padding:0.2rem 0.6rem;font-size:0.75rem;color:#9ca3af;margin-right:0.4rem;">'
                f'{_html.escape(s)}</span>'
                for s in skills
            )
            skills_html = (
                f'<div style="margin-bottom:1.5rem"><span style="font-size:0.75rem;'
                f'text-transform:uppercase;letter-spacing:1px;color:var(--muted);">Active Skills&nbsp;&mdash;&nbsp;</span>'
                f'{badges}</div>'
            )

        # LSP errors section
        lsp_errors = results.get("lsp_errors", [])
        lsp_html = ""
        if lsp_errors:
            sev_labels = {0: "Error", 1: "Warning", 2: "Info", 3: "Hint"}
            sev_colors = {0: "#ff4757", 1: "#ffa502", 2: "#1e90ff", 3: "#8b949e"}
            rows = ""
            for e in lsp_errors:
                esev  = int(e.get("severity", 1))
                emsg  = _html.escape(str(e.get("message", "")))
                eline = e.get("line", "")
                elbl  = sev_labels.get(esev, "Warning")
                ecol  = sev_colors.get(esev, "#ffa502")
                rows += (
                    f'<div style="display:flex;align-items:flex-start;gap:.75rem;'
                    f'padding:.5rem .75rem;border-bottom:1px solid var(--border);font-size:.82rem;">'
                    f'<span style="color:{ecol};font-weight:700;white-space:nowrap;">{elbl}</span>'
                    f'<span style="color:var(--muted);font-family:var(--mono);white-space:nowrap;">L{eline}</span>'
                    f'<span style="color:var(--text);">{emsg}</span></div>'
                )
            lsp_html = (
                f'<div class="section-title" style="margin-top:2rem">'
                f'Move Analyzer Diagnostics ({len(lsp_errors)})</div>'
                f'<div style="background:var(--surface);border:1px solid var(--border);'
                f'border-radius:var(--radius);margin-bottom:2rem;overflow:hidden;">{rows}</div>'
            )

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>MoveSec Security Report — {fpath}</title>
<style>
  :root {{
    --bg:       #0d1117;
    --surface:  #161b22;
    --border:   #30363d;
    --text:     #c9d1d9;
    --muted:    #8b949e;
    --code-bg:  #0d1117;
    --radius:   8px;
    --font:     'Segoe UI', system-ui, sans-serif;
    --mono:     'Cascadia Code', 'Fira Code', 'JetBrains Mono', monospace;
  }}
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{ background: var(--bg); color: var(--text); font-family: var(--font);
         line-height: 1.6; padding: 2rem; }}
  h1,h2,h3 {{ color: #e6edf3; }}
  a {{ color: #58a6ff; text-decoration: none; }}
  a:hover {{ text-decoration: underline; }}

  .page-header {{
    display: flex; align-items: center; justify-content: space-between;
    border-bottom: 1px solid var(--border); padding-bottom: 1.5rem; margin-bottom: 2rem;
  }}
  .logo {{ font-size: 1.8rem; font-weight: 700; letter-spacing: -0.5px; }}
  .logo span {{ color: #58a6ff; }}
  .meta {{ font-size: 0.85rem; color: var(--muted); text-align: right; }}

  .grid-2 {{ display: grid; grid-template-columns: 1fr 1fr; gap: 1.5rem; margin-bottom: 2rem; }}
  @media (max-width: 700px) {{ .grid-2 {{ grid-template-columns: 1fr; }} }}

  .card {{
    background: var(--surface); border: 1px solid var(--border);
    border-radius: var(--radius); padding: 1.5rem;
  }}
  .card h3 {{ font-size: 0.75rem; text-transform: uppercase; letter-spacing: 1px;
              color: var(--muted); margin-bottom: 0.75rem; }}

  .risk-score {{
    font-size: 3.5rem; font-weight: 800; color: {risk_color};
    line-height: 1;
  }}
  .risk-label {{ font-size: 0.85rem; color: var(--muted); margin-top: 0.5rem; }}

  .stat-row {{ display: flex; align-items: center; gap: 0.75rem; margin-bottom: 0.6rem; }}
  .stat-label {{ width: 70px; font-size: 0.8rem; color: var(--muted); text-transform: capitalize; }}
  .stat-bar-wrap {{ flex: 1; height: 8px; background: var(--bg); border-radius: 4px; overflow: hidden; }}
  .stat-bar {{ height: 100%; border-radius: 4px; }}
  .stat-count {{ width: 30px; text-align: right; font-size: 0.8rem; font-weight: 600; }}

  .summary-card {{ margin-bottom: 2rem; }}
  .summary-card p {{ color: var(--muted); font-size: 0.95rem; margin-bottom: 0.5rem; }}

  .section-title {{
    font-size: 1rem; font-weight: 600; color: #e6edf3;
    border-bottom: 1px solid var(--border); padding-bottom: 0.5rem; margin-bottom: 1rem;
  }}

  .vuln-card {{
    border: 1px solid var(--border); border-radius: var(--radius);
    margin-bottom: 1.25rem; overflow: hidden;
  }}
  .vuln-header {{
    display: flex; align-items: center; gap: 0.75rem; padding: 0.9rem 1.25rem;
    background: var(--surface);
  }}
  .sev-badge {{
    display: inline-block; padding: 0.2rem 0.6rem; border-radius: 4px;
    font-size: 0.7rem; font-weight: 700; text-transform: uppercase;
    letter-spacing: 0.5px; white-space: nowrap;
  }}
  .vuln-type {{ font-weight: 600; font-size: 0.95rem; color: #e6edf3; }}
  .vuln-loc  {{ margin-left: auto; font-size: 0.75rem; color: var(--muted); font-family: var(--mono); }}
  .vuln-body {{ padding: 1rem 1.25rem; background: var(--bg); }}
  .vuln-desc {{ margin-bottom: 0.75rem; font-size: 0.9rem; color: var(--text); }}
  .code-block {{
    background: var(--code-bg); border: 1px solid var(--border); border-radius: 6px;
    padding: 0.75rem 1rem; font-family: var(--mono); font-size: 0.8rem;
    overflow-x: auto; white-space: pre; margin-bottom: 0.75rem; color: #e6edf3;
  }}
  .recommendation {{
    background: rgba(88,166,255,.08); border-left: 3px solid #58a6ff;
    padding: 0.6rem 0.9rem; border-radius: 0 4px 4px 0; font-size: 0.85rem;
  }}
  .recommendation strong {{ color: #58a6ff; }}
  .cwe-tag {{
    display: inline-block; font-size: 0.7rem; color: var(--muted);
    border: 1px solid var(--border); border-radius: 3px; padding: 0.1rem 0.4rem;
    margin-top: 0.5rem; font-family: var(--mono);
  }}
  .source-tag {{
    font-size: 0.65rem; padding: 0.15rem 0.4rem; border-radius: 3px;
    background: var(--border); color: var(--muted); text-transform: uppercase;
    letter-spacing: 0.5px;
  }}

  .detailed-analysis {{
    background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius);
    padding: 1.25rem; margin-top: 2rem; white-space: pre-wrap; font-size: 0.875rem;
    color: var(--muted); font-family: var(--font); line-height: 1.7;
  }}

  .footer {{ margin-top: 3rem; text-align: center; font-size: 0.75rem; color: var(--muted); }}
  .no-issues {{ text-align: center; padding: 2rem; color: #2ed573; font-size: 1.1rem; }}
</style>
</head>
<body>

<div class="page-header">
  <div>
    <div class="logo">Move<span>Sec</span></div>
    <div style="font-size:0.8rem;color:var(--muted);margin-top:0.25rem;">AI Security Audit Report</div>
  </div>
  <div class="meta">
    <div><strong>{fpath}</strong></div>
    <div>{lang} dialect</div>
    <div>{ts}</div>
  </div>
</div>

<div class="grid-2">
  <div class="card">
    <h3>Risk Score</h3>
    <div class="risk-score">{risk}</div>
    <div class="risk-label">out of 10.0</div>
  </div>
  <div class="card">
    <h3>Vulnerability Breakdown</h3>
    {stat_bars}
  </div>
</div>

<div class="card summary-card">
  <h3>Executive Summary</h3>
  <p>{summary}</p>
</div>

<div class="section-title">{stats['total']} Finding(s)</div>
{skills_html}
{vuln_cards if vulns else '<div class="no-issues">✓ No security issues detected</div>'}

{"<div class='section-title' style='margin-top:2rem'>Detailed Analysis</div><div class='detailed-analysis'>" + detail + "</div>" if detail else ""}

{lsp_html}

<div class="footer">
  Generated by MoveSec · Powered by Claude AI · {ts}
</div>
</body>
</html>"""

    # ─── Markdown report ──────────────────────────────────────────────────────
    def generate_markdown(self, results: dict[str, Any]) -> str:
        vulns   = results.get("vulnerabilities", [])
        stats   = results.get("statistics", self._calc_stats(vulns))
        risk    = results.get("risk_score", 0.0)
        lang    = results.get("language", "move").replace("_", " ").title()
        fpath   = os.path.basename(results.get("file_path", "unknown.move"))
        summary = results.get("summary", "")
        detail  = results.get("detailed_analysis", "")
        ts      = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

        lines: list[str] = [
            "# MoveSec Security Audit Report",
            "",
            f"| Field | Value |",
            f"|-------|-------|",
            f"| **File** | `{fpath}` |",
            f"| **Language** | {lang} |",
            f"| **Date** | {ts} |",
            f"| **Risk Score** | **{risk} / 10.0** |",
            f"| **Total Findings** | {stats['total']} |",
            "",
            "## Executive Summary",
            "",
            summary,
            "",
            "## Statistics",
            "",
            "| Severity | Count |",
            "|----------|-------|",
            f"| 🔴 Critical | {stats['critical']} |",
            f"| 🟠 High     | {stats['high']} |",
            f"| 🟡 Medium   | {stats['medium']} |",
            f"| 🟢 Low      | {stats['low']} |",
            f"| 🔵 Info     | {stats['info']} |",
            "",
        ]

        if not vulns:
            lines += ["## Findings", "", "No security issues detected. ✓", ""]
        else:
            lines += ["## Findings", ""]
            for i, v in enumerate(vulns, 1):
                sev   = str(v.get("severity", "info")).upper()
                vtype = v.get("type", "Unknown")
                desc  = v.get("description", "")
                rec   = v.get("recommendation", "")
                snip  = v.get("code_snippet", "")
                loc   = f"Line {v['line']}" if v.get("line") else "N/A"
                cwe   = v.get("cwe_id") or ""

                lines += [
                    f"### {i}. [{sev}] {vtype}",
                    "",
                    f"**Location:** {loc}  ",
                    f"**CWE:** {cwe if cwe else 'N/A'}  ",
                    f"**Source:** {v.get('source', 'ai')}",
                    "",
                    desc,
                    "",
                ]
                if snip:
                    lines += ["```move", snip, "```", ""]
                if rec:
                    lines += [f"> **Recommendation:** {rec}", ""]

        if detail:
            lines += ["## Detailed Analysis", "", detail, ""]

        lsp_errors = results.get("lsp_errors", [])
        if lsp_errors:
            sev_labels = {0: "Error", 1: "Warning", 2: "Info", 3: "Hint"}
            lines += [f"## Move Analyzer Diagnostics ({len(lsp_errors)})", ""]
            for e in lsp_errors:
                elbl = sev_labels.get(int(e.get("severity", 1)), "Warning")
                lines.append(f"- **{elbl}** (L{e.get('line','?')}): {e.get('message','')}")
            lines.append("")

        lines += [
            "---",
            "_Generated by MoveSec · Powered by Claude AI_",
        ]
        return "\n".join(lines)

    # ─── Private helpers ──────────────────────────────────────────────────────
    @staticmethod
    def _calc_stats(vulns: list[dict[str, Any]]) -> dict[str, int]:
        sev = [str(v.get("severity", "info")).lower() for v in vulns]
        return {
            "total":    len(vulns),
            "critical": sev.count("critical"),
            "high":     sev.count("high"),
            "medium":   sev.count("medium"),
            "low":      sev.count("low"),
            "info":     sev.count("info"),
        }

    @staticmethod
    def _stat_bars(stats: dict[str, int]) -> str:
        total = max(stats["total"], 1)
        rows  = ""
        for key in ("critical", "high", "medium", "low", "info"):
            count = stats.get(key, 0)
            pct   = round(count / total * 100)
            color = _SEV_COLOR.get(key, "#8b949e")
            rows += (
                f'<div class="stat-row">'
                f'<span class="stat-label">{key}</span>'
                f'<div class="stat-bar-wrap">'
                f'<div class="stat-bar" style="width:{pct}%;background:{color}"></div>'
                f'</div>'
                f'<span class="stat-count" style="color:{color}">{count}</span>'
                f'</div>'
            )
        return rows

    @staticmethod
    def _vuln_card(v: dict[str, Any], language: str = "sui_move") -> str:
        sev     = str(v.get("severity", "info")).lower()
        color   = _SEV_COLOR.get(sev, "#8b949e")
        bg      = _SEV_BG.get(sev, "#161b22")
        sev_u   = sev.upper()
        vtype   = _html.escape(str(v.get("type", "Unknown")))
        desc    = _html.escape(str(v.get("description", "")))
        rec     = _html.escape(str(v.get("recommendation", "")))
        snippet = _html.escape(str(v.get("code_snippet", "")))
        cwe     = _html.escape(str(v.get("cwe_id") or ""))
        source  = _html.escape(str(v.get("source", "ai")))
        loc     = f"Line {v['line']}" if v.get("line") else ""

        loc_html  = f'<span class="vuln-loc">{_html.escape(loc)}</span>' if loc else ""
        cwe_html  = f'<span class="cwe-tag">{cwe}</span>' if cwe else ""
        snip_html = f'<div class="code-block">{snippet}</div>' if snippet else ""

        # Official docs reference
        doc_entry = _docs.find_for_vuln_type(str(v.get("type", "")), language)
        if not doc_entry:
            doc_entry = _docs.find_for_vuln_type(str(v.get("description", "")), language)
        doc_html = ""
        if doc_entry:
            doc_url   = _html.escape(doc_entry.url)
            doc_title = _html.escape(doc_entry.title)
            doc_html  = (
                f'<div style="margin-top:.6rem;font-size:.78rem;">'
                f'<span style="color:var(--muted);">📖 Official Docs: </span>'
                f'<a href="{doc_url}" style="color:#58a6ff;">{doc_title}</a></div>'
            )

        return f"""
<div class="vuln-card">
  <div class="vuln-header" style="background:{bg};">
    <span class="sev-badge" style="background:{color};color:#fff">{sev_u}</span>
    <span class="vuln-type">{vtype}</span>
    <span class="source-tag">{source}</span>
    {loc_html}
  </div>
  <div class="vuln-body">
    <div class="vuln-desc">{desc}</div>
    {snip_html}
    <div class="recommendation"><strong>Fix:</strong> {rec}</div>
    {cwe_html}
    {doc_html}
  </div>
</div>"""
