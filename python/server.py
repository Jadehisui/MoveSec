"""
MoveSec — Flask analysis server.
Binds only to 127.0.0.1 (localhost) so it is never reachable from the network.
"""
from __future__ import annotations

import argparse
import json
import logging
import sys

from flask import Flask, jsonify, request

from analyzer import MoveSecAnalyzer
from report_generator import ReportGenerator
from sui_docs import SuiDocsProvider
from skills import get_all_skills_info
from custom_skills import _skills_config

app = Flask(__name__)
log = logging.getLogger("movesec")

analyzer   = MoveSecAnalyzer()
report_gen = ReportGenerator()
docs_prov  = SuiDocsProvider()



# ─── Health ────────────────────────────────────────────────────────────────────
@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "ok"})


# ─── Analyze ──────────────────────────────────────────────────────────────────
@app.route("/analyze", methods=["POST"])
def analyze():
    data = request.get_json(silent=True)
    if not data:
        return jsonify({"error": "Request body must be JSON"}), 400

    content    = data.get("content",   "")
    file_path  = data.get("file_path", "unknown.move")
    language   = data.get("language",  "auto")
    model      = data.get("model",     "claude-opus-4-5")
    lsp_errors = data.get("lsp_errors", [])    # from move-analyzer LSP

    if not content or not isinstance(content, str):
        return jsonify({"error": "content is required and must be a string"}), 400
    if len(content) > 500_000:
        return jsonify({"error": "content exceeds 500 KB limit"}), 413
    if not isinstance(lsp_errors, list):
        lsp_errors = []

    # Validate language value
    allowed_langs = {"auto", "sui_move", "libra_move"}
    if language not in allowed_langs:
        return jsonify({"error": f"language must be one of {allowed_langs}"}), 400

    try:
        result = analyzer.analyze(content, str(file_path), language, str(model), lsp_errors=lsp_errors)
        return jsonify(result)
    except Exception as exc:
        log.exception("Analysis failed")
        return jsonify({"error": str(exc)}), 500


# ─── Docs Lookup ─────────────────────────────────────────────────────────────
@app.route("/docs/lookup", methods=["POST"])
def docs_lookup():
    """Return relevant official doc excerpts for a snippet of Move code."""
    data = request.get_json(silent=True)
    if not data:
        return jsonify({"error": "Request body must be JSON"}), 400

    content  = data.get("content",  "")
    language = data.get("language", "sui_move")

    if not isinstance(content, str):
        return jsonify({"error": "content must be a string"}), 400

    entries = docs_prov.find_relevant(content, language)
    refs = [
        {"url": e.url, "title": e.title, "excerpt": e.excerpt}
        for e in entries
    ]
    return jsonify({"refs": refs})


# ─── Report ───────────────────────────────────────────────────────────────────
@app.route("/report", methods=["POST"])
def report():
    data = request.get_json(silent=True)
    if not data:
        return jsonify({"error": "Request body must be JSON"}), 400

    results = data.get("results", {})
    fmt     = data.get("format", "html")

    allowed_fmts = {"html", "markdown"}
    if fmt not in allowed_fmts:
        return jsonify({"error": f"format must be one of {allowed_fmts}"}), 400

    try:
        if fmt == "html":
            return jsonify({"html": report_gen.generate_html(results)})
        return jsonify({"markdown": report_gen.generate_markdown(results)})
    except Exception as exc:
        log.exception("Report generation failed")
        return jsonify({"error": str(exc)}), 500


# ─── Entry point ──────────────────────────────────────────────────────────────
if __name__ == "__main__":
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [movesec] %(levelname)s %(message)s",
        stream=sys.stdout,
    )

    parser = argparse.ArgumentParser(description="MoveSec analysis server")
    parser.add_argument("--port", type=int, default=7890)
    args = parser.parse_args()

    log.info("MoveSec analysis server starting on port %d", args.port)
    # Bind ONLY to loopback — never expose this server to the network
    app.run(host="127.0.0.1", port=args.port, debug=False)
