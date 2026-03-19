"""
MoveSec — Official Sui & Aptos documentation knowledge base.

Maps vulnerability classes to:
  - Official doc URL
  - Curated key excerpt (used offline / as context for Claude)
  - Live-fetchable content from docs.sui.io / aptos.dev

When Claude analyses a contract, relevant doc excerpts are injected into
the prompt so recommendations cite the *official* pattern rather than
generic advice.
"""
from __future__ import annotations

import hashlib
import json
import logging
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

log = logging.getLogger("movesec.docs")

CACHE_DIR = Path.home() / ".movesec" / "docs_cache"
CACHE_TTL  = 7 * 86_400   # 1 week
FETCH_TIMEOUT = 8          # seconds


@dataclass
class DocEntry:
    url:         str
    title:       str
    excerpt:     str                       # offline curated excerpt
    keywords:    list[str] = field(default_factory=list)


# ─── Sui Move Official Documentation ─────────────────────────────────────────
SUI_DOCS: dict[str, DocEntry] = {

    "object_ownership": DocEntry(
        url     = "https://docs.sui.io/concepts/object-ownership",
        title   = "Object Ownership — Sui Docs",
        excerpt = (
            "In Sui, every object has an owner. There are four ownership types:\n"
            "• Address-owned: owned by a specific Sui address (most secure for assets).\n"
            "• Shared: accessible by any transaction — concurrent writes require careful\n"
            "  locking. Use transfer::share_object only when truly needed.\n"
            "• Immutable: permanently frozen, no state changes possible.\n"
            "• Object-owned (wrapped): owned by another object.\n\n"
            "SECURITY: Use address-owned objects for capabilities and admin keys.\n"
            "Never share an AdminCap or TreasuryCap."
        ),
        keywords = ["AdminCap", "share_object", "transfer", "ownership", "UID"],
    ),

    "capability_pattern": DocEntry(
        url     = "https://docs.sui.io/concepts/sui-move-concepts/packages/custom-policies",
        title   = "Capability Pattern — Sui Move Concepts",
        excerpt = (
            "The capability pattern proves authorization by passing a capability object.\n"
            "The canonical pattern:\n\n"
            "  struct AdminCap has key { id: UID }\n\n"
            "  fun init(ctx: &mut TxContext) {\n"
            "      transfer::transfer(AdminCap { id: object::new(ctx) }, tx_context::sender(ctx));\n"
            "  }\n\n"
            "  public entry fun admin_action(_: &AdminCap, ...) { ... }\n\n"
            "SECURITY:\n"
            "• AdminCap must NOT have the 'copy' ability — it would become forgeable.\n"
            "• Only create ONE instance in init().\n"
            "• Pass by reference (&AdminCap) so ownership cannot be transferred mid-call."
        ),
        keywords = ["AdminCap", "OwnerCap", "capability", "init", "has key"],
    ),

    "coin_treasury": DocEntry(
        url     = "https://docs.sui.io/standards/coin",
        title   = "Coin Standard — Sui Docs",
        excerpt = (
            "The Sui Coin standard uses a TreasuryCap to gate minting and burning.\n\n"
            "  public fun mint(treasury: &mut TreasuryCap<T>, amount: u64, ctx: &mut TxContext): Coin<T>\n\n"
            "SECURITY:\n"
            "• TreasuryCap must be stored at a single trusted address, NEVER shared.\n"
            "• Always enforce a supply cap:\n"
            "    assert!(coin::total_supply(treasury) + amount <= MAX_SUPPLY, ESupplyExceeded);\n"
            "• Use coin::supply_value() to read current supply before minting.\n"
            "• Freeze the TreasuryCap after final mint if the token supply is fixed."
        ),
        keywords = ["TreasuryCap", "coin::mint", "coin::burn", "supply", "mint"],
    ),

    "object_transfer": DocEntry(
        url     = "https://docs.sui.io/concepts/object-ownership/address-owned",
        title   = "Address-Owned Objects & Transfer — Sui Docs",
        excerpt = (
            "Use transfer::transfer to send an object to a specific address.\n"
            "Use transfer::public_transfer for objects with the 'store' ability.\n\n"
            "SECURITY:\n"
            "• Always verify tx_context::sender(ctx) is the legitimate owner before transferring.\n"
            "• Objects passed by value are consumed — ensure you don't drop valuable objects.\n"
            "• transfer::freeze_object is irreversible — never freeze objects that should be mutable."
        ),
        keywords = ["transfer::transfer", "transfer::public_transfer", "freeze_object", "sender"],
    ),

    "events": DocEntry(
        url     = "https://docs.sui.io/guides/developer/sui-101/emit-events",
        title   = "Emitting Events — Sui Docs",
        excerpt = (
            "Events enable off-chain indexers to track state changes.\n\n"
            "  use sui::event;\n"
            "  struct Minted has copy, drop { amount: u64, recipient: address }\n"
            "  event::emit(Minted { amount, recipient });\n\n"
            "SECURITY:\n"
            "• Every state-changing entry function (mint, burn, transfer, swap) MUST emit an event.\n"
            "• Events cannot be read on-chain — they are for off-chain monitoring only.\n"
            "• Missing events break indexers, dashboards, and security monitoring."
        ),
        keywords = ["event::emit", "event", "emit", "missing event"],
    ),

    "tx_context": DocEntry(
        url     = "https://docs.sui.io/references/framework/sui-framework/tx_context",
        title   = "TxContext — Sui Framework Reference",
        excerpt = (
            "TxContext provides transaction metadata:\n"
            "  tx_context::sender(ctx)    → the transaction initiator address\n"
            "  tx_context::epoch(ctx)     → current epoch number\n"
            "  tx_context::epoch_timestamp_ms(ctx) → epoch start time in ms\n\n"
            "SECURITY:\n"
            "• Always pass ctx to entry functions to access sender identity.\n"
            "• tx_context::epoch_timestamp_ms is the epoch START time, not current time.\n"
            "  For precise timing use sui::clock::Clock instead.\n"
            "• Never use epoch number as a random seed — it is predictable."
        ),
        keywords = ["TxContext", "tx_context", "sender", "epoch"],
    ),

    "clock": DocEntry(
        url     = "https://docs.sui.io/references/framework/sui-framework/clock",
        title   = "Clock — Sui Framework Reference",
        excerpt = (
            "sui::clock::Clock provides the current UNIX timestamp in ms.\n\n"
            "  use sui::clock::{Self, Clock};\n"
            "  public entry fun timed_action(clock: &Clock, ...) {\n"
            "      let now = clock::timestamp_ms(clock);\n"
            "  }\n\n"
            "SECURITY:\n"
            "• Validators can influence the timestamp within ~1 second.\n"
            "• Do NOT use clock for randomness or high-precision timing locks.\n"
            "• Minimum lock periods should be >> 1 second to be safe.\n"
            "• Clock is a shared immutable object — pass as &Clock, never &mut Clock."
        ),
        keywords = ["Clock", "clock::timestamp_ms", "timestamp", "epoch_timestamp"],
    ),

    "dynamic_fields": DocEntry(
        url     = "https://docs.sui.io/concepts/dynamic-fields",
        title   = "Dynamic Fields — Sui Docs",
        excerpt = (
            "Dynamic fields allow attaching key-value data to objects post-creation.\n\n"
            "  dynamic_field::add(&mut obj.id, key, value);\n"
            "  dynamic_field::borrow(&obj.id, key)\n"
            "  dynamic_field::remove(&mut obj.id, key)\n\n"
            "SECURITY:\n"
            "• dynamic_field::borrow aborts if the key does not exist — check with exists_() first.\n"
            "• Removing a field and discarding the value drops it — use with care for Coins.\n"
            "• Dynamic object fields wrap child objects — the parent owns them."
        ),
        keywords = ["dynamic_field", "dynamic_object_field", "borrow_mut", "add", "remove"],
    ),

    "programmable_tx": DocEntry(
        url     = "https://docs.sui.io/concepts/transactions/prog-txn-blocks",
        title   = "Programmable Transaction Blocks — Sui Docs",
        excerpt = (
            "PTBs compose multiple Move calls + transfers in a single atomic transaction.\n\n"
            "SECURITY:\n"
            "• Flash-loan patterns are possible in a PTB: borrow in call 1, repay in last call.\n"
            "  Verify pre/post invariants with explicit assertions.\n"
            "• A PTB is all-or-nothing — a failed step aborts the entire transaction.\n"
            "• Objects passed between PTB commands must respect Move's ownership rules."
        ),
        keywords = ["flash_loan", "PTB", "programmable transaction", "borrow_and_repay"],
    ),

    "upgrades": DocEntry(
        url     = "https://docs.sui.io/concepts/sui-move-concepts/packages/upgrade",
        title   = "Package Upgrades — Sui Move Concepts",
        excerpt = (
            "Sui supports three upgrade policies (set at publish time, can only be restricted):\n"
            "  • compatible  — additive changes only (new functions, new types at end)\n"
            "  • additive    — new modules only\n"
            "  • immutable   — no upgrades ever\n\n"
            "SECURITY:\n"
            "• UpgradeCap grants unlimited upgrade rights — store it in a multi-sig or timelock.\n"
            "  NEVER share or transfer it to an EOA alone.\n"
            "• Use sui::package::make_immutable(cap) to permanently freeze upgrades.\n"
            "• Struct fields can only be ADDED, never removed or reordered.\n"
            "• Add new fields at the END of the struct definition only."
        ),
        keywords = ["UpgradeCap", "upgrade", "package::upgrade", "make_immutable"],
    ),

    "randomness": DocEntry(
        url     = "https://docs.sui.io/guides/developer/advanced/randomness-onchain",
        title   = "On-Chain Randomness — Sui Docs",
        excerpt = (
            "Sui provides a verifiable on-chain randomness system via sui::random.\n\n"
            "  use sui::random::{Self, Random};\n"
            "  public entry fun action(r: &Random, ctx: &mut TxContext) {\n"
            "      let mut gen = random::new_generator(r, ctx);\n"
            "      let value = random::generate_u64(&mut gen);\n"
            "  }\n\n"
            "SECURITY:\n"
            "• NEVER use tx hash, epoch, sender address, or clock as a random source.\n"
            "• NEVER use custom commit-reveal schemes — use sui::random instead.\n"
            "• The Random object is shared — consume it with new_generator each call."
        ),
        keywords = ["random", "randomness", "Random", "generate_u64", "commit-reveal"],
    ),
}

# ─── Aptos / Libra Move Official Documentation ───────────────────────────────
APTOS_DOCS: dict[str, DocEntry] = {

    "signer_auth": DocEntry(
        url     = "https://aptos.dev/move/move-on-aptos/move-security-guidelines",
        title   = "Move Security Guidelines — Aptos Docs",
        excerpt = (
            "Every privileged entry function must validate the signer's address:\n\n"
            "  public entry fun admin_action(admin: &signer) {\n"
            "      assert!(signer::address_of(admin) == @admin_addr, error::permission_denied(ENOT_ADMIN));\n"
            "  }\n\n"
            "SECURITY:\n"
            "• &signer proves the caller signed the transaction, but NOT that they are admin.\n"
            "• Always compare signer::address_of(signer) against a stored admin address.\n"
            "• Use aptos_framework::account::create_signer_with_capability for delegation.\n"
            "• Never store a SignerCapability in a public resource."
        ),
        keywords = ["signer", "&signer", "signer::address_of", "permission_denied"],
    ),

    "resource_account": DocEntry(
        url     = "https://aptos.dev/move/move-on-aptos/resource-accounts",
        title   = "Resource Accounts — Aptos Docs",
        excerpt = (
            "Resource accounts are signer-less accounts used for smart contracts.\n\n"
            "SECURITY:\n"
            "• Store SignerCapability for a resource account in a protected struct.\n"
            "• Never expose create_signer_with_capability in a public function.\n"
            "• Use exists<T>(addr) before borrow_global<T>(addr) to avoid abort.\n"
            "• move_to should match a move_from on all code paths to avoid resource leaks."
        ),
        keywords = ["resource_account", "SignerCapability", "create_signer", "borrow_global"],
    ),

    "coin_framework": DocEntry(
        url     = "https://aptos.dev/move/move-on-aptos/move-security-guidelines#coin-module",
        title   = "Coin Module Security — Aptos Docs",
        excerpt = (
            "The Aptos coin framework requires MintCapability and BurnCapability for operations.\n\n"
            "SECURITY:\n"
            "• MintCapability and BurnCapability must be stored at a trusted address only.\n"
            "• coin::merge merges coins of the same type — verify denominations.\n"
            "• coin::extract panics if amount > coin value.\n"
            "• Use coin::value() before arithmetic to avoid underflow.\n"
            "• Apply all fee deductions BEFORE transferring to prevent fee bypass."
        ),
        keywords = ["coin::mint", "MintCapability", "BurnCapability", "coin::merge", "coin::extract"],
    ),

    "table_vector": DocEntry(
        url     = "https://aptos.dev/move/move-on-aptos/move-security-guidelines#storage",
        title   = "Storage Safety — Aptos Docs",
        excerpt = (
            "SECURITY — Tables & Vectors:\n"
            "• table::borrow aborts if key is missing — use table::contains first.\n"
            "• vector::borrow aborts if index >= length — always bounds-check.\n"
            "• Unbounded vectors can cause gas exhaustion — cap lengths in production.\n"
            "• Use smart_table for large datasets (auto-splits to prevent gas DoS).\n"
            "• Destroying a table requires removing all entries first."
        ),
        keywords = ["table::", "vector::", "Table", "SmartTable", "vector::push_back"],
    ),

    "timestamp_aptos": DocEntry(
        url     = "https://aptos.dev/reference/move/?page=aptos-framework%2Fdoc%2Ftimestamp.md",
        title   = "Timestamp Module — Aptos Framework Reference",
        excerpt = (
            "timestamp::now_seconds() returns the current block timestamp in seconds.\n"
            "timestamp::now_microseconds() returns microseconds.\n\n"
            "SECURITY:\n"
            "• Block timestamps can be influenced by validators within a small window.\n"
            "• Do not use timestamps for commit-reveal randomness.\n"
            "• Lock periods should be significantly larger than the validator influence window.\n"
            "• Use timestamp differences for duration calculations, not absolute values."
        ),
        keywords = ["timestamp::now_seconds", "timestamp::now_microseconds", "timestamp"],
    ),

    "upgrades_aptos": DocEntry(
        url     = "https://aptos.dev/move/move-on-aptos/upgradeability",
        title   = "Upgradeability — Aptos Move Docs",
        excerpt = (
            "Aptos supports compatible and immutable upgrade policies.\n\n"
            "SECURITY:\n"
            "• Upgrades are controlled by the signer of the original package account.\n"
            "• Use a multi-sig account or governance module to control upgrades.\n"
            "• Struct layout changes (adding fields) must be backward-compatible.\n"
            "• Add a version constant and migration function for each upgrade.\n"
            "• The migration function must be callable exactly ONCE (guard with version check)."
        ),
        keywords = ["upgrade", "migrate", "VERSION", "publish_package", "aptos_framework::code"],
    ),
}

# ─── Keyword → doc key lookup table ──────────────────────────────────────────
def _build_index(docs: dict[str, DocEntry]) -> dict[str, str]:
    idx: dict[str, str] = {}
    for key, entry in docs.items():
        for kw in entry.keywords:
            idx[kw.lower()] = key
    return idx

_SUI_KW_INDEX   = _build_index(SUI_DOCS)
_APTOS_KW_INDEX = _build_index(APTOS_DOCS)


class SuiDocsProvider:
    """Finds relevant official docs for a piece of Move source code."""

    def find_relevant(self, content: str, language: str, max_entries: int = 4) -> list[DocEntry]:
        index  = _SUI_KW_INDEX   if language == "sui_move" else _APTOS_KW_INDEX
        db     = SUI_DOCS        if language == "sui_move" else APTOS_DOCS
        lc     = content.lower()

        hits: dict[str, int] = {}
        for kw, doc_key in index.items():
            if kw in lc:
                hits[doc_key] = hits.get(doc_key, 0) + 1

        ranked = sorted(hits.items(), key=lambda x: -x[1])
        return [db[k] for k, _ in ranked[:max_entries] if k in db]

    def find_for_vuln_type(self, vuln_type: str, language: str) -> DocEntry | None:
        """Return the best matching doc entry for a specific vulnerability type."""
        index = _SUI_KW_INDEX if language == "sui_move" else _APTOS_KW_INDEX
        db    = SUI_DOCS      if language == "sui_move" else APTOS_DOCS
        lc    = vuln_type.lower()
        for kw, doc_key in index.items():
            if kw in lc:
                return db.get(doc_key)
        return None

    def fetch_live(self, url: str) -> str | None:
        """
        Attempt to fetch live doc content from the official website.
        Returns plain-text content or None on failure.
        Results are cached locally for 1 week.
        """
        cache_key  = hashlib.sha256(url.encode()).hexdigest()[:16]
        cache_file = CACHE_DIR / f"{cache_key}.txt"

        # Return cached version if fresh
        if cache_file.exists():
            age = time.time() - cache_file.stat().st_mtime
            if age < CACHE_TTL:
                try:
                    return cache_file.read_text(encoding="utf-8")
                except Exception:
                    pass

        # Fetch live
        try:
            req = urllib.request.Request(
                url,
                headers={"User-Agent": "MoveSec/0.1 security-auditor"},
            )
            with urllib.request.urlopen(req, timeout=FETCH_TIMEOUT) as resp:  # noqa: S310
                raw = resp.read().decode("utf-8", errors="replace")

            # Strip HTML tags for a readable plain-text excerpt
            text = _strip_html(raw)[:4000]

            CACHE_DIR.mkdir(parents=True, exist_ok=True)
            cache_file.write_text(text, encoding="utf-8")
            return text

        except (urllib.error.URLError, OSError) as exc:
            log.debug("Could not fetch %s: %s", url, exc)
            return None

    def build_prompt_section(
        self,
        content:  str,
        language: str,
        live:     bool = False,
    ) -> str:
        """Build the doc-reference section to inject into Claude's prompt."""
        entries = self.find_relevant(content, language)
        if not entries:
            return ""

        lines = [
            "\n=== OFFICIAL DOCUMENTATION REFERENCES ===",
            "When writing recommendations, cite these official patterns:\n",
        ]

        for entry in entries:
            lines.append(f"--- {entry.title} ---")
            lines.append(f"Source: {entry.url}")
            if live:
                fetched = self.fetch_live(entry.url)
                lines.append(fetched[:1500] if fetched else entry.excerpt)
            else:
                lines.append(entry.excerpt)
            lines.append("")

        lines.append(
            "For every recommendation, include the relevant official doc URL so developers "
            "can read the full context."
        )
        return "\n".join(lines)


def _strip_html(html: str) -> str:
    """Minimal HTML → plain text stripping."""
    import re
    text = re.sub(r"<script[^>]*>.*?</script>", " ", html, flags=re.DOTALL | re.IGNORECASE)
    text = re.sub(r"<style[^>]*>.*?</style>",   " ", text,  flags=re.DOTALL | re.IGNORECASE)
    text = re.sub(r"<[^>]+>", " ", text)
    text = re.sub(r"&nbsp;",  " ", text)
    text = re.sub(r"&amp;",   "&", text)
    text = re.sub(r"&lt;",    "<", text)
    text = re.sub(r"&gt;",    ">", text)
    text = re.sub(r"&quot;",  '"', text)
    text = re.sub(r"\s{3,}",  "\n\n", text)
    return text.strip()
