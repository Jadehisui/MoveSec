"""Quick smoke-test — no API key needed (static analysis only)."""
import sys, os
sys.path.insert(0, os.path.dirname(__file__))

from move_security import MoveStaticAnalyzer
from skills import ALL_SKILLS

SAMPLE = """
module defi::pool {
    use sui::coin::{Self, Coin, TreasuryCap};
    use sui::transfer;

    public entry fun mint_unlimited(
        cap: &mut TreasuryCap<COIN>,
        amount: u64,
        ctx: &mut tx_context::TxContext
    ) {
        let c = coin::mint(cap, amount, ctx);
        transfer::transfer(c, tx_context::sender(ctx));
    }

    public entry fun admin_withdraw(amount: u64, ctx: &mut tx_context::TxContext) {
        // no AdminCap check — anyone can call this
    }

    struct AdminCap has key, store, copy { id: object::UID }

    public fun get_admin_cap(): AdminCap { AdminCap { id: object::new_unsafe() } }
}
"""

print("=== MoveSec Static Analysis Smoke Test ===\n")

# Base static rules
r = MoveStaticAnalyzer().analyze(SAMPLE, "sui_move")
print(f"Base static findings : {len(r['vulnerabilities'])}")
for v in r["vulnerabilities"]:
    print(f"  [{v['rule_id']}] {v['severity'].upper():8s} {v['type']} @ line {v['line']}")

# Skills check
print(f"\nSkills would activate : ", end="")
active = [s.name for s in ALL_SKILLS if s.should_run(SAMPLE)]
print(", ".join(active) if active else "none")

# Skill rules
skill_rules = [rule for s in ALL_SKILLS if s.should_run(SAMPLE) for rule in s.get_rules()]
r2 = MoveStaticAnalyzer().analyze(SAMPLE, "sui_move", extra_rules=skill_rules)
skill_hits = [v for v in r2["vulnerabilities"] if v.get("rule_id", "").split("-")[0] not in ("SUI", "LIBRA", "CMN")]
print(f"Skill static findings: {len(skill_hits)}")
for v in skill_hits:
    print(f"  [{v['rule_id']}] {v['severity'].upper():8s} {v['type']} @ line {v['line']}")

print("\n✓ Static analysis working. Run with ANTHROPIC_API_KEY set for full AI audit.")
