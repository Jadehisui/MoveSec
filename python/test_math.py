"""
Smoke test for math_analyzer.py + logic_math skill.
Run: python3 test_math.py
"""
import sys, os
sys.path.insert(0, os.path.dirname(__file__))

from math_analyzer import MathAnalyzer, math_issues_to_vulns, build_math_prompt_section

SAMPLE = """
module example::defi_pool {

    /// BAD: division before multiplication — precision loss
    fun calc_reward(amount: u64, rate: u64, scale: u64): u64 {
        let result = amount / scale * rate;
        result
    }

    /// BAD: u64 multiply without u128 guard
    fun compound_interest(principal: u64, rate: u64, elapsed: u64): u64 {
        let interest = principal * rate * elapsed;
        interest
    }

    /// BAD: subtraction without assert, then compare to 0
    fun has_sufficient(balance: u64, amount: u64): bool {
        (balance - amount) > 0
    }

    /// BAD: swap missing AMM invariant check
    fun swap_tokens(pool: &mut Pool, amount_in: u64): u64 {
        let amount_out = pool.reserve_y * amount_in / (pool.reserve_x + amount_in);
        pool.reserve_x = pool.reserve_x + amount_in;
        pool.reserve_y = pool.reserve_y - amount_out;
        amount_out
    }

    /// BAD: fee calculated with small denominator, rounds to zero for small amounts
    fun collect_fee(amount: u64): u64 {
        let fee = amount * 3 / 100;
        fee
    }

    /// BAD: unchecked u128 -> u64 cast
    fun shrink(big: u128): u64 {
        (big as u64)
    }

    /// BAD: ceiling division on withdrawal (rounds in user's favour)
    fun withdraw_shares(amount: u64, price: u64): u64 {
        let shares = (amount + price - 1) / price;
        shares
    }

    /// BAD: fee extracted AFTER transfer
    fun process_payment(coin: Coin<SUI>, fee_rate: u64, ctx: &mut TxContext) {
        transfer::transfer(coin, @recipient);
        let fee = fee_rate * 100;
    }

    /// BAD: division by variable, no zero assert
    fun price_per_unit(value: u64, units: u64): u64 {
        value / units
    }
}
"""

def run():
    analyzer = MathAnalyzer()
    issues = analyzer.analyze(SAMPLE, "sui_move")

    print(f"\n=== MathAnalyzer found {len(issues)} issue(s) ===\n")
    categories_found = set()
    for i, issue in enumerate(issues, 1):
        print(f"  [{i}] [{issue.severity.upper()}] {issue.category} — line {issue.line}: "
              f"{issue.description[:100]}...")
        categories_found.add(issue.category)

    vulns = math_issues_to_vulns(issues)
    print(f"\n  → Converted to {len(vulns)} vuln dicts, CWEs: "
          f"{list({v['cwe_id'] for v in vulns})}")

    prompt = build_math_prompt_section(issues)
    print(f"\n  → Prompt section: {len(prompt)} chars")
    print(f"\n  → Categories covered: {sorted(categories_found)}")

    # Basic assertions
    assert len(issues) >= 6, f"Expected ≥6 issues, got {len(issues)}"
    assert "precision" in categories_found, "Missing precision category"
    assert "overflow" in categories_found, "Missing overflow category"
    assert "logic" in categories_found, "Missing logic category"
    print("\n✅ All assertions passed.\n")

    # Test skill import
    from skills.logic_math import LogicMathSkill
    skill = LogicMathSkill()
    assert skill.should_run(SAMPLE), "Skill should trigger on this sample"
    rules = skill.get_rules()
    assert len(rules) >= 6, f"Expected ≥6 rules, got {len(rules)}"
    prompt_text = skill.get_prompt(SAMPLE, "sui_move")
    assert "Overflow" in prompt_text or "overflow" in prompt_text, "Prompt missing overflow section"
    print(f"✅ LogicMathSkill: {len(rules)} rules, prompt {len(prompt_text)} chars, trigger=True")

    # Test skill registry
    from skills import _BUILTIN_SKILLS, get_all_skills_info
    names = [s.name for s in _BUILTIN_SKILLS]
    assert "logic_math" in names, f"logic_math not in registry: {names}"
    info = get_all_skills_info()
    math_info = next((x for x in info if x["name"] == "logic_math"), None)
    assert math_info is not None, "logic_math missing from get_all_skills_info()"
    assert math_info["enabled"], "logic_math should be enabled by default"
    print(f"✅ Skills registry: {len(names)} built-in skills, logic_math present and enabled")

if __name__ == "__main__":
    run()
