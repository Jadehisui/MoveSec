import sys
sys.path.insert(0, ".")
from custom_skills import _skills_config
from skills import get_active_skills, get_all_skills_info

info = get_all_skills_info()
print("Built-in:", len([s for s in info if not s["is_custom"]]))
print("Custom:  ", len([s for s in info if s["is_custom"]]))
for s in info:
    print(f"  [{'on ' if s['enabled'] else 'off'}] {s['name']}")

# Add a test custom skill
_skills_config.add_or_update_custom({
    "name": "Test Bridge Skill",
    "description": "Tests cross-chain bridge patterns",
    "keywords": ["bridge", "relay"],
    "prompt": "Check bridge message authenticity.",
    "rules": []
})
info2 = get_all_skills_info()
print(f"\nAfter add: {len([s for s in info2 if s['is_custom']])} custom skill(s)")

# Verify get_active_skills picks it up
active = get_active_skills("module bridge::relay { }")
print("Active on 'bridge::relay':", [s.name for s in active])

# Cleanup
_skills_config.remove_custom("Test Bridge Skill")
info3 = get_all_skills_info()
print(f"After remove: {len([s for s in info3 if s['is_custom']])} custom skill(s)")
print("All OK")
