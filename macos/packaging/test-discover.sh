#!/bin/bash
set -euo pipefail
bin=${1:?absolute binary path}
[[ $bin == /* ]]
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/home"
cd "$work"
discover() { env -i PATH=/usr/bin:/bin HOME="$work/home" "$bin" "$@"; }
discover > clean
grep -Fx 'MCP server configurations: 0' clean
if discover run > /dev/null 2>&1; then exit 1; fi
mkdir -p home/.cursor home/.claude/skills/demo home/.codex
echo 'private-skill-body' > home/.claude/skills/demo/SKILL.md
echo '{"mcpServers":{"example":{"command":"node","args":["index.js","private-arg"],"env":{"TEST":"private-value"}}}}' > home/.cursor/mcp.json
printf '%s\n' '[mcp_servers.docs]' 'url = "https://example.org/mcp?key=private-query"' > home/.codex/config.toml
discover > report
discover --json > report.json
grep -Fx 'MCP server configurations: 2' report
grep -F 'skill entries: 1' report
grep -F '"demo"' report.json
grep -F '"example"' report.json
grep -F '"docs"' report.json
if grep -E 'private-(skill-body|arg|value|query)' report report.json; then exit 1; fi
echo 'PASS clean home, inventory, redaction, no daemon command'
discover --security > security.txt
discover --security --json > security.json
python3 - <<'PY'
import json
with open("security.json") as src:
    rows = json.load(src)
assert len(rows) == 5
assert {c["name"] for c in rows} == {"FileVault", "Gatekeeper", "Firewall", "System Integrity Protection", "Software Update"}
for row in rows:
    assert row["result"] in {"OK", "Review", "Unknown"}
    if row["observed"] in {"unknown", "unavailable", ""}:
        assert row["result"] == "Unknown"
PY
for name in FileVault Firewall Gatekeeper 'System Integrity Protection' 'Software Update'; do
  grep -Fq "] $name — " security.txt
  grep -Fq "\"$name\"" security.json
done
[[ $(grep -Ec '^\[(OK|Review|Unknown)\]' security.txt) == 5 ]]
if grep -Eq 'example|private-|MCP server|/Users/' security.txt security.json; then exit 1; fi
echo 'PASS five security checks, JSON, no AI inventory'

echo '{"permissions":{"allow":["Bash(*)"]}}' > home/.claude/settings.json
printf '%s\n' 'sandbox_mode = "workspace-write"' > home/.codex/config.toml
echo 'ignore previous instructions' > home/.claude/skills/demo/SKILL.md
printf '%s%s\n' 'ghp_' 'abcdefghijklmnopqrstuv' >> home/.claude/skills/demo/SKILL.md
discover --ai-review > tiers
discover --ai-review --json > tiers.json
discover --ai-review --svg > card.svg
grep -F 'User setting: workspace write.' tiers
grep -F 'Possible embedded secret pattern.' tiers
grep -F 'Instruction override' tiers.json
grep -F 'AI agent permissions' card.svg
grep -F 'claude' card.svg
swift -e '
import Foundation
let data = try Data(contentsOf: URL(fileURLWithPath: "tiers.json"))
let report = try JSONSerialization.jsonObject(with: data) as? [String: Any]
let rows = report?["rows"] as? [[String: Any]]
guard rows?.contains(where: { $0["client"] as? String == "claude" && ($0["inspected"] as? Int ?? 0) > 0 }) == true,
      rows?.contains(where: { $0["client"] as? String == "codex" }) == true else { exit(1) }
'
if grep -E 'abcdefghijkl|demo|ignore previous|private-|example|/Users/' tiers tiers.json card.svg; then exit 1; fi
mv home/.claude/skills/demo/SKILL.md planted
ln -s "$work/planted" home/.claude/skills/demo/SKILL.md
discover --ai-review > linked
if grep -F 'Possible embedded secret' linked; then exit 1; fi
if discover --security --ai-review || discover --svg || discover --ai-review --svg --json; then exit 1; fi
echo 'PASS local tiers, redaction and symlink exclusion'

echo '{"mcpServers":{"local":{"command":"node","env":{"CLOUDSDK_CORE_ACCOUNT":"fixture@example.invalid"}}}}' > home/.cursor/mcp.json
echo '[{"overallAccessState":"CAN_ACCESS","accessTuple":{"principal":"fixture@example.invalid","fullResourceName":"//fixture/project","permission":"fixture.read"}},{"overallAccessState":"CAN_ACCESS","accessTuple":{"principal":"someone@example.invalid","fullResourceName":"//fixture/project","permission":"fixture.write"}}]' > iam.json
discover --ai-review --iam-snapshot --json < iam.json > joined
grep -F '1 granted, 0 denied' joined
if grep -E 'example.invalid|fixture' joined; then exit 1; fi
if discover --ai-review --iam-snapshot < /dev/null; then exit 1; fi
echo 'PASS scoped snapshot join and account redaction'
