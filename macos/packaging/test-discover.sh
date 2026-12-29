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
