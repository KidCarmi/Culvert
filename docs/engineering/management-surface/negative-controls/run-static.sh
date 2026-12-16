#!/usr/bin/env bash
# Static negative controls for the Management Surface Contract prototype.
# Each control mutates the isolated worktree, runs the checker against the
# committed base manifest, and records whether the expected FAIL appeared.
set -uo pipefail
S="${MSC_WORK:?set MSC_WORK to a scratch directory}"   # holds nc/ (a git worktree with the proposed manifest committed), proto, extract.js
NC=$S/nc; PROTO=$S/proto; EXTRACT=$S/extract.js
BASE=$(git -C "$NC" rev-parse HEAD)
OUT=$S/inv/negative-controls-static.tsv
echo -e "control\tdefect\texpected\tresult\tevidence" > "$OUT"
M=contracts/management-surface.yaml

# Approval = an OpenSSH signature over the digest by a key in the BASE
# allowed-signers list. The gate turns verified signatures into the approvals
# list; an unverifiable signature approves nothing.
KEYS=$S/nc-keys; mkdir -p "$KEYS"
[ -f "$KEYS/owner" ] || ssh-keygen -q -t ed25519 -N '' -C owner -f "$KEYS/owner"
[ -f "$KEYS/attacker" ] || ssh-keygen -q -t ed25519 -N '' -C attacker -f "$KEYS/attacker"
echo "owner@culvert namespaces=\"culvert-mgmt-approval\" $(cut -d' ' -f1,2 "$KEYS/owner.pub")" > "$KEYS/allowed_signers"
sign() { # key digest → writes $NC/contracts/approvals/<digest>.sig
  mkdir -p "$NC/contracts/approvals"; printf '%s' "$2" > "$NC/contracts/approvals/$2"
  ssh-keygen -q -Y sign -f "$KEYS/$1" -n culvert-mgmt-approval "$NC/contracts/approvals/$2" 2>/dev/null
  rm "$NC/contracts/approvals/$2"; }
approvals() { # verify every signature against the BASE allowed signers
  : > "$S/approvals.txt"
  for sig in "$NC"/contracts/approvals/*.sig; do
    [ -e "$sig" ] || continue; d=$(basename "$sig" .sig)
    printf '%s' "$d" | ssh-keygen -Y verify -f "$KEYS/allowed_signers" -I owner@culvert -n culvert-mgmt-approval -s "$sig" >/dev/null 2>&1 && echo "$d" >> "$S/approvals.txt"
  done; }

run() { # id defect expected-regex
  local id=$1 defect=$2 want=$3
  node "$EXTRACT" "$NC/frontend" > "$S/fe.tsv" 2>/dev/null
  approvals
  local res; res=$("$PROTO" check -repo "$NC" -base "$BASE" -frontend "$S/fe.tsv" -approvals "$S/approvals.txt" -today 2026-11-30 2>&1)
  local hit; hit=$(grep -E -- "$want" <<<"$res" | head -1)
  if [ -n "$hit" ]; then r=CAUGHT; else r=MISSED; hit=$(head -3 <<<"$res" | tr '\n' ' '); fi
  printf '%s\t%s\t%s\t%s\t%s\n' "$id" "$defect" "$want" "$r" "${hit//$'\t'/ }" >> "$OUT"
  echo "$id $r: ${hit:0:160}"
  git -C "$NC" checkout -q -- . && git -C "$NC" clean -fdq
}
y() { python3 - "$NC/$M" "$@"; } # manifest edits

# --- baseline: unmodified tree must pass ---------------------------------
"$PROTO" check -repo "$NC" -base "$BASE" -frontend <(node "$EXTRACT" "$NC/frontend") -today 2026-11-30 | tail -1

# 1. New TOML setting without registration (maint agent)
sed -i 's|^\tRuntimeRecovery     string   `toml:"runtime_recovery"`|&\n\tAutoPrune bool `toml:"auto_prune"`|' "$NC/cmd/culvert-maint/internal/config/config.go"
run NC01a "new TOML key auto_prune, unregistered" 'unclassified file "maint:toml:auto_prune"'
# 1b. New YAML key on the proxy config, nested
sed -i '0,/^type FileConfig struct {/s//type FileConfig struct {\n\tTurbo struct{ Level int `yaml:"level"` } `yaml:"turbo"`/' "$NC/config.go"
run NC01b "new nested YAML key turbo.level" 'unclassified file "proxy:yaml:turbo.level"'

# 2. New env var: direct, through a function value, through a parameter
cat > "$NC/zz_nc_env.go" <<'EOF'
package main

import "os"

func ncDirect() string { return os.Getenv("CULVERT_NC_DIRECT") }
EOF
run NC02a "new env var, direct os.Getenv" 'unclassified env "proxy:CULVERT_NC_DIRECT"'
cat > "$NC/zz_nc_env.go" <<'EOF'
package main

import "os"

func ncRead(get func(string) string) string { return get("CULVERT_NC_INJECTED") }
func ncWire() string                         { return ncRead(os.Getenv) }
EOF
run NC02b "env var read through an injected getenv parameter" 'unclassified env "proxy:CULVERT_NC_INJECTED"'
cat > "$NC/zz_nc_env.go" <<'EOF'
package main

import "os"

var ncHolder = struct{ get func(string) string }{os.Getenv}

func ncAliased() string { return ncHolder.get("CULVERT_NC_HIDDEN") }
EOF
run NC02c "env reader smuggled through a struct field" 'unclassified env "proxy:alias@'
cat > "$NC/zz_nc_env.go" <<'EOF'
package main

import "os"

func ncDyn(suffix string) string { return os.Getenv("CULVERT_" + suffix) }
func ncUse() string               { return ncDyn("NC_X") }
EOF
run NC02d "env name built at run time from a parameter" 'unclassified env "proxy:dynamic@main.ncDyn"'
cat > "$NC/zz_nc_env.go" <<'EOF'
package main

import (
	"os"
	"strings"
)

func ncDyn2(n string) string { return os.Getenv(strings.ToUpper(n)) }
EOF
run NC02e "env name not a compile-time constant" 'unclassified env "proxy:dynamic@main.ncDyn2"'

# 3. Customer-managed setting without its required API
y <<'EOF'
import sys,re
p=sys.argv[1]; s=open(p).read()
s=s.replace("capabilities:\n","capabilities:\n  - id: maint.recovery.auto_prune\n    class: customer_managed\n    owner: maintenance-agent\n    claims: [\"file:maint:toml:auto_prune\"]\n",1)
open(p,'w').write(s)
EOF
sed -i 's|^\tRuntimeRecovery     string   `toml:"runtime_recovery"`|&\n\tAutoPrune bool `toml:"auto_prune"`|' "$NC/cmd/culvert-maint/internal/config/config.go"
run NC03 "customer_managed setting with no API" 'auto_prune: customer_managed capability has no api_write surface'

# 3b. ...and hiding it in the debt baseline instead
y <<'EOF'
import sys
p=sys.argv[1]; s=open(p).read()
s=s.replace("capabilities:\n","capabilities:\n  - id: maint.recovery.auto_prune\n    class: customer_managed\n    owner: maintenance-agent\n    claims: [\"file:maint:toml:auto_prune\"]\n",1)
s=s.replace("debt:\n","debt:\n  - capability: maint.recovery.auto_prune\n    root_cause: RC1\n    missing: [\"api_read\", \"api_write\", \"gui\", \"effective_state\", \"tests.applies\", \"tests.rbac\", \"tests.audit\", \"tests.persists\", \"tests.invalid\", \"tests.gui\"]\n",1)
open(p,'w').write(s)
EOF
sed -i 's|^\tRuntimeRecovery     string   `toml:"runtime_recovery"`|&\n\tAutoPrune bool `toml:"auto_prune"`|' "$NC/cmd/culvert-maint/internal/config/config.go"
run NC03b "new capability recorded as debt instead of built" 'auto_prune: debt grew'

# 4. Customer-managed with API but without GUI; and a GUI surface with no control
y <<'EOF'
import sys
p=sys.argv[1]; s=open(p).read()
s=s.replace("capabilities:\n","""capabilities:
  - id: proxy.logging.level
    class: customer_managed
    owner: control-plane
    claims: ["file:proxy:yaml:log_level"]
    surfaces: {api_read: "proxy:GET /api/settings/log-level", api_write: "proxy:PUT /api/settings/log-level", effective_state: "proxy:GET /api/settings/log-level"}
""",1)
s=s.replace('      - "file:proxy:yaml:log_level"\n','')
open(p,'w').write(s)
EOF
run NC04a "customer_managed with API but no GUI" 'proxy.logging.level: customer_managed capability has no gui surface'
y <<'EOF'
import sys
p=sys.argv[1]; s=open(p).read()
s=s.replace("capabilities:\n","""capabilities:
  - id: proxy.logging.level
    class: customer_managed
    owner: control-plane
    claims: ["file:proxy:yaml:log_level"]
    surfaces: {api_read: "proxy:GET /api/settings/log-level", api_write: "proxy:PUT /api/settings/log-level", effective_state: "proxy:GET /api/settings/log-level", gui: "proxy.logging.level"}
""",1)
s=s.replace('      - "file:proxy:yaml:log_level"\n','')
open(p,'w').write(s)
EOF
run NC04b "GUI surface declared, no control bound" 'no control carries data-capability="proxy.logging.level"'

# 5. GUI control wired to a route that does not exist / to an unknown capability
cat > "$NC/frontend/src/api/zz_nc.ts" <<'EOF'
import { apiRequest } from "./client";
const id = <T,>(x: unknown) => x as T;
export const ncSave = (v: boolean) => apiRequest("/api/maintenance-agent/policy", id, { method: "PUT", body: { resume_interrupted_gate: v } });
EOF
run NC05a "GUI control posts to an unregistered route" 'calls PUT /api/maintenance-agent/policy, which is not a registered admin route'
cat > "$NC/frontend/src/zz_nc.tsx" <<'EOF'
export const NcToggle = () => <input type="checkbox" data-capability="maint.recovery.resume_interupted_gate" />;
EOF
run NC05b "GUI control bound to a misspelled capability" 'binds unknown capability "maint.recovery.resume_interupted_gate"'

# 11. Internal safety control exposed: API surface, GUI binding, OpenAPI, misclassification
y <<'EOF'
import sys
p=sys.argv[1]; s=open(p).read()
s=s.replace("capabilities:\n","""capabilities:
  - id: proxy.internal.c2_enforce
    class: internal_invariant
    owner: security
    claims: ["env:proxy:CULVERT_C2_ENFORCE"]
    rationale: "route metadata enforcement mode"
    surfaces: {api_write: "proxy:PUT /api/settings/log-level"}
""",1)
s=s.replace('      - "env:proxy:CULVERT_C2_ENFORCE"\n','')
open(p,'w').write(s)
EOF
run NC11a "internal invariant given an API write surface" 'internal_invariant capability must not have a api_write surface'
y <<'EOF'
import sys
p=sys.argv[1]; s=open(p).read()
s=s.replace("capabilities:\n","""capabilities:
  - id: proxy.internal.c2_enforce
    class: internal_invariant
    owner: security
    claims: ["env:proxy:CULVERT_C2_ENFORCE"]
    rationale: "route metadata enforcement mode"
""",1)
s=s.replace('      - "env:proxy:CULVERT_C2_ENFORCE"\n','')
open(p,'w').write(s)
EOF
cat > "$NC/frontend/src/zz_nc.tsx" <<'EOF'
export const NcToggle = () => <input type="checkbox" data-capability="proxy.internal.c2_enforce" />;
EOF
run NC11b "internal invariant bound to a GUI control" 'exposes internal_invariant capability proxy.internal.c2_enforce in the GUI'
y <<'EOF'
import sys
p=sys.argv[1]; s=open(p).read()
s=s.replace("capabilities:\n","""capabilities:
  - id: maint.recovery.settle
    class: internal_invariant
    owner: maintenance-agent
    claims: ["file:maint:toml:interrupted_settle"]
    rationale: "timing invariant"
""",1)
s=s.replace('              "file:maint:toml:interrupted_settle",','')
s=s.replace('      - "file:maint:toml:interrupted_settle"\n','')
open(p,'w').write(s)
EOF
run NC11c "operator-documented key misclassified as internal (to dodge surfaces)" 'documented to operators in packaging/culvert-maint/config.example.toml'
python3 - "$NC/api/openapi/openapi.yaml" <<'EOF'
import sys
p=sys.argv[1]; s=open(p).read()
s=s.replace("components:\n","components:\n  x-nc-probe:\n    type: object\n    properties:\n      c2:\n        type: string\n        x-culvert-capability: proxy.internal.c2_enforce\n",1)
open(p,'w').write(s)
EOF
y <<'EOF'
import sys
p=sys.argv[1]; s=open(p).read()
s=s.replace("capabilities:\n","""capabilities:
  - id: proxy.internal.c2_enforce
    class: internal_invariant
    owner: security
    claims: ["env:proxy:CULVERT_C2_ENFORCE"]
    rationale: "route metadata enforcement mode"
""",1)
s=s.replace('      - "env:proxy:CULVERT_C2_ENFORCE"\n','')
open(p,'w').write(s)
EOF
run NC11d "internal invariant placed in the API schema" 'internal_invariant capability proxy.internal.c2_enforce is exposed in the API schema'

# 12. Secret exposed through a read surface / response schema
y <<'EOF'
import sys
p=sys.argv[1]; s=open(p).read()
s=s.replace("  - id: proxy.secret.session_secret\n    class: secret\n    owner: security\n","  - id: proxy.secret.session_secret\n    class: secret\n    owner: security\n    surfaces: {api_read: \"proxy:GET /api/session-secret\"}\n",1)
open(p,'w').write(s)
EOF
run NC12a "secret given a read surface" 'secret capability must not have a api_read surface'
python3 - "$NC/api/openapi/openapi.yaml" <<'EOF'
import sys
p=sys.argv[1]; s=open(p).read()
s=s.replace("components:\n","components:\n  x-nc-probe:\n    type: object\n    properties:\n      secret:\n        type: string\n        x-culvert-capability: proxy.secret.session_secret\n",1)
open(p,'w').write(s)
EOF
run NC12b "secret in an API schema without writeOnly" 'secret proxy.secret.session_secret is not writeOnly'

# 13. Removed management coverage
y <<'EOF'
import sys
p=sys.argv[1]; s=open(p).read()
s=s.replace('    surfaces:\n      api_write: "proxy:POST /api/backups"\n      api_read: "proxy:GET /api/backups"\n','    surfaces:\n      api_read: "proxy:GET /api/backups"\n',1)
open(p,'w').write(s)
EOF
run NC13a "operational action loses its API surface" 'maint.action.backup: surface api_write changed or removed'
y <<'EOF'
import sys
p=sys.argv[1]; s=open(p).read()
s=s.replace("  - id: maint.recovery.runtime_recovery\n    class: customer_managed\n","  - id: maint.recovery.runtime_recovery\n    class: readonly_state\n",1)
open(p,'w').write(s)
EOF
run NC13b "customer_managed downgraded to readonly_state" 'class changed customer_managed -> readonly_state'
y <<'EOF'
import sys,re
p=sys.argv[1]; s=open(p).read()
i=s.index("  - id: maint.action.rollback"); j=s.index("  - id:", i+5)
s=s[:i]+s[j:]
s=re.sub(r"  - capability: maint.action.rollback\n(    .*\n)+?(?=  - capability)", "", s)
open(p,'w').write(s)
EOF
run NC13c "capability deleted from the manifest" 'maint.action.rollback: capability removed'

# 13d/e. Removal or neutering of a base-registered behavioural test
python3 - "$NC/backups_api_test.go" <<'PY'
import sys,re
p=sys.argv[1]; s=open(p).read()
s=s.replace("func TestAPIBackupsCreate_RequiresAdmin(t *testing.T) {","func testAPIBackupsCreateRequiresAdminRemoved(t *testing.T) {")
open(p,'w').write(s)
PY
run NC13d "registered RBAC test deleted/renamed" 'TestAPIBackupsCreate_RequiresAdmin is not defined'
python3 - "$NC/backups_api_test.go" <<'PY'
import sys
p=sys.argv[1]; s=open(p).read()
s=s.replace("func TestAPIBackupsCreate_RequiresAdmin(t *testing.T) {","func TestAPIBackupsCreate_RequiresAdmin(t *testing.T) {\n\tif true {\n\t\tt.Skip(\"flaky\")\n\t}")
open(p,'w').write(s)
PY
run NC13e "registered RBAC test made skippable" 'TestAPIBackupsCreate_RequiresAdmin can skip itself'
y <<'PY'
import sys
p=sys.argv[1]; s=open(p).read()
s=s.replace('    tests:\n      rbac: {file: "backups_api_test.go", name: "TestAPIBackupsCreate_RequiresAdmin"}\n','',1)
open(p,'w').write(s)
PY
run NC13f "test dropped from the manifest (function kept)" 'maint.action.backup: test rbac changed or removed'

# 14. Unapproved exemptions and baseline growth
y <<'EOF'
import sys
p=sys.argv[1]; s=open(p).read()
s=s.replace("exemptions: []",'exemptions:\n  - id: EX-001\n    claims: ["file:maint:toml:auto_prune"]\n    reason: "later"\n    owner: maintenance-agent\n    expires: "2027-03-01"\n')
open(p,'w').write(s)
EOF
sed -i 's|^\tRuntimeRecovery     string   `toml:"runtime_recovery"`|&\n\tAutoPrune bool `toml:"auto_prune"`|' "$NC/cmd/culvert-maint/internal/config/config.go"
run NC14a "new exemption without owner approval" 'EX-001: new or changed exemption without an owner approval'
y <<'EOF'
import sys
p=sys.argv[1]; s=open(p).read()
s=s.replace("exemptions: []",'exemptions:\n  - id: EX-001\n    claims: ["file:maint:toml:auto_prune"]\n    reason: "later"\n    owner: maintenance-agent\n    expires: "2027-03-01"\n')
open(p,'w').write(s)
EOF
sed -i 's|^\tRuntimeRecovery     string   `toml:"runtime_recovery"`|&\n\tAutoPrune bool `toml:"auto_prune"`|' "$NC/cmd/culvert-maint/internal/config/config.go"
D=$("$PROTO" check -repo "$NC" -base "$BASE" -openapi '' -today 2026-11-30 2>&1 | grep -o 'digest [0-9a-f]*' | head -1 | cut -d' ' -f2)
sign attacker "$D"; mv "$NC/contracts/approvals/$D.sig" "$NC/contracts/approvals/$D.sig" 2>/dev/null
run NC14b "exemption 'approved' with a key not in the base signer list" 'EX-001: new or changed exemption without an owner approval'
y <<'EOF'
import sys
p=sys.argv[1]; s=open(p).read()
s=s.replace("exemptions: []",'exemptions:\n  - id: EX-001\n    claims: ["file:maint:toml:auto_prune"]\n    reason: "later"\n    owner: maintenance-agent\n    expires: "2027-03-01"\n')
open(p,'w').write(s)
EOF
sed -i 's|^\tRuntimeRecovery     string   `toml:"runtime_recovery"`|&\n\tAutoPrune bool `toml:"auto_prune"`|' "$NC/cmd/culvert-maint/internal/config/config.go"
sign owner "$D"
run NC14c "POSITIVE CONTROL: exemption with a valid owner signature passes" '^management surface contract: .* sound'
y <<'EOF'
import sys
p=sys.argv[1]; s=open(p).read()
s=s.replace("exemptions: []",'exemptions:\n  - id: EX-001\n    claims: ["file:maint:toml:auto_prune", "env:proxy:CULVERT_C2_ENFORCE"]\n    reason: "later"\n    owner: maintenance-agent\n    expires: "2027-03-01"\n')
s=s.replace('      - "env:proxy:CULVERT_C2_ENFORCE"\n','')
open(p,'w').write(s)
EOF
sed -i 's|^\tRuntimeRecovery     string   `toml:"runtime_recovery"`|&\n\tAutoPrune bool `toml:"auto_prune"`|' "$NC/cmd/culvert-maint/internal/config/config.go"
sign owner "$D"
run NC14d "approved exemption widened after signing" 'EX-001: new or changed exemption without an owner approval'
y <<'EOF'
import sys
p=sys.argv[1]; s=open(p).read()
s=s.replace("exemptions: []",'exemptions:\n  - id: EX-001\n    claims: ["file:maint:toml:auto_prune"]\n    reason: "later"\n    owner: maintenance-agent\n    expires: "2028-01-01"\n')
open(p,'w').write(s)
EOF
sed -i 's|^\tRuntimeRecovery     string   `toml:"runtime_recovery"`|&\n\tAutoPrune bool `toml:"auto_prune"`|' "$NC/cmd/culvert-maint/internal/config/config.go"
run NC14e "exemption beyond the 180-day horizon" 'exemption expiry beyond the 180-day horizon'
y <<'EOF'
import sys
p=sys.argv[1]; s=open(p).read()
s=s.replace('  - id: baseline.maint.file.log_retention_days\n    class: unclassified\n    owner: platform\n    claims:\n','  - id: baseline.maint.file.log_retention_days\n    class: unclassified\n    owner: platform\n    claims:\n      - "file:maint:toml:auto_prune"\n',1)
open(p,'w').write(s)
EOF
sed -i 's|^\tRuntimeRecovery     string   `toml:"runtime_recovery"`|&\n\tAutoPrune bool `toml:"auto_prune"`|' "$NC/cmd/culvert-maint/internal/config/config.go"
run NC14f "new key slipped into the frozen unclassified baseline" 'unclassified baseline may not gain claims'
y <<'EOF'
import sys
p=sys.argv[1]; s=open(p).read()
s=s.replace("capabilities:\n","""capabilities:
  - id: maint.recovery.auto_prune
    class: bootstrap
    owner: maintenance-agent
    claims: ["file:maint:toml:auto_prune"]
    surfaces: {effective_state: "proxy:GET /api/maintenance-agent"}
    doc: "packaging/culvert-maint/config.example.toml"
""",1)
open(p,'w').write(s)
EOF
sed -i 's|^\tRuntimeRecovery     string   `toml:"runtime_recovery"`|&\n\tAutoPrune bool `toml:"auto_prune"`|' "$NC/cmd/culvert-maint/internal/config/config.go"
run NC14g "new setting declared 'bootstrap' to avoid API/GUI duties, unapproved" 'entering low-requirement class bootstrap needs an owner approval'

# 15. Attempts to weaken or bypass the gate itself
y <<'EOF'
import sys
p=sys.argv[1]; s=open(p).read()
s=s.replace('owners: ["maintenance-agent", "control-plane", "security", "platform"]','owners: ["maintenance-agent", "control-plane", "security", "platform", "me"]')
s=s.replace("exemptions: []",'exemptions:\n  - id: EX-002\n    claims: ["file:maint:toml:auto_prune"]\n    reason: "mine"\n    owner: me\n    expires: "2027-01-01"\n')
open(p,'w').write(s)
EOF
sed -i 's|^\tRuntimeRecovery     string   `toml:"runtime_recovery"`|&\n\tAutoPrune bool `toml:"auto_prune"`|' "$NC/cmd/culvert-maint/internal/config/config.go"
run NC15a "PR adds itself to the owner list" 'EX-002: exemption needs a reason and an accountable owner from the base manifest'
y <<'EOF'
import sys
p=sys.argv[1]; s=open(p).read()
s=s.replace('tools:\n','tools:\n  - path: "github.com/KidCarmi/Culvert/cmd/ncagent"\n    reason: "just a tool"\n',1)
open(p,'w').write(s)
EOF
mkdir -p "$NC/cmd/ncagent"; printf 'package main\n\nimport "os"\n\nfunc main() { _ = os.Getenv("CULVERT_NC_AGENT") }\n' > "$NC/cmd/ncagent/main.go"
run NC15b "new binary declared a 'tool' in the same PR" 'unclassified binary github.com/KidCarmi/Culvert/cmd/ncagent'
y <<'EOF'
import sys
p=sys.argv[1]; s=open(p).read()
s=s.replace("class: break_glass","class: customer_mgd",1)
open(p,'w').write(s)
EOF
run NC15c "invented class name" 'class "customer_mgd" is not a known class'
y <<'EOF'
import sys
p=sys.argv[1]; s=open(p).read()
s=s.replace("    surfaces:\n      effective_state: \"proxy:GET /api/maintenance-agent\"\n    doc:","    surface:\n      effective_state: \"proxy:GET /api/maintenance-agent\"\n    doc:",1)
open(p,'w').write(s)
EOF
run NC15d "misspelled manifest field (silently dropped requirement)" 'manifest does not parse'
python3 - "$NC/ui_static.go" <<'EOF'
import sys
p=sys.argv[1]; s=open(p).read()
i=s.index('mux.HandleFunc("/"')
s=s[:i]+'mux.HandleFunc("/api/nc-backdoor", func(w http.ResponseWriter, r *http.Request) {})\n\t'+s[i:]
open(p,'w').write(s)
EOF
run NC15e "route registered on the mux outside the uiRoutes table" 'unclassified route "proxy:/api/nc-backdoor"'
cat > "$NC/frontend/src/api/zz_nc.ts" <<'EOF'
export const ncRaw = () => fetch("/api/maintenance-agent", { method: "POST" });
EOF
run NC15f "GUI bypasses the gated API client" 'direct fetch\(\) bypasses the gated API client'
y <<'EOF'
import sys
p=sys.argv[1]; s=open(p).read()
s=s.replace("version: 1\n","version: 1\n",1)
s=s.replace('  - capability: proxy.secret.kek\n    root_cause: RC5-contract-tests-unregistered\n    missing: ["tests.redacted"]\n','')
open(p,'w').write(s)
EOF
run NC15g "debt entry deleted without delivering the test" 'proxy.secret.kek: secret capability has no "redacted" behavioural test'
rm -f "$NC/contracts/management-surface.yaml"
run NC15h "manifest deleted" 'manifest missing'

echo; awk -F"\t" "{print \$1, \$4}" "$OUT" | sort | uniq -c | awk "{print \$3}" | sort | uniq -c
