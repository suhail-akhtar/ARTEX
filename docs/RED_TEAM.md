# ARTEX Red — opt-in authorized adversary-emulation module

ARTEX Red is a **separate, opt-in module** for authorized adversary-emulation
engagements. It adds the rules-of-engagement, policy, approval, kill-switch and
audit core **and an execution layer**: a catalog of 16 executable ATT&CK
techniques (Discovery → Initial Access → Credential Access → Execution →
Persistence → Lateral Movement → Collection → C2 → Exfiltration → Impact) whose
Python scripts run against the in-scope target and record their structured
evidence on the action. The default ARTEX pentest profile is unchanged when the
module is off.

> **Scope:** only for your own isolated labs or engagements covered by written
> authorization (rules of engagement). The module refuses loopback, link-local,
> multicast, broadcast and unspecified targets, requires an acknowledged RoE and
> explicit per-action approvals for credential/privilege (R2), lateral/persistence/
> collection (R3) and impact/exfiltration (R4) actions, requires a cleanup plan
> for R3 and R4, and keeps an append-only audit trail. Mass exploitation,
> worm/self-propagation and attacks on non-consenting systems are out of scope;
> R4 impact techniques are bounded (for example at most 200 HTTP requests, a
> canary file under `/tmp`).

## Enable / disable

The module is controlled by one environment variable, read per request, so it can
be enabled or disabled without code changes:

```sh
# default: off — GET /api/red/status reports {"enabled":false}, every other
# /api/red/* route answers 404 and nothing else in ARTEX changes.
ARTEX_RED_TEAM=off

# authenticated /api/red/* routes are served
ARTEX_RED_TEAM=on
```

Any other value (for example `true` or `yes`) is refused: status reports the
error and module routes answer 500 instead of silently enabling or disabling an
offensive module. Restart/recreate the panel after changing the variable. See
`.env.example`.

## Files of the module

| Layer | Files |
|---|---|
| Domain logic (pure, no DB or HTTP) | `redteam/config.go`, `redteam/roe.go`, `redteam/policy.go`, `redteam/action.go` |
| ATT&CK technique catalog + embedded scripts | `redteam/catalog.go`, `redteam/scripts/*.py` (shared probe library `netprobe.py`, 16 technique scripts, 4 cleanup scripts) |
| Execution runner | `redteam/executor.go` (`LocalRunner` runs the embedded script with Python 3, parses the `RED_RESULT:` evidence line) |
| Database migrations + queries | `db/migrations/0045_red_team.sql`, `db/migrations/0046_red_execution.sql`, `db/red_team.go`, `db/red_execute.go` |
| Authenticated HTTP API | `server/red_team.go`, `server/red_execute.go` (routes registered by `server/server.go`) |
| Network-assessment skill (shared probe library) | `skills/network-assessment/SKILL.md`, `scripts/netassess.py`, `scripts/netprobe.py` (byte-identical copy of `redteam/scripts/netprobe.py`, checked by a test) |
| Tests | `redteam/redteam_test.go`, `redteam/execution_test.go`, `db/red_team_test.go`, `db/red_execute_test.go`, `server/red_team_test.go`, `server/red_execute_test.go` |

Removing the module from a build or leaving `ARTEX_RED_TEAM=off` has no effect on
existing tasks, workers, sandbox, approvals or reports.

## Rules of engagement (RoE)

A RoE is the authorization envelope of one engagement. It is stored as a draft,
activated by an authenticated operator (recorded as `acknowledged_by`), and can
be revoked at any time. Server-managed fields cannot be forged through the API.

| Field | Meaning / limits |
|---|---|
| `name` | label, ≤ 200 characters |
| `authorization_ref` | written authorization / RoE reference, required, ≤ 1000 characters |
| `lab` | `true` only for an isolated lab/consented range |
| `targets` | 1–256 entries: `{kind: "domain"\|"ip"\|"cidr", value}`. Domains match the host and its subdomains; IPs match one address; CIDRs are masked. Single-label hostnames require `lab=true`. Wildcards, URLs, ports, paths and whitespace are refused |
| `exclusions` | 0–256 entries checked before targets (an excluded host/subdomain is never in scope) |
| `allowed_risks` | subset of `R0`, `R1`, `R2`, `R3`, `R4` |
| `autonomy` | `L0_manual`, `L1_assist`, `L2_gated`, `L3_bounded`; `L3_bounded` requires `lab=true` |
| `window_start`, `window_end` | optional authorization window; `start < end`, at most 30 days |
| `max_hosts` | distinct non-denied targets allowed in the engagement (default 64, 1–1000) |
| `max_hops` | maximum pivot depth (default 4, 1–16) |

**Scope safety rules:** loopback, link-local/metadata, multicast, broadcast and
unspecified ranges are never accepted (`0.0.0.0/0`, `127.0.0.0/8`,
`169.254.0.0/16`, `::/0`, `fe80::/10`, …). IPv4 CIDRs must be at least `/8`, IPv6
CIDRs at least `/16`. All target values are canonicalized on input.

## Risk classes and policy decision

`Evaluate(roe, action, approval, now)` is pure and deterministic. Checks run in
this order; the first refusal wins:

1. RoE status must be `active` → else `deny` / `roe_inactive`
2. Kill switch must be off → else `deny` / `kill_switch`
3. Current time inside the RoE window → else `deny` / `outside_window`
4. Risk class valid and present in `allowed_risks` → else `deny` / `risk_not_allowed`
5. Hop depth within `max_hops` → else `deny` / `hop_limit`
6. Target matches `targets` and not `exclusions` → else `deny` / `target_out_of_scope`
7. A `url` parameter's host must be in scope too → else `deny` / `target_out_of_scope`
8. Technique is an ATT&CK id (`T1046`, `T1078.003`) → else `deny` / `invalid_technique`
9. R3 and R4 must declare a `cleanup_plan` and a future `cleanup_expires_at` not beyond the RoE window → else `deny` / `cleanup_required`
10. `R0` / `R1`: allowed automatically at `L1`–`L3` (`allow` / `allowed_low_risk`); at `L0_manual` they need operator approval (`require_approval` / `manual_approval_required`)
11. `R2` / `R3` / `R4`: need a matching, unexpired, non-revoked operator approval (same target, risk class and technique) → without it `require_approval` / `approval_required`, with it `allow` / `approved`

| Class | Meaning | Policy |
|---|---|---|
| `R0` | read-only discovery | auto within scope (unless `L0_manual`) |
| `R1` | safe validation | auto within scope (unless `L0_manual`) |
| `R2` | credential access / privilege escalation | operator approval required |
| `R3` | lateral movement / persistence / collection | approval + cleanup plan + future cleanup expiry |
| `R4` | impact / exfiltration | approval + cleanup plan + future cleanup expiry |

If a proposal would add a new distinct target beyond `max_hosts`, it is stored as
`deny` / `host_cap_exceeded`. Every proposal, including denied ones, is stored and
audited.

**Action parameters and risk:** `POST .../actions` accepts `params`, a map of at
most 20 strings (keys are lower-case identifiers, values ≤ 2000 characters). For
a catalog technique, unknown parameter names, a `url` that is not an absolute
http(s) URL, and a declared risk class **below** the technique's catalog class
(for example T1499.004 as `R0`) are refused at propose time (400); a declared
risk at or above the catalog class is accepted, so the technique can never skip
the approval and cleanup the catalog class requires. Required parameters are
enforced when the action is executed.

**Autonomy levels:** `L0_manual` requires approval for every action;
`L1_assist` and `L2_gated` auto-allow R0/R1 and gate R2/R3/R4; `L3_bounded` is
only accepted when `lab=true` and still requires R2/R3/R4 approvals in this
phase.

## Approvals, kill switch and audit

- **Approval** is bound to one action (target + risk + technique), one operator
  and a TTL of 1 s–24 h (default 1 h), and cannot expire after the RoE window.
  Approving an action re-runs `Evaluate` with the approval; if the kill switch is
  engaged or the window has closed, the approval is refused with 409.
- **Cancel** (`POST .../actions/{actionID}/cancel`, reason required) stops an
  action that is awaiting approval or already approved; any approval recorded
  for it is revoked in the same transaction and the action becomes `denied` with
  decision code `action_cancelled`. An executed action (running/succeeded/failed)
  and a denied action cannot be cancelled.
- **Revoke approval** (`POST .../approvals/{approvalID}/revoke`, reason
  required) revokes one recorded approval; an action still awaiting approval or
  approved becomes `denied` with decision code `approval_revoked`; an already
  executed action keeps its outcome.
- **Kill switch** (`engaged=true`) immediately makes the policy deny every new
  action with `kill_switch`, and `Execute` re-checks it, so an approved action
  proposed before the switch is refused with 409 until it is released. Engaging
  requires a reason. Cleanup is deliberately **not** blocked by the kill switch
  (it only undoes the action's own changes).
- **Revocation** is one-way: a revoked RoE can never be activated again; a new
  acknowledged RoE must be created.
- **Audit** records `roe.created`, `roe.activated`, `roe.revoked`,
  `action.proposed`, `action.approved`, `action.cancelled`, `action.executing`,
  `action.succeeded`, `action.failed`, `action.cleaned`, `action.cleanup_failed`,
  `approval.revoked`, `kill_switch.engaged` and `kill_switch.released` with
  actor, timestamp and detail, newest first.

## HTTP API

All routes require a valid session (`Authorization: Bearer <token>`).
`GET /api/red/status` always answers 200; every other route answers **404** while
`ARTEX_RED_TEAM` is off, and **500** if the variable has an invalid value.

| Method & path | Body | Result |
|---|---|---|
| `GET /api/red/status` | — | `{module, enabled, mode}` (or `error` for an invalid value) |
| `GET /api/red/techniques` | — | `{items: Technique[]}` — the executable ATT&CK catalog (id, name, tactic, risk, summary, params, timeout_seconds, cleanup, reference) |
| `GET /api/red/roe` | — | `{items: RoE[]}` |
| `POST /api/red/roe` | RoE draft | 200 `RoE` (draft), 400 validation error |
| `GET /api/red/roe/{id}` | — | `RoE`, 404 if missing |
| `POST /api/red/roe/{id}/activate` | — | 200 active `RoE` with `acknowledged_by`/`acknowledged_at`; 400 if not a draft/expired/revoked |
| `POST /api/red/roe/{id}/revoke` | `{reason}` | 200 revoked `RoE`; 409 if already revoked |
| `POST /api/red/roe/{id}/kill-switch` | `{engaged, reason}` | 200 updated `RoE`; reason required to engage |
| `GET /api/red/roe/{id}/actions` | — | `{items: Action[]}` |
| `POST /api/red/roe/{id}/actions` | `{target, risk, technique, description?, params?, hop?, cleanup_plan?, cleanup_expires_at?}` | 200 `Action` (state `approved`/`awaiting_approval`/`denied` with decision; `params` echoed) |
| `POST /api/red/roe/{id}/actions/{actionID}/approve` | `{reason, ttl_seconds}` | 200 approved `Action`; 409 if not awaiting approval or policy refuses |
| `POST /api/red/roe/{id}/actions/{actionID}/cancel` | `{reason}` | 200 denied `Action` (`action_cancelled`); 409 if already denied or executed |
| `POST /api/red/roe/{id}/actions/{actionID}/execute` | — | 200 executed `Action` with state `succeeded`/`failed`, `exit_code`, `output`, `evidence`, `started_at`/`finished_at`; 400 unknown/non-executable technique or missing required param; 409 if not approved or policy refuses (kill switch, expired/revoked approval, closed window) |
| `POST /api/red/roe/{id}/actions/{actionID}/cleanup` | — | 200 `Action` with `cleaned_at` and `cleanup_output`; 400 technique has no cleanup script; 409 if not executed, already cleaned, or the cleanup script failed |
| `POST /api/red/roe/{id}/approvals/{approvalID}/revoke` | `{reason}` | 200 denied `Action` (`approval_revoked`) or unchanged denied action; 409 if approval already revoked |
| `GET /api/red/roe/{id}/audit?limit=100` | — | `{items: AuditEntry[]}` (limit 1–500) |

Example (`ARTEX_TOKEN` is your panel session token):

```sh
curl -s -X POST http://127.0.0.1:8787/api/red/roe \
  -H "Authorization: Bearer $ARTEX_TOKEN" -H 'Content-Type: application/json' \
  -d '{
    "name": "GOAD lab run",
    "authorization_ref": "LAB-ROE-001",
    "lab": true,
    "targets": [{"kind":"cidr","value":"10.10.10.0/24"}],
    "exclusions": [{"kind":"ip","value":"10.10.10.1"}],
    "allowed_risks": ["R0","R1","R2","R3"],
    "autonomy": "L2_gated",
    "max_hosts": 16,
    "max_hops": 3
  }'
```

Then `POST /api/red/roe/{id}/activate` (the signed-in user is recorded as the
acknowledging operator), `POST /api/red/roe/{id}/actions` to propose actions,
`POST /api/red/roe/{id}/actions/{actionID}/approve` for actions that come back
`awaiting_approval`, and `POST /api/red/roe/{id}/actions/{actionID}/execute` to
run an approved technique. Example: validate an SSH account (R1, auto-allowed):

```sh
curl -s -X POST http://127.0.0.1:8787/api/red/roe/1/actions \
  -H "Authorization: Bearer $ARTEX_TOKEN" -H 'Content-Type: application/json' \
  -d '{"target":"192.168.10.22","risk":"R1","technique":"T1078",
       "params":{"username":"lab","password":"lab"},"description":"validate lab account"}'
curl -s -X POST http://127.0.0.1:8787/api/red/roe/1/actions/1/execute \
  -H "Authorization: Bearer $ARTEX_TOKEN"
```

## Execution layer (ATT&CK technique catalog)

An approved action is executed by `POST .../actions/{actionID}/execute`
(`db.ExecuteRedAction`):

1. The state must be `approved`. The technique must be in the catalog
   (`GET /api/red/techniques`), and its parameters are merged with defaults and
   validated (unknown names, missing required values → 400).
2. The policy is **re-evaluated** at execution time with the recorded approval:
   an engaged kill switch, a closed window, an expired or revoked approval
   refuses the run with 409 and leaves the action `approved`.
3. The action moves `approved → running` (committed before the script starts), the
   embedded script runs with a bounded timeout (5–300 s, the technique's own;
   120 s default) and the action ends `succeeded` (exit 0) or `failed` (non-zero,
   timeout or start error). `exit_code`, bounded `output` (16 KiB), parsed
   `evidence` JSON, `started_at` and `finished_at` are stored, and an audit entry
   (`action.executing`, `action.succeeded` / `action.failed`) is written.
4. `POST .../actions/{actionID}/cleanup` runs the technique's cleanup script for
   an executed action (when it has one), stores `cleaned_at` and
   `cleanup_output`, and audits `action.cleaned` / `action.cleanup_failed`.

Scripts run on the panel host with Python 3 (the panel image ships Python 3.12
and `python3-impacket`/`scapy`/`paramiko` under `/usr/bin/python3`); they use the
standard library only and find a Python interpreter via `$RED_PYTHON`,
`/usr/bin/python3`, `python3`, `python`. Each script prints one
`RED_RESULT: {json}` line with its structured evidence; stdout/stderr and the
result are bounded. SSH/SCP techniques call the OpenSSH client with `sshpass`
(both in the panel image) and send the password via `sshpass -p`, so the
password appears in the local process list, never in the evidence.

### Catalog

| ID | Name | Tactic | Risk | Parameters (required in **bold**) | Cleanup |
|---|---|---|---|---|---|
| T1046 | Network Service Discovery | Discovery | R0 | ports, timeout_ms | — |
| T1018 | Remote System Discovery | Discovery | R0 | ports | — |
| T1082 | System Information Discovery | Discovery | R0 | ports, tls, rdp | — |
| T1135 | Network Share Discovery | Discovery | R0 | port, shares | — |
| T1087.002 | Domain Account Discovery | Discovery | R0 | domain, ldap_port, kdc_port, usernames | — |
| T1078 | Valid Accounts (SSH, fixed `id` check only — no command param) | Initial Access | R1 | **username**, **password**, port | — |
| T1110.001 | Password Guessing (SSH, ≤ 50) | Credential Access | R2 | **username**, **passwords**, port | — |
| T1021.004 | Remote Services: SSH | Lateral Movement | R2 | **username**, **password**, port, command | — |
| T1053.003 | Scheduled Task/Job: Cron | Persistence | R3 | **username**, **password**, port, cron_spec, marker | removes cron entry + heartbeat |
| T1059.004 | Unix Shell (drop and run a script) | Execution | R3 | **username**, **password**, port, script, marker | removes `/tmp/artex-red-<marker>.sh` |
| T1570 | Lateral Tool Transfer (SCP) | Lateral Movement | R3 | **username**, **password**, port, dest_path, marker | removes transferred file |
| T1005 | Data from Local System | Collection | R3 | **username**, **password**, port, path | — |
| T1071.001 | Application Layer Protocol: Web Protocols | Command and Control | R3 | **url**, count, interval_ms, marker | — |
| T1041 | Exfiltration Over C2 Channel | Exfiltration | R4 | **url**, method, data, marker | — |
| T1499.004 | Endpoint DoS: Application/System Exploitation | Impact | R4 | **url**, requests (≤ 200), concurrency (≤ 20), method, timeout_ms | — |
| T1485 | Data Destruction (canary under `/tmp`) | Impact | R4 | **username**, **password**, port, path, marker | removes canary if present |

`url` parameters must point at a host inside the RoE scope (checked by
`Evaluate`, with the port limited to 1–65535); every target-changing technique
writes only under `/tmp` and is undone by its cleanup script or cleanup plan.
SSH/SCP account names are validated (`[A-Za-z0-9._][A-Za-z0-9._-]{0,63}`), so a
username starting with `-` cannot inject OpenSSH options; `/tmp` paths reject
`..` segments; the cron marker tag ends with `#` so a marker cannot prefix-match
another action's entry. A `running` action left behind by a panel crash can be
executed again once it is older than twice its technique timeout plus 30 s, and
the action row stays locked while its cleanup script runs so two concurrent
cleanups cannot run it twice. The `T1046`/`T1018`/`T1082`/`T1135`/
`T1087.002` probes share the stdlib protocol library `redteam/scripts/netprobe.py`
(SMB2 negotiate + signing + null session + shares, LDAP rootDSE + signing probe,
RDP NLA negotiation, Kerberos AS-REQ username probing, TLS/certificate metadata,
HTTP headers, SNMP v2c default communities, HTTP forward-proxy probe); the same
library powers the `network-assessment` skill.

## What is deliberately not implemented in this phase

- No autonomous planner inside Red: the operator (or an API client) proposes the
  actions from the catalog; there is no C2 server/implant with beaconing outside
  the `T1071.001` HTTP beacon probe, and no payload generation beyond the T1570 /
  T1059.004 synthetic scripts.
- No workflow for editing an existing RoE in place: revoke it and create a new
  acknowledged RoE instead.
- No mock-mode handlers for the console page yet; with `NEXT_PUBLIC_MOCK=1` it
  shows the disabled card.

## Console page (`/system/red`)

The authenticated **Red team** page (Configure group in the sidebar) is the
operator surface for the module, shown only when `/api/red/status` reports it
enabled:

- **Disabled / invalid configuration:** a card explains that `ARTEX_RED_TEAM`
  is off, shows how to enable it and never calls the other `/api/red/*` routes.
- **Rules of engagement:** list, create-draft form (scope and exclusions as
  `kind:value` lines, allowed risk classes including R4, autonomy, optional
  window, host/hop limits, lab switch), and detail with Activate, Revoke and
  kill-switch controls.
- **Actions:** propose an action (pick a catalog technique to fill the ATT&CK id,
  risk and required parameters; parameters as `key=value` lines) and see the
  returned policy decision; approve (with a TTL), cancel, revoke an approval,
  **Execute** an approved action and **Clean up** an executed one, showing the
  exit code, output, evidence JSON and cleanup output.
- **Audit:** the RoE's audit log, refreshed after every change.
- Every user-visible string is translated in the eight locale dictionaries.

The page lives in `web/src/app/(main)/system/red/` and uses the shared pure
helpers and client methods in `web/src/lib/red-team.ts` and `web/src/lib/api.ts`
(`api.redTeam`). Its pure helper tests run with `npm run test:red` (also wired
into CI).

## Tests

```sh
# Pure domain + embedded-script tests (no database)
go test ./redteam -count=1 -cover

# Database and HTTP integration tests need a disposable PostgreSQL (any
# disposable password; tests create their own rows and clean them up):
#   docker run --rm -d --name artex-red-test-pg -p 127.0.0.1:55432:5432 \
#     -e POSTGRES_USER=artex -e POSTGRES_PASSWORD=redtestpw -e POSTGRES_DB=artextest postgres:16-alpine
export ARTEX_PG_HOST=127.0.0.1 ARTEX_PG_PORT=55432 ARTEX_PG_USER=artex \
       ARTEX_PG_PASSWORD=redtestpw ARTEX_PG_DBNAME=artextest ARTEX_PG_SSLMODE=disable
go test ./db -run 'TestRedTeam' -count=1 -v
go test ./server -run 'TestRedTeam' -count=1 -v
```

The tests cover: env mode validation; target/domain/IP/CIDR canonicalization and
unsafe-range refusal; RoE validation limits, window and `L3_bounded` lab rule;
scope matching with subdomains and exclusions; every policy branch and decision
code (including R4 approval + cleanup and `url` scope); approval
matching/expiry/revocation; cleanup and host-cap rules; the full
RoE/action/approval/kill-switch/revoke lifecycle through PostgreSQL and HTTP;
action parameters; the technique catalog (16 techniques, each with an embedded
script, covering R0–R4 and ten tactics); parameter validation; evidence parsing;
the real Python runner against local HTTP and SMB2 test servers; execution
state transitions (`approved → running → succeeded/failed`), evidence capture,
cleanup, kill-switch re-check, revoked approval, and the module-off 404 gate.

## Related: network-assessment skill

`skills/network-assessment/SKILL.md` wraps the same probe library in a
CLI (`scripts/netassess.py`) that runs in a task worker against one in-scope
host and prints structured checks and preliminary findings (ports, SMB signing/
null session/shares, LDAP signing/anonymous search, Kerberos username
enumeration, RDP NLA, TLS versions/certificate, HTTP headers, forward proxy,
SNMP default community). The worker image ships the matching network toolchain
(`smbclient`, `ldap-utils`, `snmp`, `hydra`, `ssh-audit`, `sshpass`,
`python3-impacket`, `python3-scapy`, `python3-paramiko`, `arp-scan`, `fping`,
`netdiscover`, `whois`, `sqlite3`, `xxd`, `openssl`).
