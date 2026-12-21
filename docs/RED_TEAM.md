# ARTEX Red — opt-in authorized adversary-emulation control plane

ARTEX Red is a **separate, opt-in module** for authorized adversary-emulation
engagements. It adds the rules-of-engagement, policy, approval, kill-switch and
audit core that a later execution layer (for example a lab-range C2 adapter) can
use. **This phase records and gates actions; it executes nothing.** The default
ARTEX pentest profile is unchanged when the module is off.

> **Scope:** only for your own isolated labs or engagements covered by written
> authorization (rules of engagement). The module refuses loopback, link-local,
> multicast, broadcast and unspecified targets, refuses impact/exfiltration (R4)
> actions, requires an acknowledged RoE and explicit per-action approvals for
> credential/privilege and lateral/persistence/collection actions, and keeps an
> append-only audit trail. Mass exploitation, worm/self-propagation, destructive
> actions and attacks on non-consenting systems are out of scope.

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
| Database migration + queries | `db/migrations/0045_red_team.sql`, `db/red_team.go` |
| Authenticated HTTP API | `server/red_team.go` (routes registered by `server/server.go`) |
| Tests | `redteam/redteam_test.go`, `db/red_team_test.go`, `server/red_team_test.go` |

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
| `allowed_risks` | subset of `R0`, `R1`, `R2`, `R3`. `R4` is always refused |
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
4. Risk class valid and not `R4`, and present in `allowed_risks` → else `deny` / `risk_not_allowed`
5. Hop depth within `max_hops` → else `deny` / `hop_limit`
6. Target matches `targets` and not `exclusions` → else `deny` / `target_out_of_scope`
7. Technique is an ATT&CK id (`T1046`, `T1078.003`) → else `deny` / `invalid_technique`
8. R3 must declare a `cleanup_plan` and a future `cleanup_expires_at` not beyond the RoE window → else `deny` / `cleanup_required`
9. `R0` / `R1`: allowed automatically at `L1`–`L3` (`allow` / `allowed_low_risk`); at `L0_manual` they need operator approval (`require_approval` / `manual_approval_required`)
10. `R2` / `R3`: need a matching, unexpired, non-revoked operator approval (same target, risk class and technique) → without it `require_approval` / `approval_required`, with it `allow` / `approved`

| Class | Meaning | Policy |
|---|---|---|
| `R0` | read-only discovery | auto within scope (unless `L0_manual`) |
| `R1` | safe validation | auto within scope (unless `L0_manual`) |
| `R2` | credential access / privilege escalation | operator approval required |
| `R3` | lateral movement / persistence / collection | approval + cleanup plan + future cleanup expiry |
| `R4` | impact / exfiltration | **always denied** (`risk_not_allowed`), not implemented |

If a proposal would add a new distinct target beyond `max_hosts`, it is stored as
`deny` / `host_cap_exceeded`. Every proposal, including denied ones, is stored and
audited.

**Autonomy levels:** `L0_manual` requires approval for every action;
`L1_assist` and `L2_gated` auto-allow R0/R1 and gate R2/R3; `L3_bounded` is only
accepted when `lab=true` and still requires R2/R3 approvals in this phase.

## Approvals, kill switch and audit

- **Approval** is bound to one action (target + risk + technique), one operator
  and a TTL of 1 s–24 h (default 1 h), and cannot expire after the RoE window.
  Approving an action re-runs `Evaluate` with the approval; if the kill switch is
  engaged or the window has closed, the approval is refused with 409.
- **Cancel** (`POST .../actions/{actionID}/cancel`, reason required) stops an
  action that is awaiting approval or already approved; any approval recorded
  for it is revoked in the same transaction and the action becomes `denied` with
  decision code `action_cancelled`. Denied actions cannot be cancelled again.
- **Revoke approval** (`POST .../approvals/{approvalID}/revoke`, reason
  required) revokes one recorded approval; an action still relying on it becomes
  `denied` with decision code `approval_revoked`.
- **Kill switch** (`engaged=true`) immediately makes the policy deny every new
  action with `kill_switch`. Engaging requires a reason.
- **Revocation** is one-way: a revoked RoE can never be activated again; a new
  acknowledged RoE must be created.
- **Audit** records `roe.created`, `roe.activated`, `roe.revoked`,
  `action.proposed`, `action.approved`, `action.cancelled`, `approval.revoked`,
  `kill_switch.engaged` and `kill_switch.released` with actor, timestamp and
  detail, newest first.

## HTTP API

All routes require a valid session (`Authorization: Bearer <token>`).
`GET /api/red/status` always answers 200; every other route answers **404** while
`ARTEX_RED_TEAM` is off, and **500** if the variable has an invalid value.

| Method & path | Body | Result |
|---|---|---|
| `GET /api/red/status` | — | `{module, enabled, mode}` (or `error` for an invalid value) |
| `GET /api/red/roe` | — | `{items: RoE[]}` |
| `POST /api/red/roe` | RoE draft | 200 `RoE` (draft), 400 validation error |
| `GET /api/red/roe/{id}` | — | `RoE`, 404 if missing |
| `POST /api/red/roe/{id}/activate` | — | 200 active `RoE` with `acknowledged_by`/`acknowledged_at`; 400 if not a draft/expired/revoked |
| `POST /api/red/roe/{id}/revoke` | `{reason}` | 200 revoked `RoE`; 409 if already revoked |
| `POST /api/red/roe/{id}/kill-switch` | `{engaged, reason}` | 200 updated `RoE`; reason required to engage |
| `GET /api/red/roe/{id}/actions` | — | `{items: Action[]}` |
| `POST /api/red/roe/{id}/actions` | `{target, risk, technique, description?, hop?, cleanup_plan?, cleanup_expires_at?}` | 200 `Action` (state `approved`/`awaiting_approval`/`denied` with decision) |
| `POST /api/red/roe/{id}/actions/{actionID}/approve` | `{reason, ttl_seconds}` | 200 approved `Action`; 409 if not awaiting approval or policy refuses |
| `POST /api/red/roe/{id}/actions/{actionID}/cancel` | `{reason}` | 200 denied `Action` (`action_cancelled`); 409 if already denied |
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
acknowledging operator), `POST /api/red/roe/{id}/actions` to propose actions, and
`POST /api/red/roe/{id}/actions/{actionID}/approve` for actions that come back
`awaiting_approval`.

## What is deliberately not implemented in this phase

- No execution adapter, C2 server/implant, payload generation, lateral movement,
  persistence, credential access or collection code runs. An `approved` action is
  only a recorded authorization for a future, separately reviewed execution
  layer and an isolated lab range.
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
  `kind:value` lines, allowed risk classes, autonomy, optional window, host/hop
  limits, lab switch), and detail with Activate, Revoke and kill-switch controls.
- **Actions:** propose an action and see the returned policy decision; approve
  (with a TTL), cancel, and revoke an approval, each asking for a required
  reason through an in-page dialog.
- **Audit:** the RoE's audit log, refreshed after every change.
- Every user-visible string is translated in the eight locale dictionaries. A
  banner states that the page records authorizations only and executes nothing.

The page lives in `web/src/app/(main)/system/red/` and uses the shared pure
helpers and client methods in `web/src/lib/red-team.ts` and `web/src/lib/api.ts`
(`api.redTeam`). Its pure helper tests run with `npm run test:red` (also wired
into CI).

## Tests

```sh
# Pure domain tests (no database)
go test ./redteam -count=1 -cover

# Database and HTTP integration tests need a disposable PostgreSQL:
#   docker run --rm -d --name artex-red-test-pg -p 127.0.0.1:55432:5432 \
#     -e POSTGRES_USER=artex -e POSTGRES_PASSWORD=artex -e POSTGRES_DB=artextest postgres:16-alpine
# Use a disposable database only: the tests create suffixed databases (artextest_db, artextest_server)
# and write red_* rows that they clean up.
export ARTEX_PG_DSN='postgres://artex:artex@127.0.0.1:55432/artextest?sslmode=disable'
go test ./db -run 'TestRedTeam' -count=1 -v
go test ./server -run 'TestRedTeam' -count=1 -v
```

The tests cover: env mode validation; target/domain/IP/CIDR canonicalization and
unsafe-range refusal; RoE validation limits, window and `L3_bounded` lab rule;
scope matching with subdomains and exclusions; every policy branch and decision
code; approval matching/expiry/revocation; cleanup and host-cap rules; the full
RoE/action/approval/kill-switch/revoke lifecycle through PostgreSQL and HTTP;
and the module-off 404 gate.
