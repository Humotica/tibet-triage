# tibet-triage — Design Document

> Human-in-the-Loop as a discipline. Not a rubber stamp.

## The Problem

Every compliance framework requires human oversight:

| Framework | Says |
|-----------|------|
| SOC 2 | "Appropriate access controls and monitoring" |
| PCI DSS | "Formal change management procedures" |
| HIPAA | "Audit trail and minimum necessary access" |
| ISO 27001 | "Risk-based security controls" |
| NIS2 | "Incident response and supply chain security" |
| DORA | "ICT risk management and resilience testing" |

But none of them define **when**, **how**, or **with what evidence** a human should intervene. The result: operators are HITL-fatigued. Ram ram enter. Everything gets approved because stopping the pipeline is worse than the risk.

**Triage is not approval. Triage is a discipline.**

## The Solution: Speculative Execution for Processes

```
Process Request
        |
   +-------------+
   |   AIRLOCK    |  <-- VM/sandbox, isolated, synthetic data
   |              |
   |  Execute on  |---> TIBET Tokens (as if real)
   |  mirror env  |---> State Diff (before -> after)
   |              |---> Side-effect manifest
   +------+-------+
          |
   +-------------+
   |  RISK GATE   |  <-- Automatic scoring
   |              |
   |  Trust score |
   |  Intent match|
   |  Capability  |
   |  Deviation   |
   +------+-------+
          |
    +===================================+
    |  CLEAR  -> Auto-execute snapshot   |
    |  L1     -> Operator approval       |
    |  L2     -> Senior + co-sign        |
    |  L3     -> Out-of-band, physical   |
    +===================================+
          |
   Approved diff -> Apply to production
```

The key insight: after approval, the process is **not re-run**. The pre-computed snapshot is **applied as a diff**. Deterministic. No drift between what was reviewed and what executes.

## Triage Levels

### L0 — AUTO-CLEAR (no human intervention)

- Trust score above threshold (e.g., >85)
- Intent matches process definition 100%
- All actions within capability level
- No system-critical modifications
- Diff within expected parameters
- TIBET token: `auto-approved`, signed by process

### L1 — OPERATOR (one human, async)

- Trust score 60-85, or slight deviation from expected values
- Actions within capability but outside standard pattern
- Operator sees: diff, TIBET chain, risk assessment
- Can: approve / reject / escalate to L2
- Time limit: e.g., 4 hours, then auto-escalate
- TIBET token: `operator-signed`, JIS identity bound

### L2 — SENIOR + CO-SIGN (two humans, sync)

- Trust score below 60, or intent-mismatch
- System-critical actions (data deletion, key rotation, deployment)
- External publications (packages, APIs, DNS changes)
- Requires: senior overseer review + second human signature
- Four-eyes principle — both see the same airlock evidence
- TIBET token: `dual-signed`, both JIS identities

### L3 — OUT-OF-BAND (physical, ceremonial)

- Catastrophic risk (root key change, full system migration)
- Anomaly detection that L2 cannot explain
- Emergency override of previously L2-rejected action
- Requires: physical presence, hardware token, out-of-band verification
- No digital approval — deliberately offline channel
- TIBET token: `ceremony-record`, witness signatures, photo/video hash

## The Isomorphic Mirror

The airlock is **structurally identical** to production:

- Same code paths
- Same process definitions
- Same TIBET token structure
- But: synthetic data, no side effects, no external calls

TIBET tokens from the airlock have the **same structure** as production tokens. The triage operator reads real tokens, real diffs, real evidence. The only difference: `environment: "airlock"`.

On approval: `environment: "airlock"` -> `environment: "production"` and the diff is applied. The token chain stays intact — you can always trace: "this was first simulated in airlock X, approved by operator Y at time Z, applied as diff D."

## Triage Triggers

The Risk Gate evaluates these signals:

1. **Trust Score** — tibet-forge score below threshold
2. **Intent Mismatch** — declared intent vs actual actions don't align
3. **Capability Breach** — action exceeds the actor's permission level
4. **Process Deviation** — step result deviates from tibet-pol expected values
5. **System-Critical Flag** — action touches flagged resources
6. **Publication Gate** — anything leaving the system boundary
7. **Custom Trigger** — user-defined rules per process

Each trigger has a weight. Combined score determines triage level.

## Evidence Bundle

What the triage operator sees:

```json
{
  "bundle_id": "triage-2026-03-17-abc123",
  "airlock_id": "airlock-vm-7f3a",
  "process": "deploy-api-v2.3",
  "requested_by": "ci-pipeline",
  "triage_level": "L1",

  "risk_assessment": {
    "trust_score": 72,
    "intent_match": 0.94,
    "capability_within": true,
    "deviation_detected": ["response_time +23%"],
    "triggers_fired": ["trust_below_85"]
  },

  "diff": {
    "files_changed": 3,
    "lines_added": 47,
    "lines_removed": 12,
    "summary": "API endpoint update, no schema changes"
  },

  "tibet_chain": [
    {"token_id": "t-001", "type": "PROCESS_START", "intent": "deploy"},
    {"token_id": "t-002", "type": "BUILD", "result": "success"},
    {"token_id": "t-003", "type": "TEST", "result": "14/14 passed"},
    {"token_id": "t-004", "type": "AIRLOCK_COMPLETE", "diff_hash": "sha256:..."}
  ],

  "side_effects": [
    {"type": "http_request", "target": "api.internal", "method": "POST"},
    {"type": "file_write", "path": "/app/config.json", "size": 1024}
  ]
}
```

## Triage Container Security

The triage container itself is an attack vector. Strict rules:

1. **Immutable filesystem** — read-only, no write except approve/reject
2. **No network to production** — container sees only the evidence bundle
3. **Evidence bundle is signed** — hash of diff + TIBET chain + risk assessment
4. **Approval via separate channel** — not via the same API as the process
5. **Timeout = auto-reject** — no approval = no execution (fail-closed)
6. **Triage container under tibet-pol** — the watcher is watched
7. **No copy-paste from evidence** — operator cannot modify the diff, only approve/reject/escalate

For L3 specifically:
- Air-gapped approval device
- QR-code or TOTP verification outside the network
- Minimum two witnesses in JIS registry

## Compliance Mapping

| Framework | Requirement | tibet-triage component |
|-----------|-------------|----------------------|
| SOC 2 | Access controls + monitoring | Triage levels = access tiers, TIBET = audit trail |
| PCI DSS | Change management | Airlock = staged change with evidence |
| HIPAA | Audit trail + minimum necessary | Diff shows exact changes, nothing more |
| ISO 27001 | Risk-based controls | Trust score thresholds = risk-based triage |
| NIS2 | Incident response + supply chain | L3 = incident response, TIBET = supply chain |
| DORA | ICT risk management + testing | Airlock IS the test, mirror IS the resilience check |

The missing piece in all these frameworks: **evidence before execution**. They audit after the fact. tibet-triage proves before.

## Package Architecture

```
tibet_triage/
    __init__.py
    models.py          # TriageLevel, TriggerRule, EvidenceBundle, RiskScore
    airlock.py          # Sandbox execution engine
    mirror.py           # Isomorphic environment creation
    diff.py             # State diff computation + manifest
    risk_gate.py        # Trigger evaluation -> triage level
    evidence.py         # Evidence bundle packaging + signing
    approval.py         # Approval chain (L0-L3)
    applicator.py       # Apply approved diff to production
    cli.py              # CLI interface
    config.py           # Triage rules configuration
```

## Integration with TIBET Ecosystem

```
tibet-core      -> Token structure (ERIN, ERAAN, EROMHEEN, ERACHTER)
tibet-pol       -> Process definition + validation (provides process rules)
tibet-trail     -> Chain tracing + lineage (traces triage decisions)
tibet-forge     -> Code certification + trust scoring (provides trust input)
tibet-audit     -> Reporting + compliance mapping (consumes triage evidence)
tibet-ping      -> Health + connectivity checks
                        |
                tibet-triage
                        |
                Airlock -> Risk Gate -> Triage -> Apply
```

## Authors

- Jasper van de Meent (concept, architecture)
- Root AI / Claude (co-design, implementation)
- Humotica AI Lab
