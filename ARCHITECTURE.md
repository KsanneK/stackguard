# StackGuard Architecture

**StackGuard** is a service-agnostic, infrastructure-agnostic control plane and resilience layer for AI agents operating any service stack via pluggable adapters.

The project strictly separates **AI-driven analysis** from **infrastructure execution**: language models never run host commands directly. They emit structured proposals (`PlanProposal`) that are normalized into typed `ActionPlan` objects, validated against declared adapter capabilities, evaluated by `PolicyEngine`, paused at a Human-in-the-Loop (HITL) gate, and executed honestly by an `ExecutorAdapter`.

---

## 1. Hard Architectural Boundaries

```mermaid
flowchart LR
    A["CollectorAdapters<br/>(mock / http_probe / log_tail / docker / plugins)"] -->|"IncidentEvent"| R["Redactor<br/>(secrets, credentials, private IPs)"]
    R --> O["core.Orchestrator + LangGraph"]
    O -->|"Triage & PlanProposal"| G["core.ModelGateway<br/>(retries, backoff, 429 failover, schema repair)"]
    G --> O
    O -->|"normalize & validate"| V["AdapterRegistry<br/>(capability negotiation)"]
    V --> P["core.PolicyEngine<br/>(ActionRequest -> allow | require_approval | deny)"]
    P -->|"require_approval"| H["HITL Interrupt<br/>(findings + command preview)"]
    P -->|"allow"| E["ExecutorAdapter<br/>(honest per-step ExecutionResult)"]
    H -->|"Approve"| E
    O -->|"Every step"| L["Replay Trace<br/>(replays/replay_<run_id>.jsonl)"]
```

### Non-Negotiable Rules
1. **`stackguard.core` imports ZERO concrete adapters** — enforced by AST architecture tests in `tests/test_architecture.py`.
2. **Pre-egress redaction** — `ModelGateway.invoke()` always redacts sensitive keys, tokens, URL credentials, and private IPv4 addresses before calling any LLM provider.
3. **Honest execution reporting** — `ExecutionResult.steps` records explicit per-step statuses (`executed | skipped | failed | unsupported`). Snapshots or actions that did not actually run are never fabricated.
4. **Pre-HITL validation** — `Orchestrator` negotiates adapter capabilities and runs `executor.validate_plan()` *before* HITL approval, surfacing `validation_findings` in the approval payload and dashboard.
5. **Fail-safe HITL default** — unknown actions or actions in `require_approval` pause before execution (`interrupt_before=["executor"]`).

---

## 2. Typed Contracts (`src/stackguard/core/models.py` & `interfaces.py`)

- `IncidentEvent`: normalized `service_id`, `service_kind`, `risk_tier`, `event_type`, `summary`, `facts: dict`, `evidence: list[RedactedSnippet]`, `priority: int`.
- `ActionPlan` / `ActionStep` / `TargetRef`: generic remediation plan without service-specific fields in core.
- `ActionRequest`: service-agnostic input to `PolicyEngine`.
- `AdapterCapabilities`: explicit declaration of `supported_service_kinds`, `supported_target_kinds`, `supported_action_types`, `supports_snapshots`, `supports_health_verify`.
- `ValidationFinding`: pre-HITL `info | warning | error` surfaced before approval.
- `ExecutionResult` / `ExecutionStepResult`: honest per-step outcomes, actual commands/requests, and rollback state.
- `ReplayEvent`: redacted trace record for deterministic replay.

---

## 3. Pluggable Adapters (`src/stackguard/adapters/`)

| Adapter | Role | Notes |
| --- | --- | --- |
| `mock` | Collector + Executor + HealthVerifier | Offline CI/demo simulator; reports skipped snapshots honestly |
| `http_probe` | Collector + HealthVerifier | Generic HTTP/HTTPS availability probing |
| `log_tail` | Collector | Generic local log file tailing with redaction |
| `docker` | Collector + Executor + HealthVerifier | Generic Docker CLI/SSH/HTTP inspect, logs, restart, compose update |
| `home_assistant` | Optional Plugin | Isolates all HA REST/WS, repairs, update prioritization, and `update.install` logic |

To add a new service adapter, implement `CollectorAdapter` and/or `ExecutorAdapter` under `src/stackguard/adapters/<name>/` and register it with `AdapterRegistry`.

---

## 4. Configuration Separation

- Generic templates live in `config/inventory.example.yaml`, `config/policies.example.yaml`, and `.env.example`.
- Optional plugin examples live in `examples/`.
- Real user overrides (`config/inventory.yaml`, `config/policies.yaml`, `.env`, `replays/private/`, `replays/replay_*.jsonl`) are gitignored.
