from __future__ import annotations

from typing import Any, Callable, TypedDict

from langgraph.checkpoint.memory import MemorySaver
from langgraph.graph import END, START, StateGraph
from langgraph.graph.state import CompiledStateGraph

from stackguard.core.gateway import ModelGateway
from stackguard.core.models import (
    ActionPlan,
    ActionRequest,
    ExecutionResult,
    IncidentEvent,
    PlanProposal,
    PolicyVerdict,
    TargetRef,
    TriageResult,
)
from stackguard.core.policy import PolicyEngine


class GraphState(TypedDict, total=False):
    run_id: str
    incident: dict[str, Any]
    hops: int
    max_hops: int
    triage: dict[str, Any]
    action_plan: dict[str, Any]
    policy_decision: dict[str, Any]
    execution_result: dict[str, Any]
    events: list[dict[str, Any]]
    status: str


def build_stackguard_graph(
    gateway: ModelGateway,
    policy: PolicyEngine,
    execute_fn: Callable[[ActionPlan, IncidentEvent], ExecutionResult],
    prepare_plan_fn: Callable[[ActionPlan, IncidentEvent], ActionPlan] | None = None,
    available_actions_fn: Callable[[IncidentEvent], list[str]] | None = None,
) -> CompiledStateGraph:
    """Build a service-agnostic LangGraph StateGraph with HITL interrupt before execution."""

    def triage_node(state: GraphState) -> GraphState:
        hops = state.get("hops", 0) + 1
        if hops > state.get("max_hops", 6):
            return {
                "hops": hops,
                "status": "failed",
                "events": state.get("events", []) + [{"actor": "orchestrator", "action": "loop_guard_triggered"}],
            }

        ctx = {"role": "triage", "incident": state["incident"]}
        res = gateway.invoke(ctx, schema=TriageResult)
        events = state.get("events", []) + [{
            "actor": "triage_agent",
            "action": "triage",
            "input_data": ctx,
            "output_data": res.payload,
            "metadata": {
                "provider": res.provider,
                "failover_used": res.failover_used,
                "repaired": res.repaired,
                "failover_reason": res.failover_reason,
            },
        }]
        return {"hops": hops, "triage": res.payload, "events": events}

    def planner_node(state: GraphState) -> GraphState:
        hops = state.get("hops", 0) + 1
        if hops > state.get("max_hops", 6):
            return {
                "hops": hops,
                "status": "failed",
                "events": state.get("events", []) + [{"actor": "orchestrator", "action": "loop_guard_triggered"}],
            }

        incident = IncidentEvent.model_validate(state["incident"])
        ctx: dict[str, Any] = {
            "role": "planner",
            "incident": state["incident"],
            "triage": state["triage"],
        }
        if available_actions_fn is not None:
            actions = available_actions_fn(incident)
            if actions:
                ctx["available_actions"] = actions

        res = gateway.invoke(ctx, schema=PlanProposal)
        proposal = PlanProposal.model_validate(res.payload)
        plan = ActionPlan(
            action_type=proposal.action_type,
            target=TargetRef(
                service_id=proposal.target_service_id or incident.service_id,
                target_kind=proposal.target_kind or incident.service_kind,
            ),
            parameters=proposal.parameters,
            risk_tier=proposal.risk_tier,
            rollback_strategy=proposal.rollback_strategy,
            rationale=proposal.rationale,
        )
        if prepare_plan_fn is not None:
            plan = prepare_plan_fn(plan, incident)

        events = state.get("events", []) + [{
            "actor": "planner_agent",
            "action": "propose_action_plan",
            "input_data": ctx,
            "output_data": plan.model_dump(mode="json"),
            "metadata": {
                "provider": res.provider,
                "failover_used": res.failover_used,
                "repaired": res.repaired,
                "failover_reason": res.failover_reason,
            },
        }]
        return {"hops": hops, "action_plan": plan.model_dump(mode="json"), "events": events}

    def policy_node(state: GraphState) -> GraphState:
        plan = ActionPlan.model_validate(state["action_plan"])
        incident = IncidentEvent.model_validate(state["incident"])
        req = ActionRequest(
            action_type=plan.action_type,
            target_ref=plan.target,
            risk_tier=plan.risk_tier,
            capabilities=plan.capabilities_required,
            context_facts={"event_type": incident.event_type, "service_risk_tier": incident.risk_tier.value},
        )
        decision = policy.evaluate(req)
        events = state.get("events", []) + [{
            "actor": "policy_engine",
            "action": "evaluate_policy",
            "input_data": req.model_dump(mode="json"),
            "output_data": decision.model_dump(mode="json"),
        }]
        if decision.verdict == PolicyVerdict.DENY:
            status = "failed"
        elif decision.verdict == PolicyVerdict.REQUIRE_APPROVAL:
            status = "waiting_for_approval"
        else:
            status = "running"
        return {"policy_decision": decision.model_dump(mode="json"), "status": status, "events": events}

    def executor_node(state: GraphState) -> GraphState:
        plan = ActionPlan.model_validate(state["action_plan"])
        incident = IncidentEvent.model_validate(state["incident"])
        result = execute_fn(plan, incident)
        status = "completed" if result.success else ("rolled_back" if result.rolled_back else "failed")
        events = state.get("events", []) + [{
            "actor": "executor",
            "action": "execute_action_plan",
            "input_data": state["action_plan"],
            "output_data": result.model_dump(mode="json"),
        }]
        return {"execution_result": result.model_dump(mode="json"), "status": status, "events": events}

    def route_after_policy(state: GraphState) -> str:
        verdict = state["policy_decision"]["verdict"]
        if verdict == PolicyVerdict.DENY.value:
            return END
        return "executor"

    builder = StateGraph(GraphState)
    builder.add_node("triage", triage_node)
    builder.add_node("planner", planner_node)
    builder.add_node("policy_gate", policy_node)
    builder.add_node("executor", executor_node)

    builder.add_edge(START, "triage")
    builder.add_edge("triage", "planner")
    builder.add_edge("planner", "policy_gate")
    builder.add_conditional_edges("policy_gate", route_after_policy, {"executor": "executor", END: END})
    builder.add_edge("executor", END)

    return builder.compile(checkpointer=MemorySaver(), interrupt_before=["executor"])
