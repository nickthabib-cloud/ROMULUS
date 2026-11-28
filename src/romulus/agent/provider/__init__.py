"""Model-provider port for the AI investigating agent: readiness, the adapter factory and call recording.

`agent_readiness` decides, without contacting the model, whether the agent can run: `not_configured`
(nothing to call; the hunt is deterministic only), `blocked` (the configuration is refused, for example a
remote endpoint without the egress switch), or `ready`. `build_provider` returns an adapter only when ready.
The anthropic adapter's SDK is an optional install, imported only when that provider is built.
"""
from __future__ import annotations

import importlib.util
import uuid
from collections.abc import Callable
from dataclasses import dataclass

from romulus.agent.provider.base import (
    PROVIDER_STATE,
    AgentNotReady,
    ChatProvider,
    ChatRequest,
    ChatResult,
    HistoryError,
    ProviderUnavailable,
    SecretGuardTripped,
    Tool,
    ToolCall,
    Usage,
    endpoint_url,
    redact_value,
)
from romulus.agent.provider.budget import (
    AgentBudget,
    AgentStopped,
    BudgetExhausted,
    BudgetLimits,
    charge_of,
    charge_parts,
    parts_of,
)
from romulus.agent.provider.egress import (
    EGRESS_SWITCH_VALUE,
    EgressDecision,
    EndpointError,
    Resolver,
    classify,
    system_resolver,
)
from romulus.agent.provider.fallbacks import refusal_fallback_on
from romulus.config import Settings, redact_text
from romulus.store.db import digest
from romulus.store.repo import SECRET_GUARD_ACTION, WEAK_SECRET_ACTION

# romulus is installed from its own application tree or wheel, never by name from a package index
ANTHROPIC_EXTRA_HINT = ("the anthropic provider needs its optional SDK: install romulus[anthropic] from the "
                        "application tree or wheel ROMULUS runs from (pip install -e '<app>[anthropic]' or "
                        "pip install '<romulus wheel>[anthropic]'; an offline bundle installs it unless given "
                        "--no-extras)")
ANTHROPIC_MODULES = ("anthropic", "httpx2")

__all__ = [
    "EGRESS_SWITCH_VALUE", "PROVIDER_STATE", "SECRET_GUARD_ACTION", "WEAK_SECRET_ACTION", "AgentBudget", "AgentNotReady", "AgentReadiness",
    "AgentStopped",
    "BudgetExhausted", "BudgetLimits", "ChatProvider", "ChatRequest", "ChatResult", "HistoryError",
    "ProviderUnavailable", "SecretGuardTripped", "Tool", "ToolCall", "Usage", "agent_readiness", "build_provider",
    "egress_banners", "record_call", "record_failure", "record_secret_guard",
]


@dataclass(frozen=True)
class AgentReadiness:
    state: str                         # not_configured | blocked | ready
    reason: str
    provider: str
    model: str
    decision: EgressDecision | None = None

    @property
    def ready(self) -> bool:
        return self.state == "ready"

    def message(self) -> str:
        if self.state == "not_configured":
            return f"agent not configured: {self.reason}"
        if self.state == "blocked":
            return f"agent blocked: {self.reason}"
        egress = self.decision.egress if self.decision else "unknown"
        return f"agent ready: {self.provider} {self.model} at {self.decision.host if self.decision else '?'} ({egress})"

    def provenance(self, s: Settings) -> dict:
        """What the hunt manifest records: never the key, never a URL path or query."""
        d = self.decision
        out = {"state": self.state, "reason": self.reason, "provider": self.provider, "model": self.model,
               "endpoint_host": d.host if d else None, "endpoint_scheme": d.scheme if d else None,
               "egress": d.egress if d else None, "egress_basis": d.basis if d else None,
               "egress_switch": s.model_egress or None,
               "budgets": {**BudgetLimits.from_settings(s).as_dict(),
                           "max_tool_calls_per_session": s.agent_max_tool_calls_per_session,
                           "max_source_queries": s.agent_max_source_queries,
                           "concurrency": s.agent_concurrency}}
        if self.provider == "anthropic":
            out["options"] = {"effort": s.agent_effort, "max_output_tokens": s.agent_max_output_tokens,
                              "thinking_tokens": s.agent_thinking_tokens,
                              "refusal_fallback": s.agent_refusal_fallback}
            if s.agent_refusal_fallback == "default" and not refusal_fallback_on(s):
                # asked for, but the model has no server-side fallback: none is requested or reserved
                out["options"]["refusal_fallback_served"] = False
        elif self.provider == "openai_responses":
            out["options"] = {"effort": s.agent_effort, "max_output_tokens": s.agent_max_output_tokens,
                              "thinking_tokens": s.agent_thinking_tokens}
        return out


def sdk_installed(*modules: str) -> bool:
    """Whether the optional SDK (by default anthropic and its HTTP library) can be imported, found without
    importing it."""
    for module in modules or ANTHROPIC_MODULES:
        try:
            if importlib.util.find_spec(module) is None:
                return False
        except (ImportError, ValueError):
            return False
    return True


def missing_prices(s: Settings) -> list[str]:
    """The prices a priced agent can be charged at that are not set above 0. A cost budget needs the input and
    output prices; a priced anthropic agent also needs the cache-read price (its prompt cache is always on) and,
    with the refusal fallback on, the fallback model's prices: without any one of them the cost is undercounted."""
    anthropic = s.agent_provider == "anthropic"
    fallback = refusal_fallback_on(s)
    fallback_prices = [("AGENT_PRICE_FALLBACK_INPUT_PER_MTOK", s.agent_price_fallback_input_per_mtok),
                       ("AGENT_PRICE_FALLBACK_OUTPUT_PER_MTOK", s.agent_price_fallback_output_per_mtok),
                       ("AGENT_PRICE_FALLBACK_CACHE_READ_PER_MTOK", s.agent_price_fallback_cache_read_per_mtok)]
    priced = bool(s.agent_max_cost_usd or s.agent_price_input_per_mtok or s.agent_price_output_per_mtok
                  or (anthropic and (s.agent_price_cache_read_per_mtok or any(v for _, v in fallback_prices))))
    needed = []
    if s.agent_max_cost_usd or (anthropic and priced):
        needed += [("AGENT_PRICE_INPUT_PER_MTOK", s.agent_price_input_per_mtok),
                   ("AGENT_PRICE_OUTPUT_PER_MTOK", s.agent_price_output_per_mtok)]
    if anthropic and priced:
        needed.append(("AGENT_PRICE_CACHE_READ_PER_MTOK", s.agent_price_cache_read_per_mtok))
        if fallback:
            needed += fallback_prices
    return [name for name, value in needed if not value]


def agent_readiness(s: Settings, resolver: Resolver = system_resolver) -> AgentReadiness:
    provider, model = s.agent_provider, s.agent_model.strip()
    url = endpoint_url(s)
    if not url:
        return AgentReadiness("not_configured", "AGENT_BASE_URL is empty", provider, model)
    if not model:
        return AgentReadiness("not_configured", "AGENT_MODEL is empty", provider, model)
    if provider == "anthropic" and not sdk_installed():
        return AgentReadiness("not_configured", ANTHROPIC_EXTRA_HINT, provider, model)
    try:
        decision = classify(url, s.model_local_hosts, s.model_egress, resolver)
    except EndpointError as exc:
        return AgentReadiness("blocked", str(exc), provider, model)
    if not decision.allowed:
        return AgentReadiness("blocked", decision.refusal, provider, model, decision)
    keyed = provider in ("openai_compatible", "openai_responses")
    if decision.egress == "remote" and keyed and not s.agent_api_key.get_secret_value():
        return AgentReadiness("not_configured", "AGENT_API_KEY is empty (a remote endpoint needs a key)",
                              provider, model, decision)
    if provider == "anthropic" and not s.agent_api_key.get_secret_value():
        return AgentReadiness("not_configured", "AGENT_API_KEY is empty (the anthropic provider needs a key)",
                              provider, model, decision)
    missing = missing_prices(s)
    if missing:
        lead = "AGENT_MAX_COST_USD is set but " if s.agent_max_cost_usd else "the agent is priced but "
        return AgentReadiness("blocked", f"{lead}{', '.join(missing)} {'is' if len(missing) == 1 else 'are'} not "
                                         "set above 0: every price a call can be charged at is needed, or the cost "
                                         "cannot be estimated without undercounting", provider, model, decision)
    return AgentReadiness("ready", "", provider, model, decision)


def build_provider(s: Settings, *, transport=None, resolver: Resolver = system_resolver,
                   sleep: Callable[[float], None] | None = None,
                   readiness: AgentReadiness | None = None) -> ChatProvider:
    """The ready adapter. `transport` replaces the HTTP transport (tests): an httpx transport for the
    openai_compatible, openai_responses and ollama adapters, an httpx2 transport (the SDK's HTTP library) for
    anthropic."""
    readiness = readiness or agent_readiness(s, resolver)
    if not readiness.ready:
        raise AgentNotReady(readiness.message())
    kwargs = {"transport": transport}
    if sleep is not None:
        kwargs["sleep"] = sleep
    if s.agent_provider == "anthropic":
        try:
            from romulus.agent.provider.claude_messages import ClaudeMessagesProvider
            return ClaudeMessagesProvider(s, readiness.decision, **kwargs)
        except ImportError:      # the SDK, or part of it, is missing or broken
            raise AgentNotReady(f"agent not configured: {ANTHROPIC_EXTRA_HINT}") from None
    if s.agent_provider == "ollama":
        from romulus.agent.provider.ollama import OllamaProvider as cls
    elif s.agent_provider == "openai_responses":
        from romulus.agent.provider.openai_responses import OpenAIResponsesProvider as cls
    else:
        from romulus.agent.provider.openai_compatible import OpenAICompatibleProvider as cls
    return cls(s, readiness.decision, **kwargs)


def record_call(repo, provider: ChatProvider, *, hunt_id: str, purpose: str, request: ChatRequest,
                result: ChatResult, limits: BudgetLimits, call_id: str | None = None, case_id: str | None = None,
                session_id: str | None = None, validation: dict | None = None,
                owner_token: str | None = None, settings: Settings | None = None) -> str:
    """Store one model call: prompt digest, provider and model (requested and reported), parameters, the raw
    response, finish reason, validation, usage and an estimated cost. Every configured secret's text is removed
    from what is stored, using `settings` (else the provider's own). A weak secret's text the reply held was
    replaced when it arrived (ChatResult.reply_redactions): its replacements are counted with the others, and each
    setting gets an audit row naming it, the call and the session (never a value)."""
    call_id = call_id or "mc-" + uuid.uuid4().hex[:20]
    charge = charge_of(result)
    described = provider.describe()
    options = {"tool_choice": request.tool_choice, "tools": [t.name for t in request.tools],
               "schema": request.schema_name if request.response_schema is not None else None,
               "max_output_tokens": request.max_output_tokens,
               # an adapter that never sends sampling parameters records none
               "temperature": request.temperature if provider.sends_sampling else None,
               "attempts": result.attempts, "usage_estimated": charge.estimated}
    if charge.cache_read or charge.cache_write:
        options.update(cache_read_tokens=charge.cache_read, cache_write_tokens=charge.cache_write)
    if not charge.estimated:
        # what the call counts against the token budget: its tokens weighted by price
        options["budget_tokens"] = limits.budget_tokens(charge)
    if charge.worst_case:
        options["usage_worst_case"] = True     # an attempt that broke off mid-reply, charged at its full allowance
    parsed = {"content": result.parsed, "tool_calls": [c.as_dict() for c in result.tool_calls]}
    if validation is None:
        validation = {"ok": result.ok, "errors": [result.error] if result.error else []}
    details, raw = dict(result.details), result.raw
    settings = settings if settings is not None else getattr(provider, "s", None)
    written: dict[str, int] = {}
    if isinstance(settings, Settings):
        # the model's own words, and anything quoting them (an error, a refusal, a provider's details), are stored
        # as the raw response is: with any configured secret's text removed and the replacements counted
        parsed = redact_value(parsed, settings, written)
        validation, details = redact_value(validation, settings), redact_value(details, settings)
        raw = redact_text(raw, settings)
    # a weak secret's text was replaced in the reply when it arrived: counted with the replacements made here
    for name, count in (result.reply_redactions or {}).items():
        written[name] = written.get(name, 0) + count
    if written:
        # replacements in the model's own answer, by setting (numbers only)
        options["output_redactions"] = dict(sorted(written.items()))
    if details:
        options["provider_details"] = details
    if result.redactions:
        # secret replacements in the text this call added, by setting: an analyst's sign that some telemetry was
        # hidden from the model (numbers only)
        options["redactions"] = dict(result.redactions)
    repo.save_model_call({
        "id": call_id, "hunt_id": hunt_id, "case_id": case_id, "session_id": session_id,
        "purpose": purpose, "model": provider.model,
        "options": options,
        "prompt_digest": digest({"messages": request.messages, "tools": [t.__dict__ for t in request.tools],
                                 "schema": request.response_schema}),
        "prompt_tokens_est": result.prompt_tokens_est,
        # what the call was charged: every attempt the provider billed for it, when it reports them
        "prompt_eval_count": None if charge.estimated else charge.prompt,
        "eval_count": None if charge.estimated else charge.completion,
        "duration_ms": result.duration_ms, "raw_response": raw,
        "parsed": parsed,
        "validation": validation,
        "status": result.status,
        "provider": described["provider"], "endpoint_host": described["endpoint_host"],
        "egress": described["egress"], "model_reported": result.model_reported or None,
        "finish_reason": result.finish_reason or None,
        "cost_usd_est": limits.charge_cost(charge) if limits.priced else None,
    }, owner_token=owner_token)
    for name, count in sorted((result.reply_redactions or {}).items()):
        repo.audit("system", WEAK_SECRET_ACTION, hunt_id, {
            "setting": name, "replacements": count, "model_call_id": call_id, "session_id": session_id,
            "purpose": purpose}, owner_token=owner_token)
    return call_id


def record_failure(repo, provider: ChatProvider, *, hunt_id: str, purpose: str, request: ChatRequest,
                   error: BaseException, limits: BudgetLimits, call_id: str | None = None,
                   session_id: str | None = None, owner_token: str | None = None) -> str:
    """Persist a provider outage and the attempts it billed even though no ChatResult was returned."""
    call_id = call_id or "mc-" + uuid.uuid4().hex[:20]
    charge = charge_parts(parts_of(getattr(error, "billed", None)))
    described = provider.describe()
    options = {"attempts": len(charge.parts), "usage_estimated": False,
               "billed_failure": type(error).__name__, "billed": [part.__dict__ for part in charge.parts],
               "budget_tokens": limits.budget_tokens(charge)}
    set_aside = getattr(error, "set_aside", None)
    if set_aside:
        # a reply set aside before the retry that did not happen: its switch, category, counts, reason and raw
        # response, with any configured secret's text removed as from every stored response
        settings = getattr(provider, "s", None)
        options["provider_details"] = {"fallback_set_aside": redact_value(set_aside, settings)
                                       if isinstance(settings, Settings) else set_aside}
    repo.save_model_call({
        "id": call_id, "hunt_id": hunt_id, "case_id": None, "session_id": session_id,
        "purpose": purpose, "model": provider.model,
        "options": options,
        "prompt_digest": digest({"messages": request.messages, "tools": [tool.__dict__ for tool in request.tools],
                                 "schema": request.response_schema}),
        "prompt_tokens_est": 0, "prompt_eval_count": charge.prompt, "eval_count": charge.completion,
        "duration_ms": max(0, int(getattr(error, "duration_ms", 0) or 0)), "raw_response": "", "parsed": None,
        "validation": {"ok": False, "errors": [type(error).__name__, str(error)[:600]]},
        "status": "error", "provider": described["provider"], "endpoint_host": described["endpoint_host"],
        "egress": described["egress"], "model_reported": None, "finish_reason": None,
        "cost_usd_est": limits.charge_cost(charge) if limits.priced else None,
    }, owner_token=owner_token)
    return call_id


def record_secret_guard(repo, *, hunt_id: str, purpose: str, session_id: str | None, error: SecretGuardTripped,
                        owner_token: str | None = None) -> None:
    """Audit a secret-guard trip: for each setting and part of the turn it was found in, the session, its purpose
    and the message index. Never the value and never an excerpt."""
    for setting, part in error.trips:
        repo.audit("system", SECRET_GUARD_ACTION, hunt_id, {
            "setting": setting, "part": part, "session_id": session_id, "purpose": purpose,
            "message_index": error.message_index}, owner_token=owner_token)


def egress_banners(configured: dict | None, usage: dict) -> list[str]:
    """Banners a hunt or report carries about remote model endpoints: one per remote host and model that
    actually received calls (from the stored call rows), else one for a configured remote endpoint."""
    options = (configured or {}).get("options") or {}
    fallback = options.get("refusal_fallback") == "default" and options.get("refusal_fallback_served") is not False
    also = (" A call the provider's safety classifier declined may have been answered by its refusal-fallback "
            "model on the same host." if fallback else "")
    banners = [f"Telemetry excerpts were sent to {r['endpoint_host']} ({r['model']}) by the AI agent "
               f"({r['calls']} model calls).{also}" for r in usage.get("remote_calls") or []]
    if not banners and configured and configured.get("egress") == "remote" and configured.get("requested"):
        banners.append(f"The AI agent was configured to use the remote endpoint {configured.get('endpoint_host')} "
                       f"({configured.get('model')}); no telemetry was sent to it in this hunt.")
    return banners
