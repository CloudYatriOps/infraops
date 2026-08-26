"""Stage C Part 2: provider-neutral AI gateway.

Nothing in this package hardcodes a credential value. A concrete
provider (e.g. `omniroute_provider.OmniRouteProvider`) reads its
configuration from env var NAMES only (`AI_PROVIDER`, `AI_BASE_URL`,
`AI_CREDENTIAL`) - see ARCHITECTURE.md §33 and docs/AI-GATEWAY.md.

`FakeAIProvider` is an explicit, honestly-named test double (same pattern
as `db/fake.py`) - it never pretends to call a real model.

Trust P1.1 authoritative-path decision (mapped every real caller of both
AI stacks before writing this): `providers.router.ModelRouter` is the
ONLY path real orchestrator task execution uses for AI generation
(`agents/code_agent.py`, `agents/ci_diagnose_agent.py`, both via
`ctx.router.generate()`) - this package's `AIGateway`/`OmniRouteProvider`
are used only by `cli.py`'s `aep providers` status/health reporting and
`demo.py`'s canned demo response, never by real task execution. They are
NOT merged into one class because they serve genuinely different
purposes (generation-with-fallback vs. provider health/routing-table
inspection) and neither stack's real callers overlap today - but both
now apply the same prompt-redaction discipline (see `AIGateway.complete`)
and neither ever silently swallows a routing/provider failure (both
raise or record an explicit, reasoned fallback). If this package ever
gains a real task-execution caller that hands it untrusted repository
content, it must first adopt `providers.base.render_safe_prompt`-
equivalent fencing (fenced blocks, not just redaction) - see that
function's docstring.
"""
from __future__ import annotations

from .gateway import AIGateway, RoutingDecision
from .provider import AIProvider, CompletionRequest, CompletionResponse, ModelInfo, ProviderHealth
from .fake_provider import FakeAIProvider

__all__ = [
    "AIGateway", "RoutingDecision",
    "AIProvider", "CompletionRequest", "CompletionResponse", "ModelInfo", "ProviderHealth",
    "FakeAIProvider",
]
