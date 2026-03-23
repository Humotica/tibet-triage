"""
tibet-triage — Human-in-the-Loop as a discipline.

Airlock sandbox, isomorphic mirror, risk-gated triage levels
with TIBET provenance. Fork tokens for multi-actor continuation.
Flare rescue protocol for API failover. Not a rubber stamp.
"""

__version__ = "0.5.1"

from .models import (
    TriageLevel,
    TriageState,
    TriggerRule,
    TriggerResult,
    RiskScore,
    EvidenceBundle,
    SideEffect,
    AirlockResult,
    Approval,
)

from .upip import ForkToken
from .zip_bundle import TZACorruptError, extract_zip_bundle
from .ipoll import IPollClient
from .flare import (
    Flare,
    FlareResult,
    FlareConfig,
    FlareClient,
    FlareNode,
    FlareHandler,
    OllamaHandler,
    OpenAICompatibleHandler,
    flare_rescue,
    send_flare,
    FlareError,
    FlareTimeoutError,
    FlareRescueError,
)

__all__ = [
    "TriageLevel",
    "TriageState",
    "TriggerRule",
    "TriggerResult",
    "RiskScore",
    "EvidenceBundle",
    "SideEffect",
    "AirlockResult",
    "Approval",
    "ForkToken",
    "IPollClient",
    # Flare rescue protocol
    "Flare",
    "FlareResult",
    "FlareConfig",
    "FlareClient",
    "FlareNode",
    "FlareHandler",
    "OllamaHandler",
    "OpenAICompatibleHandler",
    "flare_rescue",
    "send_flare",
    "FlareError",
    "FlareTimeoutError",
    "FlareRescueError",
    # Zip bundle airlock
    "TZACorruptError",
    "extract_zip_bundle",
]
