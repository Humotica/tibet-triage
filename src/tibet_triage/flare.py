"""
tibet-flare — API Rescue Protocol.

When your API fails, don't crash — flare.

A Flare is an SOS token: an agent in trouble broadcasts what it needs,
and the network (via I-Poll) routes the request to a node that can help.

The receiving node (FlareNode) processes the request using local compute
(Ollama, vLLM, any OpenAI-compatible endpoint) and returns the result
through I-Poll ACK.

Key design: explicit opt-in. Nothing flares unless you configure it.
No auto-flaring, no surprise traffic. You wrap a function with
@flare_rescue and specify exactly where the fallback goes.

Usage:
    from tibet_triage.flare import flare_rescue, FlareNode

    # Client side: wrap your API call
    @flare_rescue(target="hackaway_gpu", ipoll_url="https://brein.jaspervandemeent.nl/api/ipoll")
    def call_llm(prompt: str) -> str:
        return openai.chat.completions.create(
            model="gpt-4", messages=[{"role":"user","content":prompt}]
        ).choices[0].message.content

    # Server side: run a rescue node
    node = FlareNode(agent="hackaway_gpu", handler=OllamaHandler())
    node.run()

I-Poll message types:
    TASK  — Flare delivery ("I need help")
    ACK   — Flare result   ("Here's your answer")
"""

from __future__ import annotations

import functools
import hashlib
import json
import time
import traceback
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Optional
from pathlib import Path

from .upip import ForkToken
from .ipoll import (
    IPollClient,
    IPollDeliveryResult,
    IPollForkMessage,
    DEFAULT_IPOLL_URL,
    EXTERNAL_IPOLL_URL,
)


# --- Constants ---

FLARE_POLL_TYPE = "TASK"
FLARE_ACK_TYPE = "ACK"
FLARE_METADATA_KEY = "tibet_flare"

# Urgency levels
URGENCY_BLOCKING = "blocking"        # Function can't continue without result
URGENCY_DEGRADED = "degraded"        # Can continue with reduced quality
URGENCY_INFO = "info"                # Informational, no result needed


# --- Core Models ---

@dataclass
class Flare:
    """
    SOS token for an agent in trouble.

    A Flare captures:
    - What was attempted (the request)
    - Why it failed (the error)
    - What's needed to rescue it (capabilities, model, etc.)
    - Where the result should go (callback agent)
    - How urgent it is (blocking vs degraded)

    The flare is delivered via I-Poll as a TASK message.
    A FlareNode picks it up, processes it, and ACKs back.
    """
    # Identity
    flare_id: str = ""

    # What happened
    request_type: str = "inference"    # inference, embedding, tts, generic
    request_payload: dict = field(default_factory=dict)
    # e.g. {"prompt": "...", "model": "gpt-4", "temperature": 0.7}

    # What went wrong
    error_type: str = ""               # RateLimitError, TimeoutError, etc.
    error_message: str = ""
    error_status_code: int = 0         # HTTP status if applicable

    # What's needed
    needed_capabilities: list = field(default_factory=list)
    # e.g. ["inference", "gpu"] or ["embedding", "large-context"]
    preferred_model: str = ""          # Hint: what model to use as fallback
    max_tokens: int = 0                # Max tokens for inference

    # Routing
    from_agent: str = ""               # Who sent the flare
    target_agent: str = ""             # Specific target (or "" for broadcast)
    callback_agent: str = ""           # Where to send the result

    # Urgency
    urgency: str = URGENCY_BLOCKING

    # Context (from parent ForkToken if available)
    parent_fork_id: str = ""
    intent: str = ""                   # Why this request matters

    # Timing
    flared_at: str = ""
    timeout_seconds: int = 60          # How long to wait for rescue

    # Metadata
    metadata: dict = field(default_factory=dict)

    def __post_init__(self):
        if not self.flared_at:
            self.flared_at = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        if not self.flare_id:
            import uuid
            self.flare_id = f"flare-{uuid.uuid4().hex[:12]}"
        if not self.callback_agent:
            self.callback_agent = self.from_agent

    def compute_hash(self) -> str:
        """Hash over the flare for verification."""
        content = json.dumps({
            "flare_id": self.flare_id,
            "request_type": self.request_type,
            "request_payload": self.request_payload,
            "error_type": self.error_type,
            "from_agent": self.from_agent,
            "urgency": self.urgency,
            "flared_at": self.flared_at,
        }, sort_keys=True)
        return f"flare:{hashlib.sha256(content.encode()).hexdigest()}"

    def to_dict(self) -> dict:
        return {
            "flare_id": self.flare_id,
            "request_type": self.request_type,
            "request_payload": self.request_payload,
            "error_type": self.error_type,
            "error_message": self.error_message,
            "error_status_code": self.error_status_code,
            "needed_capabilities": self.needed_capabilities,
            "preferred_model": self.preferred_model,
            "max_tokens": self.max_tokens,
            "from_agent": self.from_agent,
            "target_agent": self.target_agent,
            "callback_agent": self.callback_agent,
            "urgency": self.urgency,
            "parent_fork_id": self.parent_fork_id,
            "intent": self.intent,
            "flared_at": self.flared_at,
            "timeout_seconds": self.timeout_seconds,
            "metadata": self.metadata,
            "flare_hash": self.compute_hash(),
        }

    @classmethod
    def from_dict(cls, data: dict) -> Flare:
        return cls(
            flare_id=data.get("flare_id", ""),
            request_type=data.get("request_type", "inference"),
            request_payload=data.get("request_payload", {}),
            error_type=data.get("error_type", ""),
            error_message=data.get("error_message", ""),
            error_status_code=data.get("error_status_code", 0),
            needed_capabilities=data.get("needed_capabilities", []),
            preferred_model=data.get("preferred_model", ""),
            max_tokens=data.get("max_tokens", 0),
            from_agent=data.get("from_agent", ""),
            target_agent=data.get("target_agent", ""),
            callback_agent=data.get("callback_agent", ""),
            urgency=data.get("urgency", URGENCY_BLOCKING),
            parent_fork_id=data.get("parent_fork_id", ""),
            intent=data.get("intent", ""),
            flared_at=data.get("flared_at", ""),
            timeout_seconds=data.get("timeout_seconds", 60),
            metadata=data.get("metadata", {}),
        )


@dataclass
class FlareResult:
    """Result returned by a FlareNode after processing a flare."""
    flare_id: str = ""
    success: bool = False
    result: Any = None                 # The actual response data
    model_used: str = ""               # Which model processed it
    node_agent: str = ""               # Which node handled it
    processing_time_ms: int = 0
    error: str = ""
    metadata: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "flare_id": self.flare_id,
            "success": self.success,
            "result": self.result,
            "model_used": self.model_used,
            "node_agent": self.node_agent,
            "processing_time_ms": self.processing_time_ms,
            "error": self.error,
            "metadata": self.metadata,
        }

    @classmethod
    def from_dict(cls, data: dict) -> FlareResult:
        return cls(
            flare_id=data.get("flare_id", ""),
            success=data.get("success", False),
            result=data.get("result"),
            model_used=data.get("model_used", ""),
            node_agent=data.get("node_agent", ""),
            processing_time_ms=data.get("processing_time_ms", 0),
            error=data.get("error", ""),
            metadata=data.get("metadata", {}),
        )


@dataclass
class FlareConfig:
    """
    Configuration for a flare rescue point.

    Explicit opt-in: you must create a config before anything flares.
    """
    # Target: where to send the flare
    target_agent: str = ""             # "hackaway_gpu", "jasper_p520", etc.

    # Identity: who you are
    from_agent: str = ""

    # I-Poll connection
    ipoll_url: str = DEFAULT_IPOLL_URL

    # What to rescue
    request_type: str = "inference"
    preferred_model: str = ""          # Fallback model preference
    max_tokens: int = 4096

    # Behavior
    urgency: str = URGENCY_BLOCKING
    timeout_seconds: int = 60          # How long to wait for rescue result
    poll_interval: float = 1.0         # How often to check for ACK
    catch_exceptions: tuple = (Exception,)  # Which exceptions trigger a flare

    # Optional: intent context
    intent: str = ""


# --- Flare Client (Send Side) ---

class FlareClient:
    """
    Sends flares via I-Poll and waits for rescue results.

    This is used internally by @flare_rescue but can also be used
    directly for more control.
    """

    def __init__(self, config: FlareConfig):
        self.config = config
        self._ipoll = IPollClient(
            base_url=config.ipoll_url,
            from_agent=config.from_agent,
        )

    def send_flare(self, flare: Flare) -> IPollDeliveryResult:
        """Send a flare via I-Poll as a TASK message."""
        target = flare.target_agent or self.config.target_agent
        if not target:
            return IPollDeliveryResult(
                success=False,
                error="No target agent for flare",
            )

        flare_dict = flare.to_dict()

        content = (
            f"TIBET FLARE — {flare.urgency.upper()}\n\n"
            f"Flare ID: {flare.flare_id}\n"
            f"From: {flare.from_agent}\n"
            f"Error: {flare.error_type}: {flare.error_message}\n"
            f"Request: {flare.request_type}\n"
            f"Preferred model: {flare.preferred_model or 'any'}\n"
        )
        if flare.intent:
            content += f"Intent: {flare.intent}\n"
        content += (
            f"\nFlare hash: {flare.compute_hash()}\n"
            f"Timeout: {flare.timeout_seconds}s"
        )

        metadata = {
            FLARE_METADATA_KEY: True,
            "flare_id": flare.flare_id,
            "flare_hash": flare.compute_hash(),
            "request_type": flare.request_type,
            "urgency": flare.urgency,
            "flare_data": flare_dict,
        }

        result = self._ipoll._post("push", {
            "from_agent": self.config.from_agent or flare.from_agent,
            "to_agent": target,
            "content": content,
            "poll_type": FLARE_POLL_TYPE,
            "metadata": metadata,
        })

        if "error" in result:
            return IPollDeliveryResult(
                success=False,
                error=result["error"],
                delivery="failed",
            )

        return IPollDeliveryResult(
            success=True,
            poll_id=result.get("id", ""),
            delivery=result.get("delivery", "local"),
            remote_node=result.get("remote_node", ""),
        )

    def wait_for_result(
        self,
        flare: Flare,
        timeout: Optional[int] = None,
        poll_interval: Optional[float] = None,
    ) -> Optional[FlareResult]:
        """
        Poll I-Poll inbox for the ACK containing the rescue result.

        Returns FlareResult if received within timeout, None otherwise.
        """
        timeout = timeout or self.config.timeout_seconds
        interval = poll_interval or self.config.poll_interval
        deadline = time.time() + timeout

        while time.time() < deadline:
            result = self._ipoll._get(
                f"pull/{self.config.from_agent}",
                {"mark_read": "true"},
            )

            for poll in result.get("polls", []):
                meta = poll.get("metadata", {}) or {}
                if not meta.get(FLARE_METADATA_KEY):
                    continue
                if meta.get("flare_id") != flare.flare_id:
                    continue
                if poll.get("type") != FLARE_ACK_TYPE:
                    continue

                # Found our result
                result_data = meta.get("flare_result", {})
                if result_data:
                    return FlareResult.from_dict(result_data)

            time.sleep(interval)

        return None

    def send_and_wait(self, flare: Flare) -> Optional[FlareResult]:
        """Send a flare and block until rescue result arrives."""
        delivery = self.send_flare(flare)
        if not delivery.success:
            return FlareResult(
                flare_id=flare.flare_id,
                success=False,
                error=f"Delivery failed: {delivery.error}",
            )
        return self.wait_for_result(flare)


# --- The Decorator ---

def flare_rescue(
    target: str,
    from_agent: str = "flare_client",
    ipoll_url: str = DEFAULT_IPOLL_URL,
    request_type: str = "inference",
    preferred_model: str = "",
    max_tokens: int = 4096,
    urgency: str = URGENCY_BLOCKING,
    timeout: int = 60,
    catch: tuple = (Exception,),
    intent: str = "",
    extract_prompt: Optional[Callable] = None,
    return_raw: bool = False,
):
    """
    Decorator that wraps a function with automatic flare rescue.

    When the decorated function raises an exception matching `catch`,
    a Flare is sent to `target` via I-Poll. The decorator blocks until
    a rescue result arrives (or timeout).

    Args:
        target: Agent to send flare to (e.g. "hackaway_gpu")
        from_agent: Your agent identity
        ipoll_url: I-Poll endpoint URL
        request_type: Type of request ("inference", "embedding", etc.)
        preferred_model: Hint for the rescue node
        max_tokens: Max tokens for inference
        urgency: "blocking", "degraded", or "info"
        timeout: Seconds to wait for rescue
        catch: Tuple of exception types to catch
        intent: Why this function matters
        extract_prompt: Callable(args, kwargs) -> str to extract prompt
            from the function arguments. If not set, tries common patterns.
        return_raw: If True, return the full FlareResult instead of .result

    Usage:
        @flare_rescue(target="hackaway_gpu")
        def call_openai(prompt: str) -> str:
            return openai.chat(...)

        # If OpenAI fails, the prompt is sent to hackaway_gpu via I-Poll
        # and the result from the rescue node is returned transparently.
    """
    config = FlareConfig(
        target_agent=target,
        from_agent=from_agent,
        ipoll_url=ipoll_url,
        request_type=request_type,
        preferred_model=preferred_model,
        max_tokens=max_tokens,
        urgency=urgency,
        timeout_seconds=timeout,
        catch_exceptions=catch,
        intent=intent,
    )

    def decorator(func: Callable) -> Callable:
        @functools.wraps(func)
        def wrapper(*args, **kwargs):
            try:
                return func(*args, **kwargs)
            except config.catch_exceptions as exc:
                # Extract prompt from arguments
                prompt = _extract_prompt(args, kwargs, extract_prompt)

                # Build the flare
                flare = Flare(
                    request_type=config.request_type,
                    request_payload={
                        "prompt": prompt,
                        "model": config.preferred_model,
                        "max_tokens": config.max_tokens,
                        "original_function": func.__name__,
                        "original_args_repr": repr(args)[:500],
                        "original_kwargs_keys": list(kwargs.keys()),
                    },
                    error_type=type(exc).__name__,
                    error_message=str(exc)[:1000],
                    error_status_code=getattr(exc, "status_code", 0),
                    needed_capabilities=[config.request_type],
                    preferred_model=config.preferred_model,
                    max_tokens=config.max_tokens,
                    from_agent=config.from_agent,
                    target_agent=config.target_agent,
                    urgency=config.urgency,
                    intent=config.intent or f"Rescue {func.__name__}",
                    timeout_seconds=config.timeout_seconds,
                    metadata={
                        "original_error_traceback": traceback.format_exc()[:2000],
                        "function_module": getattr(func, "__module__", ""),
                    },
                )

                # Send and wait
                client = FlareClient(config)
                result = client.send_and_wait(flare)

                if result is None:
                    # Timeout — no rescue arrived, re-raise original
                    raise FlareTimeoutError(
                        f"Flare {flare.flare_id} timed out after "
                        f"{config.timeout_seconds}s — no rescue node responded"
                    ) from exc

                if not result.success:
                    raise FlareRescueError(
                        f"Flare {flare.flare_id} rescue failed: {result.error}"
                    ) from exc

                if return_raw:
                    return result
                return result.result

        # Expose config for introspection/testing
        wrapper._flare_config = config
        wrapper._original = func
        return wrapper

    return decorator


def _extract_prompt(
    args: tuple,
    kwargs: dict,
    custom_extractor: Optional[Callable] = None,
) -> str:
    """
    Try to extract the prompt/input from function arguments.

    Checks (in order):
    1. Custom extractor function if provided
    2. kwargs: 'prompt', 'messages', 'input', 'text', 'query'
    3. First string arg
    """
    if custom_extractor:
        try:
            return custom_extractor(args, kwargs)
        except Exception:
            pass

    # Check common kwargs
    for key in ("prompt", "input", "text", "query"):
        if key in kwargs and isinstance(kwargs[key], str):
            return kwargs[key]

    # Check messages format (OpenAI-style)
    if "messages" in kwargs:
        messages = kwargs["messages"]
        if isinstance(messages, list) and messages:
            last = messages[-1]
            if isinstance(last, dict) and "content" in last:
                return str(last["content"])

    # First string arg
    for arg in args:
        if isinstance(arg, str) and len(arg) > 5:
            return arg

    return ""


# --- Flare Node (Receive Side) ---

class FlareHandler:
    """
    Base class for flare request handlers.

    Subclass this and implement handle() to process rescue requests.
    """

    def can_handle(self, flare: Flare) -> bool:
        """Return True if this handler can process the given flare."""
        return True

    def handle(self, flare: Flare) -> FlareResult:
        """Process the flare and return a result."""
        raise NotImplementedError("Subclass must implement handle()")


class OllamaHandler(FlareHandler):
    """
    Handles inference flares using a local Ollama instance.

    This is the default handler for FlareNode — routes inference
    requests to Ollama's /api/generate endpoint.
    """

    def __init__(
        self,
        base_url: str = "http://localhost:11434",
        default_model: str = "qwen2.5:7b",
        timeout: int = 120,
    ):
        self.base_url = base_url.rstrip("/")
        self.default_model = default_model
        self.timeout = timeout

    def can_handle(self, flare: Flare) -> bool:
        return flare.request_type in ("inference", "generic")

    def handle(self, flare: Flare) -> FlareResult:
        """Send the prompt to Ollama and return the response."""
        import urllib.request
        import urllib.error

        prompt = flare.request_payload.get("prompt", "")
        if not prompt:
            return FlareResult(
                flare_id=flare.flare_id,
                success=False,
                error="No prompt in flare payload",
                node_agent="ollama",
            )

        model = flare.preferred_model or self.default_model

        start = time.time()
        try:
            req_data = json.dumps({
                "model": model,
                "prompt": prompt,
                "stream": False,
                "options": {
                    "num_predict": flare.max_tokens or 4096,
                },
            }).encode("utf-8")

            req = urllib.request.Request(
                f"{self.base_url}/api/generate",
                data=req_data,
                headers={"Content-Type": "application/json"},
                method="POST",
            )

            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                body = json.loads(resp.read().decode("utf-8"))

            elapsed_ms = int((time.time() - start) * 1000)

            return FlareResult(
                flare_id=flare.flare_id,
                success=True,
                result=body.get("response", ""),
                model_used=model,
                node_agent="ollama",
                processing_time_ms=elapsed_ms,
                metadata={
                    "ollama_model": model,
                    "total_duration": body.get("total_duration", 0),
                    "eval_count": body.get("eval_count", 0),
                },
            )
        except urllib.error.URLError as exc:
            elapsed_ms = int((time.time() - start) * 1000)
            return FlareResult(
                flare_id=flare.flare_id,
                success=False,
                error=f"Ollama request failed: {exc}",
                model_used=model,
                node_agent="ollama",
                processing_time_ms=elapsed_ms,
            )
        except Exception as exc:
            elapsed_ms = int((time.time() - start) * 1000)
            return FlareResult(
                flare_id=flare.flare_id,
                success=False,
                error=f"Unexpected error: {type(exc).__name__}: {exc}",
                model_used=model,
                node_agent="ollama",
                processing_time_ms=elapsed_ms,
            )


class OpenAICompatibleHandler(FlareHandler):
    """
    Handles inference flares using any OpenAI-compatible API.

    Works with: vLLM, LM Studio, LocalAI, text-generation-webui,
    or any endpoint that implements /v1/chat/completions.
    """

    def __init__(
        self,
        base_url: str = "http://localhost:8080/v1",
        api_key: str = "",
        default_model: str = "default",
        timeout: int = 120,
    ):
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.default_model = default_model
        self.timeout = timeout

    def can_handle(self, flare: Flare) -> bool:
        return flare.request_type in ("inference", "generic")

    def handle(self, flare: Flare) -> FlareResult:
        """Send as chat completion request."""
        import urllib.request
        import urllib.error

        prompt = flare.request_payload.get("prompt", "")
        if not prompt:
            return FlareResult(
                flare_id=flare.flare_id,
                success=False,
                error="No prompt in flare payload",
            )

        model = flare.preferred_model or self.default_model

        start = time.time()
        try:
            req_data = json.dumps({
                "model": model,
                "messages": [{"role": "user", "content": prompt}],
                "max_tokens": flare.max_tokens or 4096,
            }).encode("utf-8")

            headers = {"Content-Type": "application/json"}
            if self.api_key:
                headers["Authorization"] = f"Bearer {self.api_key}"

            req = urllib.request.Request(
                f"{self.base_url}/chat/completions",
                data=req_data,
                headers=headers,
                method="POST",
            )

            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                body = json.loads(resp.read().decode("utf-8"))

            elapsed_ms = int((time.time() - start) * 1000)
            choices = body.get("choices", [])
            content = ""
            if choices:
                content = choices[0].get("message", {}).get("content", "")

            return FlareResult(
                flare_id=flare.flare_id,
                success=True,
                result=content,
                model_used=model,
                node_agent="openai-compatible",
                processing_time_ms=elapsed_ms,
                metadata={
                    "usage": body.get("usage", {}),
                },
            )
        except Exception as exc:
            elapsed_ms = int((time.time() - start) * 1000)
            return FlareResult(
                flare_id=flare.flare_id,
                success=False,
                error=f"{type(exc).__name__}: {exc}",
                model_used=model,
                node_agent="openai-compatible",
                processing_time_ms=elapsed_ms,
            )


class FlareNode:
    """
    Rescue node that listens for flares and processes them.

    A FlareNode:
    1. Polls I-Poll for incoming TASK messages with tibet_flare metadata
    2. Matches them against registered handlers
    3. Processes the request
    4. ACKs back with the result

    Usage:
        node = FlareNode(
            agent="hackaway_gpu",
            handler=OllamaHandler(default_model="qwen2.5:7b"),
        )
        node.run()  # Blocks, listens forever

        # Or process one at a time:
        for flare, result in node.listen():
            print(f"Rescued {flare.flare_id}: {result.success}")
    """

    def __init__(
        self,
        agent: str,
        handler: Optional[FlareHandler] = None,
        handlers: Optional[list[FlareHandler]] = None,
        ipoll_url: str = DEFAULT_IPOLL_URL,
        poll_interval: float = 2.0,
    ):
        self.agent = agent
        self.handlers: list[FlareHandler] = []
        if handler:
            self.handlers.append(handler)
        if handlers:
            self.handlers.extend(handlers)
        if not self.handlers:
            # Default: Ollama handler
            self.handlers.append(OllamaHandler())

        self.ipoll_url = ipoll_url
        self.poll_interval = poll_interval
        self._ipoll = IPollClient(
            base_url=ipoll_url,
            from_agent=agent,
        )
        self._running = False
        self._stats = {
            "flares_received": 0,
            "flares_rescued": 0,
            "flares_failed": 0,
            "total_processing_ms": 0,
        }

    def _find_handler(self, flare: Flare) -> Optional[FlareHandler]:
        """Find the first handler that can process this flare."""
        for h in self.handlers:
            if h.can_handle(flare):
                return h
        return None

    def _pull_flares(self) -> list[Flare]:
        """Pull pending flares from I-Poll inbox."""
        result = self._ipoll._get(
            f"pull/{self.agent}",
            {"mark_read": "true"},
        )

        flares = []
        for poll in result.get("polls", []):
            meta = poll.get("metadata", {}) or {}
            if not meta.get(FLARE_METADATA_KEY):
                continue
            if poll.get("type") != FLARE_POLL_TYPE:
                continue

            flare_data = meta.get("flare_data", {})
            if flare_data:
                try:
                    flares.append(Flare.from_dict(flare_data))
                except Exception:
                    pass

        return flares

    def _ack_result(self, flare: Flare, result: FlareResult) -> dict:
        """Send the rescue result back via I-Poll ACK."""
        target = flare.callback_agent or flare.from_agent
        if not target:
            return {"error": "No callback agent in flare"}

        status = "RESCUED" if result.success else "RESCUE_FAILED"
        content = (
            f"FLARE {status} — {flare.flare_id}\n\n"
            f"Rescued by: {self.agent}\n"
            f"Model: {result.model_used}\n"
            f"Time: {result.processing_time_ms}ms\n"
        )
        if result.error:
            content += f"Error: {result.error}\n"

        metadata = {
            FLARE_METADATA_KEY: True,
            "flare_id": flare.flare_id,
            "flare_status": status,
            "flare_result": result.to_dict(),
            "rescued_by": self.agent,
        }

        return self._ipoll._post("push", {
            "from_agent": self.agent,
            "to_agent": target,
            "content": content,
            "poll_type": FLARE_ACK_TYPE,
            "metadata": metadata,
        })

    def process_flare(self, flare: Flare) -> FlareResult:
        """Process a single flare: find handler, execute, return result."""
        self._stats["flares_received"] += 1

        handler = self._find_handler(flare)
        if not handler:
            result = FlareResult(
                flare_id=flare.flare_id,
                success=False,
                error=f"No handler for request_type={flare.request_type}",
                node_agent=self.agent,
            )
            self._stats["flares_failed"] += 1
            return result

        result = handler.handle(flare)
        result.node_agent = self.agent

        if result.success:
            self._stats["flares_rescued"] += 1
        else:
            self._stats["flares_failed"] += 1
        self._stats["total_processing_ms"] += result.processing_time_ms

        return result

    def listen(self, max_iterations: int = 0):
        """
        Generator that yields (flare, result) tuples.

        Polls I-Poll, processes flares, ACKs back, yields results.
        """
        iterations = 0
        while True:
            flares = self._pull_flares()
            for flare in flares:
                result = self.process_flare(flare)
                self._ack_result(flare, result)
                yield flare, result

            iterations += 1
            if max_iterations and iterations >= max_iterations:
                break

            time.sleep(self.poll_interval)

    def run(self, max_iterations: int = 0):
        """
        Run the node — blocks and processes flares forever.

        Use max_iterations > 0 for testing.
        """
        self._running = True
        try:
            for flare, result in self.listen(max_iterations=max_iterations):
                status = "RESCUED" if result.success else "FAILED"
                # Logging via print — callers can override by subclassing
                _log(
                    f"[FlareNode:{self.agent}] {status} "
                    f"{flare.flare_id} from {flare.from_agent} "
                    f"({result.processing_time_ms}ms)"
                )
        finally:
            self._running = False

    @property
    def stats(self) -> dict:
        """Node statistics."""
        return dict(self._stats)


# --- Exceptions ---

class FlareError(Exception):
    """Base exception for flare operations."""
    pass


class FlareTimeoutError(FlareError):
    """Raised when no rescue node responds within timeout."""
    pass


class FlareRescueError(FlareError):
    """Raised when the rescue node reports failure."""
    pass


# --- Utility ---

def _log(msg: str):
    """Simple log output. Override for custom logging."""
    ts = datetime.utcnow().strftime("%H:%M:%S")
    print(f"[{ts}] {msg}")


def send_flare(
    prompt: str,
    target: str,
    from_agent: str = "flare_client",
    ipoll_url: str = DEFAULT_IPOLL_URL,
    model: str = "",
    timeout: int = 60,
    wait: bool = True,
) -> Optional[FlareResult]:
    """
    Convenience function: send a single flare and optionally wait.

    Usage:
        result = send_flare(
            prompt="Summarize this document...",
            target="hackaway_gpu",
        )
        print(result.result)
    """
    flare = Flare(
        request_type="inference",
        request_payload={"prompt": prompt, "max_tokens": 4096},
        from_agent=from_agent,
        target_agent=target,
        preferred_model=model,
        urgency=URGENCY_BLOCKING,
        timeout_seconds=timeout,
    )

    config = FlareConfig(
        target_agent=target,
        from_agent=from_agent,
        ipoll_url=ipoll_url,
        timeout_seconds=timeout,
    )

    client = FlareClient(config)

    if wait:
        return client.send_and_wait(flare)
    else:
        client.send_flare(flare)
        return None
