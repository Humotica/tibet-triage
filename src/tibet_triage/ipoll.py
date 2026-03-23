"""
I-Poll Client — AI-to-AI fork token delivery.

Connects UPIP fork tokens to I-Poll (AI messaging protocol)
for direct task distribution and handoff between agents.

Usage:
    from tibet_triage.ipoll import IPollClient

    client = IPollClient()

    # Deliver a fork token to another agent
    client.deliver_fork(fork, to_agent="gemini")

    # Listen for incoming fork tokens
    for fork_msg in client.listen_forks(agent="root_idd"):
        resume_from_ipoll(fork_msg)

I-Poll poll types used:
    TASK  — Fork token delivery ("pick this up")
    ACK   — Fork resume confirmation ("I picked it up")
    PUSH  — Fork status update ("here's the result")
"""

from __future__ import annotations

import base64
import json
import time
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Optional
from urllib.parse import urljoin

from .upip import ForkToken, save_fork, load_fork

# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------

DEFAULT_IPOLL_URL = "http://localhost:8000/api/ipoll"
EXTERNAL_IPOLL_URL = "https://brein.jaspervandemeent.nl/api/ipoll"

FORK_POLL_TYPE = "TASK"
FORK_ACK_TYPE = "ACK"
FORK_METADATA_KEY = "upip_fork"  # Metadata flag to identify fork messages


# ---------------------------------------------------------------------------
# IPoll Client
# ---------------------------------------------------------------------------

@dataclass
class IPollDeliveryResult:
    """Result of delivering a fork token via I-Poll."""
    success: bool = False
    poll_id: str = ""
    delivery: str = ""  # "local", "forwarded", "failed"
    remote_node: str = ""
    error: str = ""
    raw_response: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "success": self.success,
            "poll_id": self.poll_id,
            "delivery": self.delivery,
            "remote_node": self.remote_node,
            "error": self.error,
        }


@dataclass
class IPollForkMessage:
    """A fork token received via I-Poll."""
    poll_id: str = ""
    from_agent: str = ""
    to_agent: str = ""
    fork_token: Optional[ForkToken] = None
    fork_json: dict = field(default_factory=dict)
    intent: str = ""
    created_at: str = ""
    metadata: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "poll_id": self.poll_id,
            "from_agent": self.from_agent,
            "to_agent": self.to_agent,
            "fork_id": self.fork_token.fork_id if self.fork_token else "",
            "intent": self.intent,
            "created_at": self.created_at,
        }


class IPollClient:
    """
    I-Poll client for fork token delivery and retrieval.

    Connects to the local I-Poll API (Brain API) or remote via AINS.
    """

    def __init__(
        self,
        base_url: str = DEFAULT_IPOLL_URL,
        from_agent: str = "root_idd",
        timeout: int = 10,
    ):
        self.base_url = base_url.rstrip("/")
        self.from_agent = from_agent
        self.timeout = timeout

    def _post(self, endpoint: str, data: dict) -> dict:
        """POST to I-Poll API."""
        import urllib.request
        import urllib.error

        url = f"{self.base_url}/{endpoint.lstrip('/')}"
        body = json.dumps(data).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            body = e.read().decode("utf-8", errors="replace")
            return {"error": f"HTTP {e.code}: {body}", "status_code": e.code}
        except urllib.error.URLError as e:
            return {"error": f"Connection failed: {e.reason}"}
        except Exception as e:
            return {"error": str(e)}

    def _get(self, endpoint: str, params: Optional[dict] = None) -> dict:
        """GET from I-Poll API."""
        import urllib.request
        import urllib.error
        import urllib.parse

        url = f"{self.base_url}/{endpoint.lstrip('/')}"
        if params:
            url += "?" + urllib.parse.urlencode(params)
        req = urllib.request.Request(url, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            body = e.read().decode("utf-8", errors="replace")
            return {"error": f"HTTP {e.code}: {body}", "status_code": e.code}
        except urllib.error.URLError as e:
            return {"error": f"Connection failed: {e.reason}"}
        except Exception as e:
            return {"error": str(e)}

    # ------------------------------------------------------------------
    # Deliver fork token
    # ------------------------------------------------------------------

    def deliver_fork(
        self,
        fork: ForkToken,
        to_agent: str = "",
    ) -> IPollDeliveryResult:
        """
        Deliver a fork token to another agent via I-Poll.

        The fork token is sent as a TASK message with the full fork JSON
        embedded in the content and metadata. The receiving agent can
        extract it and resume.

        Args:
            fork: The ForkToken to deliver
            to_agent: Target agent (overrides fork.actor_to if set)

        Returns:
            IPollDeliveryResult with delivery status
        """
        target = to_agent or fork.actor_to
        if not target:
            return IPollDeliveryResult(
                success=False,
                error="No target agent specified (set actor_to or to_agent)",
            )

        # Build the I-Poll message
        fork_dict = fork.to_dict()

        content = (
            f"UPIP FORK TOKEN — {fork.actor_handoff}\n\n"
            f"Fork ID: {fork.fork_id}\n"
            f"Type: {fork.fork_type}\n"
            f"Intent: {fork.intent_snapshot}\n"
            f"Continue at: {fork.continuation_point}\n"
            f"Memory hash: {fork.active_memory_hash}\n"
        )
        if fork.capability_required:
            content += f"Requirements: {json.dumps(fork.capability_required)}\n"
        content += (
            f"\nTo resume:\n"
            f"  tibet-triage upip-resume <fork.json> -- <command>\n\n"
            f"Fork hash: {fork.compute_hash()}"
        )

        metadata = {
            FORK_METADATA_KEY: True,
            "fork_id": fork.fork_id,
            "fork_hash": fork.compute_hash(),
            "fork_type": fork.fork_type,
            "continuation_point": fork.continuation_point,
            "actor_handoff": fork.actor_handoff,
            "fork_data": fork_dict,
        }

        result = self._post("push", {
            "from_agent": self.from_agent,
            "to_agent": target,
            "content": content,
            "poll_type": FORK_POLL_TYPE,
            "metadata": metadata,
        })

        if "error" in result:
            return IPollDeliveryResult(
                success=False,
                error=result["error"],
                delivery="failed",
                raw_response=result,
            )

        return IPollDeliveryResult(
            success=True,
            poll_id=result.get("id", ""),
            delivery=result.get("delivery", "local"),
            remote_node=result.get("remote_node", ""),
            raw_response=result,
        )

    def deliver_fork_with_file(
        self,
        fork: ForkToken,
        fork_file_path: str,
        to_agent: str = "",
    ) -> IPollDeliveryResult:
        """
        Deliver a fork token as both message AND file attachment.

        The .fork.json file is base64-encoded and sent via the file
        transfer endpoint for agents that need the full file.
        """
        # First deliver via normal message
        msg_result = self.deliver_fork(fork, to_agent=to_agent)

        # Then also send the .fork.json as a file
        target = to_agent or fork.actor_to
        if target and Path(fork_file_path).exists():
            file_data = Path(fork_file_path).read_bytes()
            b64 = base64.b64encode(file_data).decode("ascii")

            self._post("file/push", {
                "from_agent": self.from_agent,
                "to_agent": target,
                "filename": f"{fork.fork_id}.fork.json",
                "data_base64": b64,
                "description": f"UPIP Fork Token: {fork.intent_snapshot}",
                "poll_id": msg_result.poll_id,
            })

        return msg_result

    # ------------------------------------------------------------------
    # Send ACK after resuming
    # ------------------------------------------------------------------

    def ack_fork(
        self,
        fork: ForkToken,
        resume_hash: str = "",
        success: bool = True,
    ) -> dict:
        """
        Send acknowledgment after resuming a fork.

        Notifies the original actor that their fork was picked up
        and processed.
        """
        target = fork.actor_from
        if not target:
            return {"error": "No actor_from in fork token"}

        status = "RESUMED_OK" if success else "RESUMED_FAIL"

        content = (
            f"FORK {status} — {fork.fork_id}\n\n"
            f"Handoff: {fork.actor_handoff}\n"
            f"Resumed by: {self.from_agent}\n"
            f"Resume stack hash: {resume_hash}\n"
            f"Time: {datetime.utcnow().isoformat()}Z"
        )

        metadata = {
            FORK_METADATA_KEY: True,
            "fork_id": fork.fork_id,
            "fork_status": status,
            "resume_hash": resume_hash,
            "resumed_by": self.from_agent,
        }

        return self._post("push", {
            "from_agent": self.from_agent,
            "to_agent": target,
            "content": content,
            "poll_type": FORK_ACK_TYPE,
            "metadata": metadata,
        })

    # ------------------------------------------------------------------
    # Pull incoming fork tokens
    # ------------------------------------------------------------------

    def pull_forks(
        self,
        agent: str = "",
        mark_read: bool = False,
    ) -> list[IPollForkMessage]:
        """
        Pull pending fork token messages from I-Poll inbox.

        Filters messages to only return TASK messages that contain
        fork token metadata.

        Args:
            agent: Agent to pull for (default: self.from_agent)
            mark_read: Whether to mark messages as read

        Returns:
            List of IPollForkMessage objects
        """
        target = agent or self.from_agent

        result = self._get(f"pull/{target}", {
            "mark_read": str(mark_read).lower(),
        })

        if "error" in result:
            return []

        fork_messages = []
        for poll in result.get("polls", []):
            # Filter: only TASK messages with fork metadata
            meta = poll.get("metadata", {}) or {}
            if not meta.get(FORK_METADATA_KEY):
                continue
            if poll.get("type") != FORK_POLL_TYPE:
                continue

            fork_data = meta.get("fork_data", {})
            fork_token = None
            if fork_data:
                try:
                    fork_token = ForkToken.from_dict(fork_data)
                except Exception:
                    pass

            msg = IPollForkMessage(
                poll_id=poll.get("id", ""),
                from_agent=poll.get("from", ""),
                to_agent=poll.get("to", target),
                fork_token=fork_token,
                fork_json=fork_data,
                intent=meta.get("actor_handoff", ""),
                created_at=poll.get("created_at", ""),
                metadata=meta,
            )
            fork_messages.append(msg)

        return fork_messages

    # ------------------------------------------------------------------
    # Listen loop (poll-based)
    # ------------------------------------------------------------------

    def listen_forks(
        self,
        agent: str = "",
        interval: float = 5.0,
        max_iterations: int = 0,
    ):
        """
        Generator that polls I-Poll for incoming fork tokens.

        Yields IPollForkMessage objects as they arrive.
        Runs indefinitely unless max_iterations is set.

        Usage:
            for msg in client.listen_forks():
                print(f"Got fork: {msg.fork_token.fork_id}")
                # ... resume_upip(...)
        """
        target = agent or self.from_agent
        iterations = 0

        while True:
            forks = self.pull_forks(agent=target, mark_read=True)
            for msg in forks:
                yield msg

            iterations += 1
            if max_iterations and iterations >= max_iterations:
                break

            time.sleep(interval)

    # ------------------------------------------------------------------
    # Status / healthcheck
    # ------------------------------------------------------------------

    def status(self) -> dict:
        """Get I-Poll status."""
        return self._get("status")

    def resolve(self, agent: str) -> dict:
        """Resolve an agent's AINS domain."""
        return self._get(f"resolve/{agent}")
