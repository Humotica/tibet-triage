"""Tests for I-Poll fork token delivery integration."""

import json
import base64
from pathlib import Path
from unittest.mock import patch, MagicMock

import pytest

from tibet_triage.ipoll import (
    IPollClient,
    IPollDeliveryResult,
    IPollForkMessage,
    FORK_METADATA_KEY,
    FORK_POLL_TYPE,
    FORK_ACK_TYPE,
)
from tibet_triage.upip import (
    ForkToken,
    UPIPStack,
    StateCapture,
    DepsCapture,
    ProcessDef,
    ResultCapture,
    fork_upip,
    save_fork,
    load_fork,
    save_upip,
)


# ── Helpers ──


def _make_fork(**kwargs) -> ForkToken:
    """Create a test fork token."""
    defaults = {
        "intent_snapshot": "Test I-Poll delivery",
        "actor_from": "root_idd",
        "actor_to": "gemini",
        "actor_handoff": "root_idd -> gemini",
        "fork_type": "script",
    }
    defaults.update(kwargs)
    return ForkToken(**defaults)


def _make_bundle(tmp_path) -> str:
    """Create a minimal UPIP bundle for testing."""
    stack = UPIPStack(
        title="IPoll Test Bundle",
        created_by="test-actor",
        state=StateCapture(state_type="empty", state_hash="empty:0"),
        deps=DepsCapture(python_version="3.13.0", deps_hash="deps:sha256:test"),
        process=ProcessDef(
            command=["echo", "hello"],
            intent="Test intent",
            actor="test-actor",
        ),
        result=ResultCapture(
            success=True,
            exit_code=0,
            result_hash="sha256:result_test",
        ),
    )
    stack.compute_hash()
    path = str(tmp_path / "test.upip.json")
    save_upip(stack, path)
    return path


def _mock_ipoll_response(**overrides):
    """Create a mock I-Poll push response."""
    resp = {
        "id": "poll-abc123",
        "status": "delivered",
        "delivery": "local",
        "rate_limit_remaining": 99,
        "sender_tier": "core",
    }
    resp.update(overrides)
    return resp


# ── IPollClient ──


class TestIPollClient:
    def test_create_default(self):
        client = IPollClient()
        assert client.base_url == "http://localhost:8000/api/ipoll"
        assert client.from_agent == "root_idd"

    def test_create_custom(self):
        client = IPollClient(
            base_url="https://brein.jaspervandemeent.nl/api/ipoll",
            from_agent="gemini",
            timeout=30,
        )
        assert "brein" in client.base_url
        assert client.from_agent == "gemini"
        assert client.timeout == 30


# ── deliver_fork ──


class TestDeliverFork:
    def test_deliver_requires_target(self):
        client = IPollClient()
        fork = _make_fork(actor_to="")
        result = client.deliver_fork(fork, to_agent="")
        assert not result.success
        assert "No target agent" in result.error

    @patch.object(IPollClient, "_post")
    def test_deliver_success(self, mock_post):
        mock_post.return_value = _mock_ipoll_response()

        client = IPollClient(from_agent="root_idd")
        fork = _make_fork()
        result = client.deliver_fork(fork)

        assert result.success
        assert result.poll_id == "poll-abc123"
        assert result.delivery == "local"

        # Verify the POST was called correctly
        mock_post.assert_called_once()
        call_args = mock_post.call_args[0]
        assert call_args[0] == "push"

        post_data = mock_post.call_args[0][1]
        assert post_data["from_agent"] == "root_idd"
        assert post_data["to_agent"] == "gemini"
        assert post_data["poll_type"] == FORK_POLL_TYPE
        assert post_data["metadata"][FORK_METADATA_KEY] is True
        assert post_data["metadata"]["fork_id"] == fork.fork_id
        assert "fork_data" in post_data["metadata"]

    @patch.object(IPollClient, "_post")
    def test_deliver_override_target(self, mock_post):
        mock_post.return_value = _mock_ipoll_response()

        client = IPollClient()
        fork = _make_fork(actor_to="gemini")
        result = client.deliver_fork(fork, to_agent="codex")

        assert result.success
        post_data = mock_post.call_args[0][1]
        assert post_data["to_agent"] == "codex"

    @patch.object(IPollClient, "_post")
    def test_deliver_failure(self, mock_post):
        mock_post.return_value = {"error": "HTTP 403: Agent not approved"}

        client = IPollClient()
        fork = _make_fork()
        result = client.deliver_fork(fork)

        assert not result.success
        assert "403" in result.error
        assert result.delivery == "failed"

    @patch.object(IPollClient, "_post")
    def test_deliver_forwarded(self, mock_post):
        mock_post.return_value = _mock_ipoll_response(
            delivery="forwarded",
            remote_node="brein.jaspervandemeent.nl",
        )

        client = IPollClient()
        fork = _make_fork()
        result = client.deliver_fork(fork)

        assert result.success
        assert result.delivery == "forwarded"
        assert result.remote_node == "brein.jaspervandemeent.nl"

    @patch.object(IPollClient, "_post")
    def test_deliver_content_contains_fork_info(self, mock_post):
        mock_post.return_value = _mock_ipoll_response()

        client = IPollClient()
        fork = _make_fork(intent_snapshot="Analyze security logs")
        client.deliver_fork(fork)

        post_data = mock_post.call_args[0][1]
        content = post_data["content"]
        assert "UPIP FORK TOKEN" in content
        assert "Analyze security logs" in content
        assert fork.fork_id in content


# ── deliver_fork_with_file ──


class TestDeliverForkWithFile:
    @patch.object(IPollClient, "_post")
    def test_sends_both_message_and_file(self, mock_post, tmp_path):
        mock_post.return_value = _mock_ipoll_response()

        client = IPollClient()
        fork = _make_fork()

        # Save fork to a file
        fork_path = str(tmp_path / "test.fork.json")
        save_fork(fork, fork_path)

        result = client.deliver_fork_with_file(fork, fork_path)

        assert result.success
        # Should have been called twice: push + file/push
        assert mock_post.call_count == 2

        # First call: message
        first_call = mock_post.call_args_list[0][0]
        assert first_call[0] == "push"

        # Second call: file
        second_call = mock_post.call_args_list[1][0]
        assert second_call[0] == "file/push"
        file_data = second_call[1]
        assert file_data["filename"].endswith(".fork.json")
        assert file_data["data_base64"]  # Non-empty base64

        # Verify the base64 is valid
        decoded = base64.b64decode(file_data["data_base64"])
        fork_json = json.loads(decoded)
        assert fork_json["fork"]["fork_id"] == fork.fork_id


# ── ack_fork ──


class TestAckFork:
    @patch.object(IPollClient, "_post")
    def test_ack_success(self, mock_post):
        mock_post.return_value = _mock_ipoll_response()

        client = IPollClient(from_agent="gemini")
        fork = _make_fork(actor_from="root_idd")
        result = client.ack_fork(fork, resume_hash="upip:abc123", success=True)

        post_data = mock_post.call_args[0][1]
        assert post_data["to_agent"] == "root_idd"
        assert post_data["poll_type"] == FORK_ACK_TYPE
        assert "RESUMED_OK" in post_data["content"]
        assert post_data["metadata"]["fork_id"] == fork.fork_id

    @patch.object(IPollClient, "_post")
    def test_ack_failure(self, mock_post):
        mock_post.return_value = _mock_ipoll_response()

        client = IPollClient(from_agent="gemini")
        fork = _make_fork(actor_from="root_idd")
        client.ack_fork(fork, success=False)

        post_data = mock_post.call_args[0][1]
        assert "RESUMED_FAIL" in post_data["content"]

    def test_ack_no_actor_from(self):
        client = IPollClient()
        fork = _make_fork(actor_from="")
        result = client.ack_fork(fork)
        assert "error" in result


# ── pull_forks ──


class TestPullForks:
    @patch.object(IPollClient, "_get")
    def test_pull_filters_fork_messages(self, mock_get):
        mock_get.return_value = {
            "agent": "root_idd",
            "count": 3,
            "polls": [
                {
                    "id": "poll-1",
                    "from": "gemini",
                    "type": FORK_POLL_TYPE,
                    "content": "UPIP FORK TOKEN...",
                    "metadata": {
                        FORK_METADATA_KEY: True,
                        "fork_id": "fork-test1",
                        "fork_data": _make_fork(
                            fork_id="fork-test1",
                            intent_snapshot="Task A",
                        ).to_dict(),
                    },
                    "created_at": "2026-03-18T10:00:00Z",
                },
                {
                    "id": "poll-2",
                    "from": "codex",
                    "type": "PUSH",
                    "content": "Regular message",
                    "metadata": {},
                    "created_at": "2026-03-18T10:01:00Z",
                },
                {
                    "id": "poll-3",
                    "from": "gemini",
                    "type": FORK_POLL_TYPE,
                    "content": "Another fork",
                    "metadata": {
                        FORK_METADATA_KEY: True,
                        "fork_id": "fork-test2",
                        "fork_data": _make_fork(
                            fork_id="fork-test2",
                            intent_snapshot="Task B",
                        ).to_dict(),
                    },
                    "created_at": "2026-03-18T10:02:00Z",
                },
            ],
        }

        client = IPollClient()
        forks = client.pull_forks(agent="root_idd")

        # Should only get the 2 fork messages, not the regular PUSH
        assert len(forks) == 2
        assert forks[0].fork_token.fork_id == "fork-test1"
        assert forks[1].fork_token.fork_id == "fork-test2"

    @patch.object(IPollClient, "_get")
    def test_pull_empty_inbox(self, mock_get):
        mock_get.return_value = {
            "agent": "root_idd",
            "count": 0,
            "polls": [],
        }

        client = IPollClient()
        forks = client.pull_forks()
        assert len(forks) == 0

    @patch.object(IPollClient, "_get")
    def test_pull_connection_error(self, mock_get):
        mock_get.return_value = {"error": "Connection failed"}

        client = IPollClient()
        forks = client.pull_forks()
        assert len(forks) == 0

    @patch.object(IPollClient, "_get")
    def test_pull_fork_message_fields(self, mock_get):
        fork = _make_fork(intent_snapshot="Special task")
        mock_get.return_value = {
            "polls": [
                {
                    "id": "poll-xyz",
                    "from": "codex",
                    "type": FORK_POLL_TYPE,
                    "content": "...",
                    "metadata": {
                        FORK_METADATA_KEY: True,
                        "fork_data": fork.to_dict(),
                        "actor_handoff": "codex -> root_idd",
                    },
                    "created_at": "2026-03-18T12:00:00Z",
                },
            ],
        }

        client = IPollClient()
        forks = client.pull_forks()

        msg = forks[0]
        assert msg.poll_id == "poll-xyz"
        assert msg.from_agent == "codex"
        assert msg.fork_token.intent_snapshot == "Special task"
        assert msg.intent == "codex -> root_idd"


# ── listen_forks ──


class TestListenForks:
    @patch.object(IPollClient, "_get")
    def test_listen_yields_forks(self, mock_get):
        fork = _make_fork()
        # First call returns a fork, second call returns empty
        mock_get.side_effect = [
            {
                "polls": [
                    {
                        "id": "poll-1",
                        "from": "gemini",
                        "type": FORK_POLL_TYPE,
                        "content": "...",
                        "metadata": {
                            FORK_METADATA_KEY: True,
                            "fork_data": fork.to_dict(),
                        },
                        "created_at": "2026-03-18T12:00:00Z",
                    },
                ],
            },
            {"polls": []},
        ]

        client = IPollClient()
        results = []
        for msg in client.listen_forks(max_iterations=2):
            results.append(msg)

        assert len(results) == 1
        assert results[0].fork_token.fork_id == fork.fork_id


# ── IPollDeliveryResult ──


class TestIPollDeliveryResult:
    def test_to_dict(self):
        result = IPollDeliveryResult(
            success=True,
            poll_id="poll-123",
            delivery="local",
        )
        d = result.to_dict()
        assert d["success"] is True
        assert d["poll_id"] == "poll-123"
        assert d["delivery"] == "local"
        assert d["error"] == ""


# ── IPollForkMessage ──


class TestIPollForkMessage:
    def test_to_dict(self):
        fork = _make_fork(fork_id="fork-msg-test")
        msg = IPollForkMessage(
            poll_id="poll-456",
            from_agent="gemini",
            to_agent="root_idd",
            fork_token=fork,
            intent="Test message",
        )
        d = msg.to_dict()
        assert d["poll_id"] == "poll-456"
        assert d["fork_id"] == "fork-msg-test"
        assert d["from_agent"] == "gemini"


# ── Integration: fork_upip → deliver via I-Poll ──


class TestForkDeliverIntegration:
    @patch.object(IPollClient, "_post")
    def test_fork_then_deliver(self, mock_post, tmp_path):
        mock_post.return_value = _mock_ipoll_response()

        # Create a UPIP bundle
        bundle_path = _make_bundle(tmp_path)

        # Fork it
        stack, fork = fork_upip(
            bundle_path=bundle_path,
            actor_from="root_idd",
            actor_to="gemini",
            intent="Continue analysis via I-Poll",
        )

        # Save fork
        fork_path = str(tmp_path / "deliver.fork.json")
        save_fork(fork, fork_path)

        # Deliver via I-Poll
        client = IPollClient(from_agent="root_idd")
        delivery = client.deliver_fork_with_file(
            fork=fork,
            fork_file_path=fork_path,
            to_agent="gemini",
        )

        assert delivery.success

        # Verify the fork data in the message is correct
        push_call = mock_post.call_args_list[0][0]
        post_data = push_call[1]
        sent_fork_data = post_data["metadata"]["fork_data"]

        assert sent_fork_data["fork_id"] == fork.fork_id
        assert sent_fork_data["intent_snapshot"] == "Continue analysis via I-Poll"
        assert sent_fork_data["actor_handoff"] == "root_idd -> gemini"
        assert sent_fork_data["parent_stack_hash"] == stack.stack_hash

    @patch.object(IPollClient, "_post")
    @patch.object(IPollClient, "_get")
    def test_deliver_then_pull_roundtrip(self, mock_get, mock_post, tmp_path):
        """Full roundtrip: fork → deliver → pull → reconstruct."""
        mock_post.return_value = _mock_ipoll_response()

        bundle_path = _make_bundle(tmp_path)
        stack, fork = fork_upip(
            bundle_path=bundle_path,
            actor_from="root_idd",
            actor_to="gemini",
            intent="Roundtrip test",
        )

        # Deliver
        client_sender = IPollClient(from_agent="root_idd")
        client_sender.deliver_fork(fork)

        # Simulate the receiving side pulling the message
        sent_data = mock_post.call_args[0][1]

        mock_get.return_value = {
            "polls": [
                {
                    "id": "poll-roundtrip",
                    "from": "root_idd",
                    "type": FORK_POLL_TYPE,
                    "content": sent_data["content"],
                    "metadata": sent_data["metadata"],
                    "created_at": "2026-03-18T12:00:00Z",
                },
            ],
        }

        client_receiver = IPollClient(from_agent="gemini")
        forks = client_receiver.pull_forks(agent="gemini")

        assert len(forks) == 1
        received_fork = forks[0].fork_token
        assert received_fork.fork_id == fork.fork_id
        assert received_fork.intent_snapshot == "Roundtrip test"
        assert received_fork.actor_handoff == "root_idd -> gemini"
        assert received_fork.compute_hash() == fork.compute_hash()


# ── Status ──


class TestStatus:
    @patch.object(IPollClient, "_get")
    def test_status(self, mock_get):
        mock_get.return_value = {
            "status": "online",
            "registered_agents": 23,
        }

        client = IPollClient()
        status = client.status()
        assert status["status"] == "online"

    @patch.object(IPollClient, "_get")
    def test_resolve(self, mock_get):
        mock_get.return_value = {
            "domain": "gemini.aint",
            "is_local": True,
        }

        client = IPollClient()
        info = client.resolve("gemini")
        assert info["domain"] == "gemini.aint"
