"""
Tests for tibet-flare rescue protocol.

Covers: Flare, FlareResult, FlareConfig, FlareClient,
        @flare_rescue decorator, FlareNode, OllamaHandler,
        OpenAICompatibleHandler, send_flare.
"""

import json
import time
from unittest.mock import patch, MagicMock
from dataclasses import asdict

import pytest

from tibet_triage.flare import (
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
    FLARE_POLL_TYPE,
    FLARE_ACK_TYPE,
    FLARE_METADATA_KEY,
    URGENCY_BLOCKING,
    URGENCY_DEGRADED,
    URGENCY_INFO,
)
from tibet_triage.ipoll import IPollClient, IPollDeliveryResult


# ── Flare Model Tests ──

class TestFlare:
    def test_create_default(self):
        f = Flare()
        assert f.flare_id.startswith("flare-")
        assert f.flared_at.endswith("Z")
        assert f.request_type == "inference"
        assert f.urgency == URGENCY_BLOCKING

    def test_create_with_fields(self):
        f = Flare(
            request_type="embedding",
            error_type="RateLimitError",
            error_message="429 Too Many Requests",
            error_status_code=429,
            from_agent="team_alpha",
            target_agent="hackaway_gpu",
            preferred_model="qwen2.5:7b",
            urgency=URGENCY_DEGRADED,
            intent="Generate embeddings for RAG",
        )
        assert f.request_type == "embedding"
        assert f.error_status_code == 429
        assert f.target_agent == "hackaway_gpu"
        assert f.urgency == URGENCY_DEGRADED
        assert f.callback_agent == "team_alpha"  # defaults to from_agent

    def test_compute_hash(self):
        f = Flare(from_agent="test", request_type="inference")
        h = f.compute_hash()
        assert h.startswith("flare:")
        assert len(h) > 10

    def test_hash_deterministic(self):
        f = Flare(
            flare_id="flare-test123",
            from_agent="test",
            request_type="inference",
            flared_at="2026-03-28T10:00:00Z",
        )
        assert f.compute_hash() == f.compute_hash()

    def test_to_dict(self):
        f = Flare(from_agent="test", target_agent="gpu")
        d = f.to_dict()
        assert d["from_agent"] == "test"
        assert d["target_agent"] == "gpu"
        assert "flare_hash" in d
        assert d["flare_hash"].startswith("flare:")

    def test_from_dict(self):
        f = Flare(
            from_agent="team_alpha",
            error_type="TimeoutError",
            request_payload={"prompt": "Hello"},
        )
        d = f.to_dict()
        f2 = Flare.from_dict(d)
        assert f2.from_agent == "team_alpha"
        assert f2.error_type == "TimeoutError"
        assert f2.request_payload == {"prompt": "Hello"}

    def test_roundtrip(self):
        f = Flare(
            from_agent="a",
            target_agent="b",
            request_type="inference",
            request_payload={"prompt": "test", "model": "gpt-4"},
            error_type="RateLimitError",
            error_message="slow down",
            error_status_code=429,
            needed_capabilities=["inference", "gpu"],
            preferred_model="qwen2.5:7b",
            max_tokens=2048,
            urgency=URGENCY_BLOCKING,
            intent="rescue my call",
        )
        d = f.to_dict()
        f2 = Flare.from_dict(d)
        assert f2.from_agent == f.from_agent
        assert f2.request_payload == f.request_payload
        assert f2.needed_capabilities == f.needed_capabilities
        assert f2.max_tokens == f.max_tokens

    def test_callback_defaults_to_from(self):
        f = Flare(from_agent="sender")
        assert f.callback_agent == "sender"

    def test_callback_override(self):
        f = Flare(from_agent="sender", callback_agent="other")
        assert f.callback_agent == "other"


class TestFlareResult:
    def test_create(self):
        r = FlareResult(
            flare_id="flare-abc",
            success=True,
            result="Hello world",
            model_used="qwen2.5:7b",
            node_agent="gpu_node",
            processing_time_ms=1500,
        )
        assert r.success
        assert r.result == "Hello world"
        assert r.processing_time_ms == 1500

    def test_to_dict(self):
        r = FlareResult(flare_id="f1", success=True, result="ok")
        d = r.to_dict()
        assert d["success"] is True
        assert d["result"] == "ok"

    def test_from_dict(self):
        r = FlareResult(flare_id="f1", success=False, error="timeout")
        d = r.to_dict()
        r2 = FlareResult.from_dict(d)
        assert r2.success is False
        assert r2.error == "timeout"


class TestFlareConfig:
    def test_defaults(self):
        c = FlareConfig(target_agent="gpu", from_agent="me")
        assert c.target_agent == "gpu"
        assert c.timeout_seconds == 60
        assert c.urgency == URGENCY_BLOCKING
        assert c.request_type == "inference"

    def test_custom(self):
        c = FlareConfig(
            target_agent="gpu",
            from_agent="me",
            urgency=URGENCY_DEGRADED,
            timeout_seconds=30,
            preferred_model="qwen2.5:3b",
        )
        assert c.urgency == URGENCY_DEGRADED
        assert c.timeout_seconds == 30
        assert c.preferred_model == "qwen2.5:3b"


# ── FlareClient Tests ──

class TestFlareClient:
    def test_create(self):
        config = FlareConfig(target_agent="gpu", from_agent="me")
        client = FlareClient(config)
        assert client.config.target_agent == "gpu"

    @patch.object(IPollClient, "_post")
    def test_send_flare_success(self, mock_post):
        mock_post.return_value = {"id": "poll-123", "delivery": "local"}

        config = FlareConfig(target_agent="gpu", from_agent="me")
        client = FlareClient(config)

        flare = Flare(from_agent="me", target_agent="gpu")
        result = client.send_flare(flare)

        assert result.success
        assert result.poll_id == "poll-123"
        assert result.delivery == "local"

        # Verify the POST was called with flare metadata
        call_data = mock_post.call_args[0][1]
        assert call_data["poll_type"] == FLARE_POLL_TYPE
        assert call_data["metadata"][FLARE_METADATA_KEY] is True
        assert "flare_data" in call_data["metadata"]

    @patch.object(IPollClient, "_post")
    def test_send_flare_failure(self, mock_post):
        mock_post.return_value = {"error": "Connection refused"}

        config = FlareConfig(target_agent="gpu", from_agent="me")
        client = FlareClient(config)

        flare = Flare(from_agent="me", target_agent="gpu")
        result = client.send_flare(flare)

        assert not result.success
        assert "Connection refused" in result.error

    def test_send_flare_no_target(self):
        config = FlareConfig(target_agent="", from_agent="me")
        client = FlareClient(config)

        flare = Flare(from_agent="me", target_agent="")
        result = client.send_flare(flare)

        assert not result.success
        assert "No target" in result.error

    @patch.object(IPollClient, "_post")
    @patch.object(IPollClient, "_get")
    def test_send_and_wait_success(self, mock_get, mock_post):
        mock_post.return_value = {"id": "poll-123", "delivery": "local"}

        flare_id = "flare-test123"
        mock_get.return_value = {
            "polls": [{
                "id": "ack-1",
                "type": FLARE_ACK_TYPE,
                "metadata": {
                    FLARE_METADATA_KEY: True,
                    "flare_id": flare_id,
                    "flare_result": {
                        "flare_id": flare_id,
                        "success": True,
                        "result": "Rescue response",
                        "model_used": "qwen2.5:7b",
                        "node_agent": "gpu",
                        "processing_time_ms": 800,
                    },
                },
            }],
        }

        config = FlareConfig(
            target_agent="gpu",
            from_agent="me",
            timeout_seconds=5,
            poll_interval=0.1,
        )
        client = FlareClient(config)

        flare = Flare(flare_id=flare_id, from_agent="me", target_agent="gpu")
        result = client.send_and_wait(flare)

        assert result is not None
        assert result.success
        assert result.result == "Rescue response"
        assert result.model_used == "qwen2.5:7b"

    @patch.object(IPollClient, "_post")
    @patch.object(IPollClient, "_get")
    def test_send_and_wait_timeout(self, mock_get, mock_post):
        mock_post.return_value = {"id": "poll-123", "delivery": "local"}
        mock_get.return_value = {"polls": []}  # No ACK ever arrives

        config = FlareConfig(
            target_agent="gpu",
            from_agent="me",
            timeout_seconds=1,
            poll_interval=0.2,
        )
        client = FlareClient(config)

        flare = Flare(from_agent="me", target_agent="gpu")
        result = client.send_and_wait(flare)

        assert result is None

    @patch.object(IPollClient, "_post")
    def test_send_and_wait_delivery_failure(self, mock_post):
        mock_post.return_value = {"error": "Agent not found"}

        config = FlareConfig(target_agent="gpu", from_agent="me")
        client = FlareClient(config)

        flare = Flare(from_agent="me", target_agent="gpu")
        result = client.send_and_wait(flare)

        assert result is not None
        assert not result.success
        assert "Delivery failed" in result.error


# ── @flare_rescue Decorator Tests ──

class TestFlareRescueDecorator:
    @patch.object(FlareClient, "send_and_wait")
    def test_no_error_passthrough(self, mock_send):
        """If no error, the original function result is returned."""
        @flare_rescue(target="gpu")
        def my_func(prompt):
            return f"result: {prompt}"

        result = my_func("hello")
        assert result == "result: hello"
        mock_send.assert_not_called()

    @patch.object(FlareClient, "send_and_wait")
    def test_error_triggers_flare(self, mock_send):
        """On exception, a flare is sent and rescue result returned."""
        mock_send.return_value = FlareResult(
            flare_id="f1",
            success=True,
            result="rescued response",
        )

        @flare_rescue(target="gpu", from_agent="test")
        def my_func(prompt):
            raise ConnectionError("API down")

        result = my_func("hello")
        assert result == "rescued response"
        mock_send.assert_called_once()

        # Check the flare that was sent
        flare_arg = mock_send.call_args[0][0]
        assert isinstance(flare_arg, Flare)
        assert flare_arg.error_type == "ConnectionError"
        assert "API down" in flare_arg.error_message

    @patch.object(FlareClient, "send_and_wait")
    def test_timeout_raises(self, mock_send):
        """If no rescue arrives, FlareTimeoutError is raised."""
        mock_send.return_value = None

        @flare_rescue(target="gpu", timeout=1)
        def my_func():
            raise RuntimeError("boom")

        with pytest.raises(FlareTimeoutError):
            my_func()

    @patch.object(FlareClient, "send_and_wait")
    def test_rescue_failure_raises(self, mock_send):
        """If rescue node reports failure, FlareRescueError is raised."""
        mock_send.return_value = FlareResult(
            flare_id="f1",
            success=False,
            error="Ollama offline",
        )

        @flare_rescue(target="gpu")
        def my_func():
            raise RuntimeError("boom")

        with pytest.raises(FlareRescueError):
            my_func()

    @patch.object(FlareClient, "send_and_wait")
    def test_return_raw(self, mock_send):
        """With return_raw=True, the full FlareResult is returned."""
        fr = FlareResult(flare_id="f1", success=True, result="data", model_used="qwen")
        mock_send.return_value = fr

        @flare_rescue(target="gpu", return_raw=True)
        def my_func():
            raise RuntimeError("boom")

        result = my_func()
        assert isinstance(result, FlareResult)
        assert result.model_used == "qwen"

    @patch.object(FlareClient, "send_and_wait")
    def test_specific_exception_catch(self, mock_send):
        """Only catches specified exception types."""
        mock_send.return_value = FlareResult(flare_id="f1", success=True, result="ok")

        @flare_rescue(target="gpu", catch=(ValueError,))
        def my_func(x):
            if x == "value":
                raise ValueError("bad value")
            elif x == "type":
                raise TypeError("bad type")
            return "ok"

        # ValueError should be caught and flared
        result = my_func("value")
        assert result == "ok"

        # TypeError should NOT be caught
        with pytest.raises(TypeError):
            my_func("type")

    @patch.object(FlareClient, "send_and_wait")
    def test_prompt_extraction_from_args(self, mock_send):
        """Prompt is extracted from first string argument."""
        mock_send.return_value = FlareResult(flare_id="f1", success=True, result="ok")

        @flare_rescue(target="gpu")
        def call_api(prompt: str, temperature: float = 0.7):
            raise RuntimeError("fail")

        call_api("What is Python?", temperature=0.5)

        flare = mock_send.call_args[0][0]
        assert flare.request_payload["prompt"] == "What is Python?"

    @patch.object(FlareClient, "send_and_wait")
    def test_prompt_extraction_from_kwargs(self, mock_send):
        """Prompt is extracted from kwargs."""
        mock_send.return_value = FlareResult(flare_id="f1", success=True, result="ok")

        @flare_rescue(target="gpu")
        def call_api(*, prompt: str):
            raise RuntimeError("fail")

        call_api(prompt="Explain TIBET")

        flare = mock_send.call_args[0][0]
        assert flare.request_payload["prompt"] == "Explain TIBET"

    @patch.object(FlareClient, "send_and_wait")
    def test_prompt_extraction_from_messages(self, mock_send):
        """Prompt is extracted from OpenAI-style messages kwarg."""
        mock_send.return_value = FlareResult(flare_id="f1", success=True, result="ok")

        @flare_rescue(target="gpu")
        def call_api(*, messages):
            raise RuntimeError("fail")

        call_api(messages=[{"role": "user", "content": "Hello from messages"}])

        flare = mock_send.call_args[0][0]
        assert flare.request_payload["prompt"] == "Hello from messages"

    @patch.object(FlareClient, "send_and_wait")
    def test_custom_extractor(self, mock_send):
        """Custom prompt extractor is used when provided."""
        mock_send.return_value = FlareResult(flare_id="f1", success=True, result="ok")

        def extract(args, kwargs):
            return kwargs.get("my_field", "")

        @flare_rescue(target="gpu", extract_prompt=extract)
        def call_api(*, my_field: str):
            raise RuntimeError("fail")

        call_api(my_field="custom extracted")

        flare = mock_send.call_args[0][0]
        assert flare.request_payload["prompt"] == "custom extracted"

    def test_exposes_config(self):
        """Decorated function exposes _flare_config."""
        @flare_rescue(target="gpu", from_agent="me", timeout=30)
        def my_func():
            pass

        assert my_func._flare_config.target_agent == "gpu"
        assert my_func._flare_config.from_agent == "me"
        assert my_func._flare_config.timeout_seconds == 30

    def test_exposes_original(self):
        """Decorated function exposes _original."""
        @flare_rescue(target="gpu")
        def my_func():
            return 42

        assert my_func._original() == 42


# ── OllamaHandler Tests ──

class TestOllamaHandler:
    def test_create(self):
        h = OllamaHandler(default_model="qwen2.5:3b")
        assert h.default_model == "qwen2.5:3b"

    def test_can_handle(self):
        h = OllamaHandler()
        assert h.can_handle(Flare(request_type="inference"))
        assert h.can_handle(Flare(request_type="generic"))
        assert not h.can_handle(Flare(request_type="embedding"))

    @patch("urllib.request.urlopen")
    def test_handle_success(self, mock_urlopen):
        response_body = json.dumps({
            "response": "Hello from Ollama",
            "total_duration": 1000000,
            "eval_count": 10,
        }).encode()

        mock_resp = MagicMock()
        mock_resp.read.return_value = response_body
        mock_resp.__enter__ = lambda s: s
        mock_resp.__exit__ = MagicMock(return_value=False)
        mock_urlopen.return_value = mock_resp

        h = OllamaHandler(default_model="qwen2.5:7b")
        flare = Flare(
            request_payload={"prompt": "Hello"},
            preferred_model="",
        )
        result = h.handle(flare)

        assert result.success
        assert result.result == "Hello from Ollama"
        assert result.model_used == "qwen2.5:7b"
        assert result.processing_time_ms >= 0

    def test_handle_no_prompt(self):
        h = OllamaHandler()
        flare = Flare(request_payload={})
        result = h.handle(flare)

        assert not result.success
        assert "No prompt" in result.error

    @patch("urllib.request.urlopen")
    def test_handle_uses_preferred_model(self, mock_urlopen):
        response_body = json.dumps({"response": "ok"}).encode()
        mock_resp = MagicMock()
        mock_resp.read.return_value = response_body
        mock_resp.__enter__ = lambda s: s
        mock_resp.__exit__ = MagicMock(return_value=False)
        mock_urlopen.return_value = mock_resp

        h = OllamaHandler(default_model="qwen2.5:7b")
        flare = Flare(
            request_payload={"prompt": "test"},
            preferred_model="qwen2.5:32b",
        )
        result = h.handle(flare)

        assert result.model_used == "qwen2.5:32b"

        # Verify the request used the preferred model
        sent_data = json.loads(mock_urlopen.call_args[0][0].data)
        assert sent_data["model"] == "qwen2.5:32b"


class TestOpenAICompatibleHandler:
    def test_create(self):
        h = OpenAICompatibleHandler(base_url="http://localhost:8080/v1")
        assert h.default_model == "default"

    def test_can_handle(self):
        h = OpenAICompatibleHandler()
        assert h.can_handle(Flare(request_type="inference"))
        assert not h.can_handle(Flare(request_type="tts"))

    @patch("urllib.request.urlopen")
    def test_handle_success(self, mock_urlopen):
        response_body = json.dumps({
            "choices": [{"message": {"content": "OpenAI response"}}],
            "usage": {"total_tokens": 50},
        }).encode()

        mock_resp = MagicMock()
        mock_resp.read.return_value = response_body
        mock_resp.__enter__ = lambda s: s
        mock_resp.__exit__ = MagicMock(return_value=False)
        mock_urlopen.return_value = mock_resp

        h = OpenAICompatibleHandler()
        flare = Flare(request_payload={"prompt": "Hello"})
        result = h.handle(flare)

        assert result.success
        assert result.result == "OpenAI response"


# ── FlareNode Tests ──

class TestFlareNode:
    def test_create_default_handler(self):
        node = FlareNode(agent="test_gpu")
        assert len(node.handlers) == 1
        assert isinstance(node.handlers[0], OllamaHandler)

    def test_create_custom_handler(self):
        handler = OpenAICompatibleHandler()
        node = FlareNode(agent="test", handler=handler)
        assert len(node.handlers) == 1
        assert isinstance(node.handlers[0], OpenAICompatibleHandler)

    def test_find_handler(self):
        ollama = OllamaHandler()
        node = FlareNode(agent="test", handler=ollama)

        assert node._find_handler(Flare(request_type="inference")) is ollama
        assert node._find_handler(Flare(request_type="tts")) is None

    @patch.object(IPollClient, "_get")
    def test_pull_flares(self, mock_get):
        flare = Flare(from_agent="team_a", target_agent="gpu",
                       request_payload={"prompt": "help"})
        mock_get.return_value = {
            "polls": [{
                "id": "poll-1",
                "type": FLARE_POLL_TYPE,
                "metadata": {
                    FLARE_METADATA_KEY: True,
                    "flare_data": flare.to_dict(),
                },
            }],
        }

        node = FlareNode(agent="gpu")
        flares = node._pull_flares()

        assert len(flares) == 1
        assert flares[0].from_agent == "team_a"

    @patch.object(IPollClient, "_get")
    def test_pull_flares_filters_non_flares(self, mock_get):
        mock_get.return_value = {
            "polls": [
                {"id": "p1", "type": "PUSH", "metadata": {}},
                {"id": "p2", "type": "TASK", "metadata": {"something_else": True}},
            ],
        }

        node = FlareNode(agent="gpu")
        flares = node._pull_flares()
        assert len(flares) == 0

    @patch.object(IPollClient, "_post")
    def test_ack_result(self, mock_post):
        mock_post.return_value = {"id": "ack-1"}

        flare = Flare(from_agent="team_a", callback_agent="team_a")
        result = FlareResult(flare_id=flare.flare_id, success=True, result="ok")

        node = FlareNode(agent="gpu")
        ack = node._ack_result(flare, result)

        assert "id" in ack

        # Verify ACK content
        call_data = mock_post.call_args[0][1]
        assert call_data["to_agent"] == "team_a"
        assert call_data["poll_type"] == FLARE_ACK_TYPE
        assert call_data["metadata"][FLARE_METADATA_KEY] is True
        assert call_data["metadata"]["flare_result"]["success"] is True

    def test_process_flare_no_handler(self):
        node = FlareNode(agent="gpu", handler=OllamaHandler())
        flare = Flare(request_type="tts")  # OllamaHandler can't handle TTS

        result = node.process_flare(flare)
        assert not result.success
        assert "No handler" in result.error
        assert node.stats["flares_failed"] == 1

    @patch.object(OllamaHandler, "handle")
    def test_process_flare_success(self, mock_handle):
        mock_handle.return_value = FlareResult(
            flare_id="f1", success=True, result="rescued",
            model_used="qwen2.5:7b", processing_time_ms=500,
        )

        node = FlareNode(agent="gpu", handler=OllamaHandler())
        flare = Flare(request_type="inference", request_payload={"prompt": "help"})

        result = node.process_flare(flare)
        assert result.success
        assert result.result == "rescued"
        assert node.stats["flares_rescued"] == 1

    @patch.object(FlareNode, "_ack_result")
    @patch.object(FlareNode, "_pull_flares")
    @patch.object(OllamaHandler, "handle")
    def test_listen_processes_and_acks(self, mock_handle, mock_pull, mock_ack):
        flare = Flare(
            from_agent="team_a",
            request_type="inference",
            request_payload={"prompt": "help"},
        )
        mock_pull.side_effect = [[flare], []]  # One flare, then empty
        mock_handle.return_value = FlareResult(
            flare_id=flare.flare_id, success=True, result="ok",
            processing_time_ms=100,
        )
        mock_ack.return_value = {}

        node = FlareNode(agent="gpu", handler=OllamaHandler(), poll_interval=0.01)

        results = list(node.listen(max_iterations=2))
        assert len(results) == 1

        received_flare, received_result = results[0]
        assert received_flare.from_agent == "team_a"
        assert received_result.success

        mock_ack.assert_called_once()

    def test_stats(self):
        node = FlareNode(agent="gpu")
        stats = node.stats
        assert stats["flares_received"] == 0
        assert stats["flares_rescued"] == 0
        assert stats["flares_failed"] == 0


# ── send_flare Convenience Function Tests ──

class TestSendFlare:
    @patch.object(FlareClient, "send_and_wait")
    def test_send_flare_wait(self, mock_send):
        mock_send.return_value = FlareResult(
            flare_id="f1", success=True, result="hello",
        )

        result = send_flare(
            prompt="What is Python?",
            target="gpu",
            from_agent="test",
            timeout=5,
        )

        assert result is not None
        assert result.success
        assert result.result == "hello"

        # Check the flare that was created
        flare = mock_send.call_args[0][0]
        assert flare.request_payload["prompt"] == "What is Python?"
        assert flare.target_agent == "gpu"

    @patch.object(FlareClient, "send_flare")
    def test_send_flare_no_wait(self, mock_send):
        mock_send.return_value = IPollDeliveryResult(success=True)

        result = send_flare(
            prompt="fire and forget",
            target="gpu",
            wait=False,
        )

        assert result is None
        mock_send.assert_called_once()


# ── Integration: Roundtrip Tests ──

class TestFlareRoundtrip:
    @patch.object(IPollClient, "_post")
    @patch.object(IPollClient, "_get")
    def test_full_roundtrip(self, mock_get, mock_post):
        """Test: send flare → node pulls → processes → ACKs → client receives."""
        mock_post.return_value = {"id": "poll-1", "delivery": "local"}

        # Step 1: Client sends flare
        config = FlareConfig(target_agent="gpu", from_agent="team_a",
                             timeout_seconds=2, poll_interval=0.1)
        client = FlareClient(config)
        flare = Flare(
            from_agent="team_a",
            target_agent="gpu",
            request_payload={"prompt": "help me"},
        )

        # Capture what was sent
        delivery = client.send_flare(flare)
        assert delivery.success

        sent_data = mock_post.call_args[0][1]
        assert sent_data["metadata"][FLARE_METADATA_KEY] is True

        # Step 2: Simulate node pulling and processing
        flare_data = sent_data["metadata"]["flare_data"]
        received_flare = Flare.from_dict(flare_data)
        assert received_flare.from_agent == "team_a"
        assert received_flare.request_payload["prompt"] == "help me"

        # Step 3: Simulate ACK coming back
        mock_get.return_value = {
            "polls": [{
                "id": "ack-1",
                "type": FLARE_ACK_TYPE,
                "metadata": {
                    FLARE_METADATA_KEY: True,
                    "flare_id": flare.flare_id,
                    "flare_result": {
                        "flare_id": flare.flare_id,
                        "success": True,
                        "result": "rescued!",
                        "model_used": "qwen2.5:7b",
                        "node_agent": "gpu",
                        "processing_time_ms": 300,
                    },
                },
            }],
        }

        result = client.wait_for_result(flare, timeout=2, poll_interval=0.1)
        assert result is not None
        assert result.success
        assert result.result == "rescued!"

    @patch.object(FlareClient, "send_and_wait")
    def test_decorator_roundtrip(self, mock_send):
        """Test: decorated function fails → flare → rescue response returned."""
        mock_send.return_value = FlareResult(
            flare_id="f1",
            success=True,
            result="The answer is 42",
            model_used="qwen2.5:7b",
            processing_time_ms=250,
        )

        class FakeAPIError(Exception):
            status_code = 429

        @flare_rescue(
            target="hackaway_gpu",
            from_agent="team_demo",
            catch=(FakeAPIError,),
            intent="Hackathon demo",
        )
        def call_expensive_api(prompt: str) -> str:
            raise FakeAPIError("Rate limited")

        result = call_expensive_api("What is the meaning of life?")
        assert result == "The answer is 42"

        # Verify the flare contained the right info
        flare = mock_send.call_args[0][0]
        assert flare.error_type == "FakeAPIError"
        assert flare.request_payload["prompt"] == "What is the meaning of life?"
        assert flare.intent == "Hackathon demo"
        assert flare.error_status_code == 429


# ── Constants Tests ──

class TestConstants:
    def test_poll_types(self):
        assert FLARE_POLL_TYPE == "TASK"
        assert FLARE_ACK_TYPE == "ACK"
        assert FLARE_METADATA_KEY == "tibet_flare"

    def test_urgency_levels(self):
        assert URGENCY_BLOCKING == "blocking"
        assert URGENCY_DEGRADED == "degraded"
        assert URGENCY_INFO == "info"
