"""Tests for UPIP fork/resume — the social contract in JSON."""

import json
import os
import tempfile
from pathlib import Path

import pytest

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
    load_upip,
    resume_upip,
)


# ── ForkToken dataclass ──


class TestForkToken:
    def test_create_default(self):
        fork = ForkToken()
        assert fork.fork_id.startswith("fork-")
        assert fork.forked_at.endswith("Z")
        assert fork.fork_type == "script"

    def test_create_full(self):
        fork = ForkToken(
            parent_hash="sha256:abc123",
            parent_stack_hash="upip:def456",
            continuation_point="L4:post_result",
            intent_snapshot="Analyze security logs",
            active_memory_hash="sha256:memory789",
            fork_type="ai_to_ai",
            actor_from="Opus@machine-A",
            actor_to="Sonnet@machine-B",
            actor_handoff="Opus -> Sonnet",
            capability_required={"deps": ["tibet-triage>=0.3.2"], "gpu": False},
        )
        assert fork.parent_hash == "sha256:abc123"
        assert fork.fork_type == "ai_to_ai"
        assert fork.actor_handoff == "Opus -> Sonnet"
        assert "tibet-triage>=0.3.2" in fork.capability_required["deps"]

    def test_compute_hash_deterministic(self):
        fork = ForkToken(
            fork_id="fork-test123",
            parent_hash="sha256:abc",
            parent_stack_hash="upip:def",
            continuation_point="L3:step_42",
            intent_snapshot="Test intent",
            active_memory_hash="sha256:mem",
            actor_handoff="A -> B",
            fork_type="script",
        )
        h1 = fork.compute_hash()
        h2 = fork.compute_hash()
        assert h1 == h2
        assert h1.startswith("fork:")

    def test_compute_hash_changes_on_data(self):
        fork_a = ForkToken(fork_id="fork-a", intent_snapshot="intent-A")
        fork_b = ForkToken(fork_id="fork-b", intent_snapshot="intent-B")
        assert fork_a.compute_hash() != fork_b.compute_hash()

    def test_to_dict_from_dict_roundtrip(self):
        fork = ForkToken(
            parent_hash="sha256:test",
            parent_stack_hash="upip:test",
            continuation_point="L4:post_result",
            intent_snapshot="Round trip test",
            active_memory_hash="sha256:round",
            fork_type="ai_to_ai",
            actor_from="A",
            actor_to="B",
            actor_handoff="A -> B",
            capability_required={"deps": ["pytest>=7.0"]},
            metadata={"pod_id": "pod-1"},
        )
        d = fork.to_dict()
        fork2 = ForkToken.from_dict(d)

        assert fork2.fork_id == fork.fork_id
        assert fork2.parent_hash == fork.parent_hash
        assert fork2.intent_snapshot == fork.intent_snapshot
        assert fork2.fork_type == fork.fork_type
        assert fork2.actor_handoff == fork.actor_handoff
        assert fork2.capability_required == fork.capability_required
        assert fork2.metadata == fork.metadata

    def test_to_dict_includes_fork_hash(self):
        fork = ForkToken(intent_snapshot="Test")
        d = fork.to_dict()
        assert "fork_hash" in d
        assert d["fork_hash"].startswith("fork:")


# ── Save/Load fork ──


class TestSaveLoadFork:
    def test_save_and_load(self, tmp_path):
        fork = ForkToken(
            parent_hash="sha256:test",
            intent_snapshot="Save/load test",
            actor_from="machine-A",
            actor_to="machine-B",
            actor_handoff="A -> B",
        )
        path = str(tmp_path / "test.fork.json")
        save_fork(fork, path)

        # Verify file structure
        data = json.loads(Path(path).read_text())
        assert data["protocol"] == "UPIP"
        assert data["type"] == "fork_token"
        assert "fork" in data

        # Load back
        fork2 = load_fork(path)
        assert fork2.fork_id == fork.fork_id
        assert fork2.intent_snapshot == "Save/load test"
        assert fork2.actor_handoff == "A -> B"

    def test_load_preserves_hash(self, tmp_path):
        fork = ForkToken(intent_snapshot="Hash test")
        original_hash = fork.compute_hash()

        path = str(tmp_path / "hash.fork.json")
        save_fork(fork, path)

        fork2 = load_fork(path)
        assert fork2.compute_hash() == original_hash


# ── fork_upip() ──


class TestForkUpip:
    def _make_bundle(self, tmp_path) -> str:
        """Create a minimal UPIP bundle for testing."""
        stack = UPIPStack(
            title="Test Bundle",
            created_by="test-actor",
            state=StateCapture(
                state_type="empty",
                state_hash="empty:0",
            ),
            deps=DepsCapture(
                python_version="3.13.0",
                deps_hash="deps:sha256:test",
            ),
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

    def test_fork_creates_token(self, tmp_path):
        bundle_path = self._make_bundle(tmp_path)

        stack, fork = fork_upip(
            bundle_path=bundle_path,
            actor_from="machine-A",
            actor_to="machine-B",
            intent="Continue analysis",
        )

        assert fork.fork_id.startswith("fork-")
        assert fork.actor_from == "machine-A"
        assert fork.actor_to == "machine-B"
        assert fork.intent_snapshot == "Continue analysis"
        assert fork.parent_stack_hash == stack.stack_hash
        assert fork.active_memory_hash.startswith("sha256:")

    def test_fork_captures_partial_layers(self, tmp_path):
        bundle_path = self._make_bundle(tmp_path)
        stack, fork = fork_upip(bundle_path=bundle_path)

        assert "L1_state" in fork.partial_layers
        assert "L2_deps" in fork.partial_layers
        assert "L3_process" in fork.partial_layers
        assert "L4_result" in fork.partial_layers

    def test_fork_adds_to_chain(self, tmp_path):
        bundle_path = self._make_bundle(tmp_path)
        stack, fork = fork_upip(bundle_path=bundle_path)

        assert len(stack.fork_chain) == 1
        assert stack.fork_chain[0]["fork_id"] == fork.fork_id

    def test_fork_with_memory_blob(self, tmp_path):
        bundle_path = self._make_bundle(tmp_path)

        # Create a fake memory blob
        blob_path = str(tmp_path / "context.blob")
        Path(blob_path).write_bytes(b"fake AI context window state")

        stack, fork = fork_upip(
            bundle_path=bundle_path,
            fork_type="ai_to_ai",
            memory_blob_path=blob_path,
        )

        assert fork.fork_type == "ai_to_ai"
        assert fork.memory_ref == blob_path
        # Memory hash should be SHA-256 of the blob content
        import hashlib
        expected = f"sha256:{hashlib.sha256(b'fake AI context window state').hexdigest()}"
        assert fork.active_memory_hash == expected

    def test_fork_default_uses_bundle_as_memory(self, tmp_path):
        bundle_path = self._make_bundle(tmp_path)
        stack, fork = fork_upip(bundle_path=bundle_path)

        # Without a blob, memory hash comes from L1+L2+L3+L4
        assert fork.active_memory_hash.startswith("sha256:")
        assert fork.memory_ref == ""

    def test_fork_preserves_capability_requirements(self, tmp_path):
        bundle_path = self._make_bundle(tmp_path)
        stack, fork = fork_upip(
            bundle_path=bundle_path,
            capability_required={"deps": ["tibet-triage>=0.3.2"], "gpu": True},
        )

        assert fork.capability_required["gpu"] is True
        assert "tibet-triage>=0.3.2" in fork.capability_required["deps"]

    def test_fork_handoff_wildcard_when_no_target(self, tmp_path):
        bundle_path = self._make_bundle(tmp_path)
        stack, fork = fork_upip(
            bundle_path=bundle_path,
            actor_from="Opus",
        )

        assert fork.actor_handoff == "Opus -> *"

    def test_fork_handoff_specific_target(self, tmp_path):
        bundle_path = self._make_bundle(tmp_path)
        stack, fork = fork_upip(
            bundle_path=bundle_path,
            actor_from="Opus",
            actor_to="Sonnet",
        )

        assert fork.actor_handoff == "Opus -> Sonnet"


# ── UPIPStack fork_chain persistence ──


class TestUPIPStackForkChain:
    def test_stack_fork_chain_roundtrip(self, tmp_path):
        fork = ForkToken(
            intent_snapshot="Persist test",
            actor_handoff="A -> B",
        )

        stack = UPIPStack(
            title="Fork Chain Test",
            fork_chain=[fork.to_dict()],
        )
        stack.compute_hash()

        path = str(tmp_path / "chain.upip.json")
        save_upip(stack, path)

        loaded = load_upip(path)
        assert len(loaded.fork_chain) == 1
        assert loaded.fork_chain[0]["intent_snapshot"] == "Persist test"
        assert loaded.fork_chain[0]["actor_handoff"] == "A -> B"

    def test_stack_multiple_forks(self, tmp_path):
        forks = [
            ForkToken(intent_snapshot=f"Fork {i}", actor_handoff=f"A{i} -> B{i}")
            for i in range(3)
        ]

        stack = UPIPStack(
            title="Multi Fork Test",
            fork_chain=[f.to_dict() for f in forks],
        )
        stack.compute_hash()

        path = str(tmp_path / "multi.upip.json")
        save_upip(stack, path)

        loaded = load_upip(path)
        assert len(loaded.fork_chain) == 3
        for i in range(3):
            assert loaded.fork_chain[i]["intent_snapshot"] == f"Fork {i}"


# ── Full fork → save → load → resume integration ──


class TestForkResumeIntegration:
    def _make_bundle_with_source(self, tmp_path) -> tuple[str, str]:
        """Create a UPIP bundle with source files for resume testing."""
        # Create source files
        source_dir = tmp_path / "source"
        source_dir.mkdir()
        (source_dir / "hello.py").write_text('print("hello from fork")\n')

        stack = UPIPStack(
            title="Fork Resume Test",
            created_by="test-actor",
            state=StateCapture(
                state_type="files",
                state_hash="files:test",
            ),
            deps=DepsCapture(
                python_version="3.13.0",
                deps_hash="deps:sha256:test",
            ),
            process=ProcessDef(
                command=["python3", "hello.py"],
                intent="Run hello script",
                actor="test-actor",
            ),
            result=ResultCapture(
                success=True,
                exit_code=0,
                result_hash="sha256:result_test",
            ),
            source_files={
                "hello.py": 'print("hello from fork")\n',
            },
        )
        stack.compute_hash()
        bundle_path = str(tmp_path / "source.upip.json")
        save_upip(stack, bundle_path)
        return bundle_path, str(source_dir)

    def test_fork_save_load_cycle(self, tmp_path):
        bundle_path, source_dir = self._make_bundle_with_source(tmp_path)

        # Fork
        stack, fork = fork_upip(
            bundle_path=bundle_path,
            actor_from="Actor-A",
            actor_to="Actor-B",
            intent="Continue processing",
        )

        # Save fork token
        fork_path = str(tmp_path / "test.fork.json")
        save_fork(fork, fork_path)

        # Load fork token
        loaded_fork = load_fork(fork_path)

        # Verify everything survived
        assert loaded_fork.fork_id == fork.fork_id
        assert loaded_fork.actor_from == "Actor-A"
        assert loaded_fork.actor_to == "Actor-B"
        assert loaded_fork.intent_snapshot == "Continue processing"
        assert loaded_fork.compute_hash() == fork.compute_hash()

    def test_resume_executes_continuation(self, tmp_path):
        bundle_path, source_dir = self._make_bundle_with_source(tmp_path)

        # Fork
        _, fork = fork_upip(
            bundle_path=bundle_path,
            actor_from="Actor-A",
            actor_to="Actor-B",
        )
        fork_path = str(tmp_path / "resume.fork.json")
        save_fork(fork, fork_path)

        # Resume with a simple command
        resume_stack, loaded_fork, result, verify = resume_upip(
            fork_path=fork_path,
            command=["echo", "resumed!"],
            actor="Actor-B",
        )

        assert result.success
        assert result.exit_code == 0
        assert "resumed!" in result.stdout
        assert resume_stack.title.startswith("Resumed:")
        assert len(resume_stack.fork_chain) == 1

    def test_resume_with_source_dir(self, tmp_path):
        bundle_path, source_dir = self._make_bundle_with_source(tmp_path)

        _, fork = fork_upip(bundle_path=bundle_path)
        fork_path = str(tmp_path / "src.fork.json")
        save_fork(fork, fork_path)

        resume_stack, _, result, verify = resume_upip(
            fork_path=fork_path,
            command=["python3", "hello.py"],
            source_dir=source_dir,
        )

        assert result.success
        assert "hello from fork" in result.stdout

    def test_resume_captures_verification(self, tmp_path):
        bundle_path, _ = self._make_bundle_with_source(tmp_path)

        _, fork = fork_upip(bundle_path=bundle_path)
        fork_path = str(tmp_path / "verify.fork.json")
        save_fork(fork, fork_path)

        _, _, _, verify = resume_upip(
            fork_path=fork_path,
            command=["echo", "ok"],
        )

        assert verify.machine
        assert verify.verified_at
        assert "fork_id" in verify.environment
        assert "fork_valid" in verify.environment
        assert "capabilities_met" in verify.environment
        assert "actor_handoff" in verify.environment

    def test_resume_validates_fork_hash(self, tmp_path):
        bundle_path, _ = self._make_bundle_with_source(tmp_path)

        _, fork = fork_upip(bundle_path=bundle_path)
        fork_path = str(tmp_path / "tamper.fork.json")
        save_fork(fork, fork_path)

        # Tamper with the fork file
        data = json.loads(Path(fork_path).read_text())
        data["fork"]["intent_snapshot"] = "TAMPERED!"
        Path(fork_path).write_text(json.dumps(data, indent=2))

        _, _, _, verify = resume_upip(
            fork_path=fork_path,
            command=["echo", "tampered"],
        )

        # The hash should NOT match after tampering
        assert verify.environment["fork_hash_match"] is False

    def test_resume_output_stack(self, tmp_path):
        bundle_path, _ = self._make_bundle_with_source(tmp_path)

        _, fork = fork_upip(bundle_path=bundle_path)
        fork_path = str(tmp_path / "output.fork.json")
        save_fork(fork, fork_path)

        output_path = str(tmp_path / "resumed.upip.json")
        resume_stack, _, _, _ = resume_upip(
            fork_path=fork_path,
            command=["echo", "output test"],
        )
        save_upip(resume_stack, output_path)

        # Verify the output is a valid UPIP stack
        loaded = load_upip(output_path)
        assert loaded.stack_hash == resume_stack.stack_hash
        assert len(loaded.fork_chain) == 1
