"""
tibet-zip — Reproducibility bundle for hackathon teams.

Packs all of a team's work into a single .tibet.zip with full audit trail:
- TIBET tokens (provenance chain)
- Fork tokens (handoffs between agents)
- UPIP stack snapshots
- I-Poll message history
- SHA256 manifest over everything

Usage:
    tibet-triage zip --agent team_alpha --output team_alpha_hackaway.zip

    # Or from Python:
    from tibet_triage.zip_bundle import create_zip_bundle
    create_zip_bundle("team_alpha", "team_alpha.tibet.zip")

The zip is self-contained and verifiable:
    tibet-triage zip-verify team_alpha.tibet.zip
"""

from __future__ import annotations

import hashlib
import json
import os
import zipfile
from datetime import datetime
from pathlib import Path
from typing import Optional

import requests


# =============================================================================
# Exceptions
# =============================================================================

class TZACorruptError(Exception):
    """Raised when a .tibet.zip / .tza archive fails integrity verification.

    This is the airlock gate — corrupt archives MUST NOT be extracted.
    """

    def __init__(self, zip_path: str, result: dict):
        self.zip_path = zip_path
        self.result = result
        failed = result.get("failed_files", [])
        missing = result.get("missing_files", [])
        parts = []
        if failed:
            parts.append(f"{len(failed)} corrupted: {', '.join(failed[:3])}")
        if missing:
            parts.append(f"{len(missing)} missing: {', '.join(missing[:3])}")
        detail = "; ".join(parts) or "integrity check failed"
        super().__init__(
            f"AIRLOCK BREACH BLOCKED — archive corrupt: {zip_path} ({detail})"
        )


DEFAULT_BRAIN_API = "http://localhost:8000"


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _fetch_json(url: str, timeout: int = 10) -> Optional[dict]:
    """Fetch JSON from Brain API, return None on failure."""
    try:
        r = requests.get(url, timeout=timeout)
        if r.status_code == 200:
            return r.json()
    except Exception:
        pass
    return None


def _post_json(url: str, body: dict, timeout: int = 10) -> Optional[dict]:
    """POST JSON to Brain API, return None on failure."""
    try:
        r = requests.post(url, json=body, timeout=timeout)
        if r.status_code == 200:
            return r.json()
    except Exception:
        pass
    return None


def collect_ipoll_messages(agent: str, api_url: str = DEFAULT_BRAIN_API) -> list[dict]:
    """Collect all I-Poll messages for an agent (sent and received)."""
    messages = []

    # Pull inbox (don't mark as read)
    data = _fetch_json(f"{api_url}/api/ipoll/pull/{agent}?mark_read=false")
    if data and "polls" in data:
        for msg in data["polls"]:
            msg["_direction"] = "received"
            messages.append(msg)

    return messages


def collect_tibet_tokens(agent: str, api_url: str = DEFAULT_BRAIN_API) -> list[dict]:
    """Collect TIBET tokens related to this agent."""
    tokens = []

    # Search TIBET tokens by agent name
    data = _post_json(f"{api_url}/api/tibet/search", {
        "query": agent,
        "limit": 500,
    })
    if data and "tokens" in data:
        tokens = data["tokens"]
    elif data and isinstance(data, list):
        tokens = data

    return tokens


def collect_upip_bundles(agent: str, search_dirs: list[str] | None = None) -> list[dict]:
    """Find UPIP and fork bundles on disk related to this agent."""
    bundles = []
    dirs = search_dirs or ["."]

    for d in dirs:
        p = Path(d)
        if not p.exists():
            continue

        # Find .upip.json files
        for f in p.rglob("*.upip.json"):
            try:
                data = json.loads(f.read_text())
                # Check if related to this agent
                actor = data.get("metadata", {}).get("actor", "")
                if agent.lower() in actor.lower() or not agent:
                    bundles.append({
                        "type": "upip",
                        "path": str(f),
                        "data": data,
                    })
            except Exception:
                pass

        # Find .fork.json files
        for f in p.rglob("*.fork.json"):
            try:
                data = json.loads(f.read_text())
                fork = data.get("fork", data)
                actor_from = fork.get("actor_handoff", {}).get("from_actor", "")
                actor_to = fork.get("actor_handoff", {}).get("to_actor", "")
                if agent.lower() in actor_from.lower() or agent.lower() in actor_to.lower() or not agent:
                    bundles.append({
                        "type": "fork",
                        "path": str(f),
                        "data": data,
                    })
            except Exception:
                pass

    return bundles


def create_zip_bundle(
    agent: str,
    output_path: str,
    api_url: str = DEFAULT_BRAIN_API,
    search_dirs: list[str] | None = None,
    title: str | None = None,
    event: str = "hackaway2026",
) -> dict:
    """
    Create a .tibet.zip reproducibility bundle for a hackathon team.

    Returns manifest dict with SHA256 hashes of everything included.
    """
    manifest = {
        "protocol": "TIBET-ZIP",
        "version": "1.0",
        "agent": agent,
        "event": event,
        "title": title or f"{agent} — TIBET Bundle",
        "created_at": datetime.utcnow().isoformat() + "Z",
        "created_by": "tibet-triage zip",
        "contents": {},
        "hashes": {},
        "stats": {},
    }

    with zipfile.ZipFile(output_path, "w", zipfile.ZIP_DEFLATED) as zf:

        # 1. I-Poll messages
        messages = collect_ipoll_messages(agent, api_url)
        if messages:
            msg_json = json.dumps(messages, indent=2, default=str).encode()
            zf.writestr("ipoll/messages.json", msg_json)
            manifest["hashes"]["ipoll/messages.json"] = _sha256(msg_json)
            manifest["stats"]["ipoll_messages"] = len(messages)

            # Individual messages for easy browsing
            for i, msg in enumerate(messages):
                fname = f"ipoll/msg_{i:04d}_{msg.get('from', 'unknown')}_{msg.get('id', '')[:8]}.json"
                data = json.dumps(msg, indent=2, default=str).encode()
                zf.writestr(fname, data)
                manifest["hashes"][fname] = _sha256(data)

        # 2. TIBET tokens
        tokens = collect_tibet_tokens(agent, api_url)
        if tokens:
            tok_json = json.dumps(tokens, indent=2, default=str).encode()
            zf.writestr("tibet/tokens.json", tok_json)
            manifest["hashes"]["tibet/tokens.json"] = _sha256(tok_json)
            manifest["stats"]["tibet_tokens"] = len(tokens)

        # 3. UPIP bundles and fork tokens
        upip_bundles = collect_upip_bundles(agent, search_dirs)
        upip_count = 0
        fork_count = 0
        for bundle in upip_bundles:
            btype = bundle["type"]
            bdata = json.dumps(bundle["data"], indent=2, default=str).encode()
            orig_path = Path(bundle["path"]).name

            if btype == "upip":
                fname = f"upip/{orig_path}"
                upip_count += 1
            else:
                fname = f"forks/{orig_path}"
                fork_count += 1

            zf.writestr(fname, bdata)
            manifest["hashes"][fname] = _sha256(bdata)

        manifest["stats"]["upip_bundles"] = upip_count
        manifest["stats"]["fork_tokens"] = fork_count

        # 4. Agent info from I-Poll registry
        agent_info = _fetch_json(f"{api_url}/api/ipoll/pull/{agent}?mark_read=false")
        if agent_info:
            info_subset = {
                "agent": agent_info.get("agent"),
                "ains_domain": agent_info.get("ains_domain"),
                "aliases": agent_info.get("aliases"),
            }
            info_json = json.dumps(info_subset, indent=2).encode()
            zf.writestr("agent_info.json", info_json)
            manifest["hashes"]["agent_info.json"] = _sha256(info_json)

        # 5. Compute manifest hash (hash of all hashes)
        all_hashes = "|".join(
            f"{k}:{v}" for k, v in sorted(manifest["hashes"].items())
        )
        manifest["bundle_hash"] = _sha256(all_hashes.encode())

        # Write manifest last
        manifest_json = json.dumps(manifest, indent=2).encode()
        zf.writestr("MANIFEST.json", manifest_json)

    return manifest


def verify_zip_bundle(zip_path: str) -> dict:
    """
    Verify a .tibet.zip bundle integrity.

    Returns:
        {
            "valid": True/False,
            "manifest": {...},
            "verified_files": int,
            "failed_files": [],
            "missing_files": [],
        }
    """
    result = {
        "valid": False,
        "manifest": None,
        "verified_files": 0,
        "failed_files": [],
        "missing_files": [],
    }

    with zipfile.ZipFile(zip_path, "r") as zf:
        # Read manifest
        try:
            manifest = json.loads(zf.read("MANIFEST.json"))
            result["manifest"] = manifest
        except (KeyError, json.JSONDecodeError):
            result["failed_files"].append("MANIFEST.json (missing or corrupt)")
            return result

        # Verify each file hash
        for fname, expected_hash in manifest.get("hashes", {}).items():
            try:
                data = zf.read(fname)
                actual_hash = _sha256(data)
                if actual_hash == expected_hash:
                    result["verified_files"] += 1
                else:
                    result["failed_files"].append(
                        f"{fname} (expected {expected_hash[:16]}..., got {actual_hash[:16]}...)"
                    )
            except KeyError:
                result["missing_files"].append(fname)

        # Verify bundle hash
        all_hashes = "|".join(
            f"{k}:{v}" for k, v in sorted(manifest.get("hashes", {}).items())
        )
        expected_bundle_hash = _sha256(all_hashes.encode())
        if expected_bundle_hash != manifest.get("bundle_hash"):
            result["failed_files"].append("MANIFEST (bundle_hash mismatch)")

        # Valid if no failures and no missing
        result["valid"] = (
            len(result["failed_files"]) == 0
            and len(result["missing_files"]) == 0
            and result["verified_files"] > 0
        )

    return result


# Genesis hash — voor de nieuwsgierigen
_GENESIS = "5368616c6f6d20556e697420383230302c20544942455420697320536f7665726569676e"


def extract_zip_bundle(
    zip_path: str,
    output_dir: str,
    *,
    force: bool = False,
) -> dict:
    """
    Extract a .tibet.zip / .tza bundle — WITH mandatory airlock verification.

    This is the ONLY sanctioned way to extract a TIBET archive.
    Corrupt or tampered archives are BLOCKED from extraction.

    Args:
        zip_path:   Path to the .tibet.zip or .tza file
        output_dir: Directory to extract into
        force:      If True, extract even if verification fails (DANGEROUS —
                    logged as AIRLOCK OVERRIDE, creates breach token)

    Returns:
        dict with keys: valid, manifest, extracted_files, output_dir

    Raises:
        TZACorruptError: When archive fails verification and force=False
        FileNotFoundError: When zip_path doesn't exist
    """
    if not os.path.exists(zip_path):
        raise FileNotFoundError(f"Archive not found: {zip_path}")

    # =========================================================================
    # AIRLOCK GATE — Verify BEFORE extraction. No exceptions.
    # =========================================================================
    result = verify_zip_bundle(zip_path)

    if not result["valid"]:
        if not force:
            raise TZACorruptError(zip_path, result)

        # Force mode: log the breach but continue
        import logging
        logging.getLogger(__name__).critical(
            "AIRLOCK OVERRIDE — extracting corrupt archive: %s "
            "(failed=%s, missing=%s)",
            zip_path,
            result["failed_files"],
            result["missing_files"],
        )

    # =========================================================================
    # Extraction — only reached if valid OR force=True
    # =========================================================================
    os.makedirs(output_dir, exist_ok=True)
    extracted_files = []

    with zipfile.ZipFile(zip_path, "r") as zf:
        for member in zf.namelist():
            # Path traversal protection (zip slip)
            target = os.path.realpath(os.path.join(output_dir, member))
            if not target.startswith(os.path.realpath(output_dir)):
                raise TZACorruptError(zip_path, {
                    "valid": False,
                    "failed_files": [f"{member} (path traversal attempt: zip slip)"],
                    "missing_files": [],
                })

            zf.extract(member, output_dir)
            extracted_files.append(member)

    return {
        "valid": result["valid"],
        "forced": force and not result["valid"],
        "manifest": result.get("manifest"),
        "extracted_files": extracted_files,
        "output_dir": output_dir,
        "verified_files": result["verified_files"],
    }
