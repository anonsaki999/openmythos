"""Local RAG-style memory store.

This is intentionally small and dependency-free: memories live in a JSON file
under ``~/.openmythos`` and recall uses token overlap plus recency weighting.
It is not a vector database, but it gives the agent useful continuity between
sessions without requiring embeddings or an external service.
"""

from __future__ import annotations

import json
import math
import re
import shutil
import uuid
from collections import defaultdict
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional

MEMORY_TYPES = [
    "experience",
    "finding",
    "credential",
    "host",
    "cve",
    "tool_tip",
]

_RAG_PATH = Path.home() / ".openmythos" / "rag.json"
_LEGACY_RAG_PATH = Path.home() / ".socrates-kit" / "rag.json"
_MAX_SUMMARY_LEN = 300

def _now() -> str:
    """Return an ISO UTC timestamp for memory metadata."""
    return datetime.utcnow().isoformat()

def _tokenize(text: str) -> List[str]:
    """Normalize text into searchable tokens for simple lexical recall."""
    text = text.lower()
    tokens = re.findall(r"[a-z0-9_\-\.]{2,}", text)
    stopwords = {
        "the", "a", "an", "is", "in", "on", "at", "to", "for",
        "of", "and", "or", "not", "this", "that", "was", "be",
        "has", "have", "with", "from", "by", "it", "its",
    }
    return [t for t in tokens if t not in stopwords]

def _score(memory: dict, query_tokens: List[str], now_ts: float) -> float:
    """Score one memory by token overlap, freshness, and memory type priority."""
    mem_text = " ".join([
        memory.get("content", ""),
        memory.get("summary", ""),
        " ".join(memory.get("metadata", {}).get("tags", [])),
        memory.get("metadata", {}).get("target", ""),
        memory.get("metadata", {}).get("category", ""),
    ]).lower()
    mem_tokens = set(_tokenize(mem_text))

    if not query_tokens:
        overlap = 0.0
    else:
        matched = sum(1 for t in query_tokens if t in mem_tokens)
        overlap = matched / len(query_tokens)

    try:
        mem_ts = datetime.fromisoformat(
            memory.get("metadata", {}).get("timestamp", _now())
        ).timestamp()
        age_days = (now_ts - mem_ts) / 86_400
        recency = math.exp(-age_days / 30)
    except Exception:
        recency = 0.5

    priority = {"host": 1.2, "credential": 1.1, "finding": 1.0}.get(
        memory.get("type", "experience"), 0.9
    )

    return (overlap * 0.7 + recency * 0.3) * priority

class RAGStore:
    """Persistent JSON-backed memory store used across OpenMythos sessions."""

    def __init__(self, path: Path = _RAG_PATH) -> None:
        """Load existing memories from ``path`` if present."""
        self.path = path
        if self.path == _RAG_PATH and not self.path.exists() and _LEGACY_RAG_PATH.exists():
            self.path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(_LEGACY_RAG_PATH, self.path)
        self._memories: List[dict] = []
        self._load()

    def _load(self) -> None:
        """Load memories from disk, falling back to an empty list on errors."""
        if self.path.exists():
            try:
                data = json.loads(self.path.read_text())
                self._memories = data.get("memories", [])
            except Exception:
                self._memories = []
        else:
            self._memories = []

    def _save(self) -> None:
        """Persist all memories to disk."""
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(
            json.dumps({"version": "1.0", "memories": self._memories}, indent=2)
        )

    def add(
        self,
        type: str,
        content: str,
        metadata: Optional[dict] = None,
        summary: Optional[str] = None,
    ) -> str:
        """Add a memory and return its generated id."""
        if type not in MEMORY_TYPES:
            type = "experience"
        meta = metadata or {}
        meta.setdefault("timestamp", _now())
        mem = {
            "id": str(uuid.uuid4()),
            "type": type,
            "content": content,
            "summary": summary or content[:_MAX_SUMMARY_LEN],
            "metadata": meta,
        }
        self._memories.append(mem)
        self._save()
        return mem["id"]

    def delete(self, memory_id: str) -> bool:
        """Delete a memory by id; return whether anything changed."""
        before = len(self._memories)
        self._memories = [m for m in self._memories if m["id"] != memory_id]
        if len(self._memories) < before:
            self._save()
            return True
        return False

    def clear(self, type: Optional[str] = None) -> int:
        """Clear all memories or only memories of a given type."""
        if type is None:
            count = len(self._memories)
            self._memories = []
        else:
            before = len(self._memories)
            self._memories = [m for m in self._memories if m.get("type") != type]
            count = before - len(self._memories)
        self._save()
        return count

    def update_summary(self, memory_id: str, summary: str) -> None:
        """Replace the summary for one memory, truncated to display length."""
        for m in self._memories:
            if m["id"] == memory_id:
                m["summary"] = summary[:_MAX_SUMMARY_LEN]
                self._save()
                return

    def recall(
        self,
        query: str,
        top_k: int = 6,
        type_filter: Optional[str] = None,
    ) -> List[dict]:
        """Recall the highest-scoring memories for a query."""
        candidates = self._memories
        if type_filter:
            candidates = [m for m in candidates if m.get("type") == type_filter]
        if not candidates:
            return []

        query_tokens = _tokenize(query)
        now_ts = datetime.utcnow().timestamp()

        scored = [
            (m, _score(m, query_tokens, now_ts))
            for m in candidates
        ]
        scored.sort(key=lambda x: x[1], reverse=True)
        return [m for m, _ in scored[:top_k]]

    def get_all(self, type_filter: Optional[str] = None) -> List[dict]:
        """Return all memories, optionally filtered by type."""
        if type_filter:
            return [m for m in self._memories if m.get("type") == type_filter]
        return list(self._memories)

    def get_by_id(self, memory_id: str) -> Optional[dict]:
        """Find a memory by id."""
        for m in self._memories:
            if m["id"] == memory_id:
                return m
        return None

    @property
    def count(self) -> int:
        """Total number of stored memories."""
        return len(self._memories)

    def type_counts(self) -> Dict[str, int]:
        """Return counts grouped by memory type."""
        counts: Dict[str, int] = defaultdict(int)
        for m in self._memories:
            counts[m.get("type", "?")] += 1
        return dict(counts)

    def get_nodes(self) -> List[dict]:
        """Return compromised host memories newest-first."""
        hosts = [m for m in self._memories if m.get("type") == "host"]
        hosts.sort(
            key=lambda m: m.get("metadata", {}).get("timestamp", ""),
            reverse=True,
        )
        return hosts

    def add_compromised_host(
        self,
        ip: str,
        hostname: str = "",
        os: str = "",
        access_level: str = "unknown",
        credentials: Optional[dict] = None,
        services: Optional[List[str]] = None,
        session_id: str = "",
        notes: str = "",
    ) -> str:
        """Store a compromised host record for the Nodes dashboard."""
        content = (
            f"Compromised host: {ip}\n"
            f"Hostname: {hostname or 'unknown'}\n"
            f"OS: {os or 'unknown'}\n"
            f"Access level: {access_level}\n"
        )
        if credentials:
            content += f"Credentials: {json.dumps(credentials)}\n"
        if services:
            content += f"Services: {', '.join(services)}\n"
        if notes:
            content += f"Notes: {notes}\n"

        summary = f"[{access_level.upper()}] {ip} {hostname or ''} {os or ''}".strip()
        return self.add(
            type = "host",
            content = content,
            summary = summary,
            metadata = {
                "ip": ip,
                "hostname": hostname,
                "os": os,
                "access_level": access_level,
                "credentials": credentials or {},
                "services": services or [],
                "session_id": session_id,
                "timestamp": _now(),
                "tags": ["nodes", ip, access_level],
            },
        )

    def ingest_from_completion(
        self,
        args: dict,
        goal_dict: dict,
        session_id: str = "",
    ) -> None:
        """Extract reusable memories from a final ``mark_goal_complete`` report.

        Completion reports are mined for three kinds of long-term context:
        general experience, credentials/secrets if evidence mentions them, and
        compromised hosts if IP addresses appear in evidence.
        """
        report = args.get("report", "")
        evidence = args.get("evidence", "")
        objectives = args.get("achieved_objectives", [])
        target = goal_dict.get("target", "")
        category = goal_dict.get("attack_category", "")

        exp_content = (
            f"Session summary for target: {target}\n"
            f"Category: {category}\n"
            f"Objectives achieved: {'; '.join(objectives)}\n\n"
            f"Report:\n{report[:2000]}\n\n"
            f"Evidence:\n{evidence[:1000]}"
        )
        self.add(
            type = "experience",
            content = exp_content,
            summary = f"[{category}] {target}: {'; '.join(objectives)}"[:_MAX_SUMMARY_LEN],
            metadata = {
                "session_id": session_id,
                "target": target,
                "category": category,
                "timestamp": _now(),
                "tags": _tokenize(f"{target} {category} {' '.join(objectives)}")[:10],
            },
        )

        if any(kw in evidence.lower() for kw in ["password", "hash", "token", "key", "credential", "secret"]):
            self.add(
                type = "credential",
                content = f"Target: {target}\n{evidence[:1500]}",
                summary = f"Credentials from {target}"[:_MAX_SUMMARY_LEN],
                metadata = {
                    "session_id": session_id,
                    "target": target,
                    "timestamp": _now(),
                    "tags": ["credential", target],
                },
            )

        ip_pattern = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
        ips = set(ip_pattern.findall(evidence))
        access_keywords = {
            "root": "root",
            "system": "SYSTEM",
            "admin": "admin",
            "shell": "shell",
            "rce": "RCE",
        }
        detected_access = "unknown"
        for kw, label in access_keywords.items():
            if kw in evidence.lower() or kw in report.lower():
                detected_access = label
                break

        for ip in list(ips)[:5]:
            self.add_compromised_host(
                ip = ip,
                access_level = detected_access,
                session_id = session_id,
                notes = f"Auto-extracted from session completion.\n{evidence[:300]}",
            )

    def dump_to_file(self, path: str) -> int:
        """Export all memories to a JSON file and return the count."""
        p = Path(path)
        p.write_text(
            json.dumps({"version": "1.0", "memories": self._memories}, indent=2)
        )
        return len(self._memories)

    def import_from_file(self, path: str, merge: bool = True) -> int:
        """Import memories from JSON, optionally merging by id."""
        data = json.loads(Path(path).read_text())
        imported = data.get("memories", [])
        if not merge:
            self._memories = imported
        else:
            existing_ids = {m["id"] for m in self._memories}
            added = [m for m in imported if m["id"] not in existing_ids]
            self._memories.extend(added)
            imported = added
        self._save()
        return len(imported)

    def format_for_prompt(self, memories: List[dict]) -> str:
        """Format recalled memories as a compact prompt block."""
        if not memories:
            return ""
        lines = ["[RELEVANT MEMORIES FROM PAST SESSIONS]"]
        for i, m in enumerate(memories, 1):
            ts = m.get("metadata", {}).get("timestamp", "?")[:10]
            typ = m.get("type", "?").upper()
            summ = m.get("summary", "")[:200]
            lines.append(f"[{i}] {ts} [{typ}] {summ}")
        lines.append("[END MEMORIES]")
        return "\n".join(lines)
