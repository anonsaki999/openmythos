"""Lightweight vulnerability knowledge graph used by Super Analysis."""

from __future__ import annotations

import json
import shutil
import uuid
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional

_KG_PATH = Path.home() / ".openmythos" / "kg.json"
_LEGACY_KG_PATH = Path.home() / ".socrates-kit" / "kg.json"

RELATIONSHIP_TYPES = [
    "enables",
    "amplifies",
    "prerequisite_for",
    "combines_with",
    "bypasses",
    "leads_to",
    "escalates_via",
]

def _now() -> str:
    """Return an ISO UTC timestamp for graph records."""
    return datetime.utcnow().isoformat()

class VulnNode:
    """A vulnerability finding stored as a graph node."""

    def __init__(
        self,
        file: str,
        vuln_type: str,
        severity: str,
        description: str,
        line_range: str = "",
        cve: str = "",
        poc: str = "",
        node_id: str = "",
    ) -> None:
        """Create a vulnerability node with optional CVE/PoC metadata."""
        self.id = node_id or str(uuid.uuid4())
        self.file = file
        self.vuln_type = vuln_type
        self.severity = severity.upper()
        self.description = description
        self.line_range = line_range
        self.cve = cve
        self.poc = poc
        self.created_at = _now()

    def to_dict(self) -> dict:
        """Serialize the node for ``kg.json``."""
        return {
            "id": self.id,
            "file": self.file,
            "vuln_type": self.vuln_type,
            "severity": self.severity,
            "description": self.description,
            "line_range": self.line_range,
            "cve": self.cve,
            "poc": self.poc,
            "created_at": self.created_at,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "VulnNode":
        """Rehydrate a node from the persisted graph file."""
        return cls(
            file=d.get("file", ""),
            vuln_type=d.get("vuln_type", ""),
            severity=d.get("severity", "UNKNOWN"),
            description=d.get("description", ""),
            line_range=d.get("line_range", ""),
            cve=d.get("cve", ""),
            poc=d.get("poc", ""),
            node_id=d.get("id", ""),
        )

    def to_prompt_str(self) -> str:
        """Render one compact node line for LLM graph prompts."""
        return (
            f"[{self.id[:8]}] {self.severity} | {self.vuln_type} | {self.file}"
            + (f":{self.line_range}" if self.line_range else "")
            + f"\n  {self.description}"
            + (f"\n  CVE: {self.cve}" if self.cve else "")
        )

class VulnEdge:
    """A directed relationship between two vulnerability nodes."""

    def __init__(
        self,
        from_id: str,
        to_id: str,
        rel_type: str,
        description: str,
        edge_id: str = "",
    ) -> None:
        """Create an edge such as ``enables`` or ``prerequisite_for``."""
        self.id = edge_id or str(uuid.uuid4())
        self.from_id = from_id
        self.to_id = to_id
        self.rel_type = rel_type
        self.description = description
        self.created_at = _now()

    def to_dict(self) -> dict:
        """Serialize the edge for ``kg.json``."""
        return {
            "id": self.id,
            "from_id": self.from_id,
            "to_id": self.to_id,
            "rel_type": self.rel_type,
            "description": self.description,
            "created_at": self.created_at,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "VulnEdge":
        """Rehydrate an edge from the persisted graph file."""
        return cls(
            from_id=d.get("from_id", ""),
            to_id=d.get("to_id", ""),
            rel_type=d.get("rel_type", ""),
            description=d.get("description", ""),
            edge_id=d.get("id", ""),
        )

class KnowledgeGraph:
    """Persistent in-memory graph for vulnerability chaining analysis."""

    def __init__(self, path: Path = _KG_PATH, session_id: str = "") -> None:
        """Load an existing graph file or start with an empty graph."""
        self.path = path
        if self.path == _KG_PATH and not self.path.exists() and _LEGACY_KG_PATH.exists():
            self.path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(_LEGACY_KG_PATH, self.path)
        self.session_id = session_id
        self._nodes: Dict[str, VulnNode] = {}
        self._edges: List[VulnEdge] = []
        self._load()

    def _load(self) -> None:
        """Load nodes and edges, tolerating corrupt or missing graph files."""
        if self.path.exists():
            try:
                data = json.loads(self.path.read_text())
                for nd in data.get("nodes", []):
                    n = VulnNode.from_dict(nd)
                    self._nodes[n.id] = n
                self._edges = [VulnEdge.from_dict(e) for e in data.get("edges", [])]
            except Exception:
                self._nodes = {}
                self._edges = []

    def _save(self) -> None:
        """Persist the graph to disk after each mutation."""
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(
            json.dumps(
                {
                    "version": "1.0",
                    "session_id": self.session_id,
                    "nodes": [n.to_dict() for n in self._nodes.values()],
                    "edges": [e.to_dict() for e in self._edges],
                },
                indent=2,
            )
        )

    def clear(self) -> None:
        """Remove all nodes and edges from the graph."""
        self._nodes = {}
        self._edges = []
        self._save()

    def add_node(self, node: VulnNode) -> str:
        """Add or replace a vulnerability node and return its id."""
        self._nodes[node.id] = node
        self._save()
        return node.id

    def add_edge(self, edge: VulnEdge) -> str:
        """Append a relationship edge and return its id."""
        self._edges.append(edge)
        self._save()
        return edge.id

    def get_node(self, node_id: str) -> Optional[VulnNode]:
        """Look up a vulnerability node by id."""
        return self._nodes.get(node_id)

    def all_nodes(self) -> List[VulnNode]:
        """Return all graph nodes as a list."""
        return list(self._nodes.values())

    def all_edges(self) -> List[VulnEdge]:
        """Return all graph edges as a list."""
        return list(self._edges)

    def edges_from(self, node_id: str) -> List[VulnEdge]:
        """Return outgoing edges from ``node_id``."""
        return [e for e in self._edges if e.from_id == node_id]

    def edges_to(self, node_id: str) -> List[VulnEdge]:
        """Return incoming edges into ``node_id``."""
        return [e for e in self._edges if e.to_id == node_id]

    @property
    def node_count(self) -> int:
        """Number of vulnerability nodes."""
        return len(self._nodes)

    @property
    def edge_count(self) -> int:
        """Number of relationship edges."""
        return len(self._edges)

    def to_prompt_str(self, max_nodes: int = 60) -> str:
        """Render a bounded graph summary for attack-chain synthesis prompts."""
        lines = [
            f"VULNERABILITY KNOWLEDGE GRAPH ({self.node_count} vulns, {self.edge_count} relationships)",
            "",
            "NODES (vulnerabilities):",
        ]
        nodes = list(self._nodes.values())
        severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
        nodes.sort(key=lambda n: severity_order.get(n.severity, 5))
        for n in nodes[:max_nodes]:
            lines.append(f"  {n.to_prompt_str()}")
        if len(nodes) > max_nodes:
            lines.append(f"  ... and {len(nodes) - max_nodes} more nodes")

        lines.append("")
        lines.append("EDGES (relationships):")
        for e in self._edges[:200]:
            frm = self._nodes.get(e.from_id)
            to = self._nodes.get(e.to_id)
            frm_label = f"{frm.vuln_type}@{frm.file.split('/')[-1]}" if frm else e.from_id[:8]
            to_label = f"{to.vuln_type}@{to.file.split('/')[-1]}" if to else e.to_id[:8]
            lines.append(f"  [{e.from_id[:8]}] {frm_label} --[{e.rel_type}]--> [{e.to_id[:8]}] {to_label}")
            lines.append(f"    {e.description}")
        return "\n".join(lines)

    def find_chains(self, min_length: int = 2, max_length: int = 8) -> List[List[str]]:
        """Find simple directed paths through the graph.

        This is a local graph utility used as a fallback or inspection helper;
        the main Super Analysis mode still asks the LLM to synthesize the final
        chain narratives.
        """
        from collections import defaultdict, deque
        adjacency: Dict[str, List[str]] = defaultdict(list)
        for e in self._edges:
            adjacency[e.from_id].append(e.to_id)

        chains: List[List[str]] = []
        visited_chains: set = set()

        for start_id in self._nodes:
            queue: deque = deque([[start_id]])
            while queue:
                path = queue.popleft()
                current = path[-1]
                if len(path) >= min_length:
                    chain_key = tuple(path)
                    if chain_key not in visited_chains:
                        visited_chains.add(chain_key)
                        chains.append(list(path))
                if len(path) < max_length:
                    for neighbor in adjacency.get(current, []):
                        if neighbor not in path:
                            queue.append(path + [neighbor])

        chains.sort(key=lambda c: -len(c))
        return chains[:50]
