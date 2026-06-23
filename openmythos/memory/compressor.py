"""Conversation compression for long-running agent loops.

Tool output can make the chat history grow past model context limits. This
module keeps the system prompt and latest turns intact, while summarizing older
turns into a compact "compressed history" message.
"""

from __future__ import annotations

import asyncio
from typing import List, Optional

from openmythos.llm.client import LLMClient

_RECENT_WINDOW = 20
_COMPRESS_TRIGGER = 50
_RAG_BLOCK_MAX = 3000

COMPRESS_SYSTEM = """\
You are a memory compressor for an AI Red Team agent.
Summarise the following sequence of agent actions and tool outputs into a compact,
information-dense paragraph.

Preserve ALL of the following if present:
- Every tool called and its key result
- Discovered IPs, hostnames, services, versions
- Found credentials or hashes
- Vulnerabilities confirmed or ruled out
- Current access level or shell status
- What has been tried and failed (to avoid re-trying)

Be factual and terse. Output only the summary, no preamble.
"""

COMPRESS_USER_TMPL = """\
Compress this agent history segment ({n} messages) into a dense summary:

{history}
"""

class ContextCompressor:
    """Summarize older conversation turns when history gets too long."""

    def __init__(self, llm: LLMClient) -> None:
        """Store the LLM used for compression summaries."""
        self.llm = llm
        self._compressions = 0

    async def maybe_compress(self, messages: List[dict]) -> List[dict]:
        """Compress old messages only after the trigger threshold is reached."""
        if len(messages) <= _COMPRESS_TRIGGER:
            return messages

        # Keep the system prompt and the most recent window verbatim. The
        # middle segment is where old tool noise accumulates.
        system = messages[0]
        recent = messages[-_RECENT_WINDOW:]
        to_squash = messages[1: -_RECENT_WINDOW]

        if not to_squash:
            return messages

        summary = await self._summarise(to_squash)
        self._compressions += 1

        summary_msg = {
            "role": "user",
            "content": (
                f"[COMPRESSED HISTORY compression #{self._compressions}]\n"
                f"{summary}\n"
                f"[END COMPRESSED HISTORY continue from current state above]"
            ),
        }
        return [system, summary_msg] + recent

    async def _summarise(self, messages: List[dict]) -> str:
        """Turn mixed user/assistant/tool messages into a terse history prompt."""
        lines: List[str] = []
        for msg in messages:
            role = msg.get("role", "?")
            content = msg.get("content") or ""

            if role == "tool":
                # Tool outputs are the most important facts to preserve, but
                # they can be huge. A bounded snippet gives the compressor
                # enough signal without building another massive prompt.
                name = msg.get("name", "tool")
                snippet = str(content)[:600]
                lines.append(f"[TOOL:{name}] {snippet}")
            elif role == "assistant":
                tcs = msg.get("tool_calls", [])
                if tcs:
                    for tc in tcs:
                        fn = tc.get("function", {})
                        name = fn.get("name", "?")
                        args = fn.get("arguments", "{}")[:200]
                        lines.append(f"[CALL:{name}] {args}")
                elif content:
                    lines.append(f"[AGENT] {str(content)[:300]}")
            elif role == "user" and content:
                snippet = str(content)[:200]
                lines.append(f"[USER] {snippet}")

        history_text = "\n".join(lines)
        prompt = COMPRESS_USER_TMPL.format(n=len(messages), history=history_text)
        resp = await self.llm.complete(prompt, system=COMPRESS_SYSTEM)
        return resp.strip() or "(no summary produced)"

    def inject_rag(self, messages: List[dict], rag_block: str) -> List[dict]:
        """Insert recalled memories directly after the system prompt."""
        if not rag_block:
            return messages

        rag_block = rag_block[:_RAG_BLOCK_MAX]
        rag_msg = {
            "role": "user",
            "content": rag_block,
        }

        if len(messages) > 1 and "[RELEVANT MEMORIES" in (messages[1].get("content") or ""):
            return [messages[0], rag_msg] + messages[2:]

        return [messages[0], rag_msg] + messages[1:]

    @property
    def compressions_done(self) -> int:
        """Return how many times this compressor has rewritten the history."""
        return self._compressions
