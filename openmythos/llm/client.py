"""OpenAI-compatible LLM client wrappers.

This module deliberately hides the OpenAI SDK details from the rest of the
project. Agent loops work with simple ``ChatResponse`` and ``ToolCall`` objects,
whether the backing provider is OpenAI, Ollama, vLLM, LM Studio, or any other
compatible endpoint.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, AsyncIterator, Optional

import openai

from openmythos.config import AppConfig

@dataclass
class ToolCall:
    """Normalized function/tool call returned by a chat model."""

    id: str
    name: str
    args: dict

    def to_openai_dict(self) -> dict:
        """Convert back into OpenAI chat message format for tool responses."""
        return {
            "id": self.id,
            "type": "function",
            "function": {
                "name": self.name,
                "arguments": json.dumps(self.args),
            },
        }

@dataclass
class ChatResponse:
    """Non-streaming chat result used by routing and simple completions."""

    content: str
    tool_calls: list[ToolCall] = field(default_factory=list)
    finish_reason: str = "stop"

class LLMClient:
    """Small async facade over ``openai.AsyncOpenAI``."""

    def __init__(self, cfg: AppConfig) -> None:
        """Create an SDK client from the configured compatible endpoint."""
        self.cfg = cfg
        self.client = openai.AsyncOpenAI(
            base_url = cfg.llm.base_url,
            api_key = cfg.llm.api_key or "sk-placeholder",
            timeout = cfg.llm.timeout,
        )

    async def chat(
        self,
        messages: list[dict],
        tools: Optional[list[dict]] = None,
        stream: bool = False,
    ) -> ChatResponse:
        """Run one non-streaming chat completion.

        Tool schemas are optional. When provided, the model may return function
        calls, which are parsed into normalized ``ToolCall`` values.
        """
        kwargs: dict[str, Any] = {
            "model": self.cfg.llm.model,
            "messages": messages,
            "temperature": self.cfg.llm.temperature,
            "max_tokens": self.cfg.llm.max_tokens,
        }
        if tools:
            kwargs["tools"] = tools
            kwargs["tool_choice"] = "auto"

        resp = await self.client.chat.completions.create(**kwargs)
        msg = resp.choices[0].message

        tool_calls = []
        if msg.tool_calls:
            for tc in msg.tool_calls:
                try:
                    args = json.loads(tc.function.arguments or "{}")
                except json.JSONDecodeError:
                    args = {}
                tool_calls.append(
                    ToolCall(id=tc.id, name=tc.function.name, args=args)
                )

        return ChatResponse(
            content = msg.content or "",
            tool_calls = tool_calls,
            finish_reason = resp.choices[0].finish_reason or "stop",
        )

    async def chat_stream(
        self,
        messages: list[dict],
        tools: Optional[list[dict]] = None,
    ) -> AsyncIterator[str | ToolCall]:
        """Stream assistant text chunks and yield completed tool calls.

        OpenAI-compatible streaming sends function-call arguments in small
        fragments. The ``tc_accum`` map rebuilds each call by index and yields
        it only after the stream ends, when the JSON arguments are complete.
        """
        kwargs: dict[str, Any] = {
            "model": self.cfg.llm.model,
            "messages": messages,
            "temperature": self.cfg.llm.temperature,
            "max_tokens": self.cfg.llm.max_tokens,
            "stream": True,
        }
        if tools:
            kwargs["tools"] = tools
            kwargs["tool_choice"] = "auto"

        tc_accum: dict[int, dict] = {}

        async with await self.client.chat.completions.create(**kwargs) as stream:
            async for chunk in stream:
                delta = chunk.choices[0].delta if chunk.choices else None
                if delta is None:
                    continue

                if delta.content:
                    yield delta.content

                if delta.tool_calls:
                    for tc_delta in delta.tool_calls:
                        idx = tc_delta.index
                        if idx not in tc_accum:
                            tc_accum[idx] = {
                                "id": "",
                                "name": "",
                                "arguments": "",
                            }
                        if tc_delta.id:
                            tc_accum[idx]["id"] += tc_delta.id
                        if tc_delta.function:
                            if tc_delta.function.name:
                                tc_accum[idx]["name"] += tc_delta.function.name
                            if tc_delta.function.arguments:
                                tc_accum[idx]["arguments"] += tc_delta.function.arguments

            for idx in sorted(tc_accum):
                tc = tc_accum[idx]
                try:
                    args = json.loads(tc["arguments"] or "{}")
                except json.JSONDecodeError:
                    args = {"raw": tc["arguments"]}
                yield ToolCall(id=tc["id"], name=tc["name"], args=args)

    async def complete(self, prompt: str, system: str = "") -> str:
        """Convenience helper for one-shot text completion."""
        messages: list[dict] = []
        if system:
            messages.append({"role": "system", "content": system})
        messages.append({"role": "user", "content": prompt})
        resp = await self.chat(messages)
        return resp.content

    async def complete_json(self, prompt: str, system: str = "") -> dict:
        """Ask for JSON and parse either raw JSON or a fenced JSON block."""
        content = await self.complete(prompt, system=system)

        if "```" in content:
            for block in content.split("```"):
                block = block.strip()
                if block.startswith("json"):
                    block = block[4:].strip()
                try:
                    return json.loads(block)
                except (json.JSONDecodeError, ValueError):
                    pass

        try:
            return json.loads(content)
        except (json.JSONDecodeError, ValueError):
            return {}
