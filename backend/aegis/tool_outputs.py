"""Bounded, detached tool data without invoking result-controlled serializers."""

from __future__ import annotations

import math
import json
from typing import Any

MAX_OUTPUT_BYTES = 65536
MAX_OUTPUT_NODES = 2048
MAX_OUTPUT_DEPTH = 16
MAX_INSPECTION_BYTES = MAX_OUTPUT_BYTES * 3 + 2


def snapshot_tool_output(value: Any) -> tuple[Any, str]:
    """Accept exact JSON data types or UTF-8 bytes; inspect keys as well as values.

    Refuse opaque objects, subclass hooks, cycles, invalid Unicode and over-budget
    results rather than scanning only a prefix. Return a detached delivery value.
    """
    parts: list[str] = []
    values: list[str] = []
    ancestors: set[int] = set()
    nodes = size = 0

    def text(part: str, *, key: bool = False) -> None:
        nonlocal size
        if len(part) > MAX_OUTPUT_BYTES:
            raise ValueError("Tool output exceeds inspection budget")
        size += len(part.encode("utf-8")) + 1
        if size > MAX_OUTPUT_BYTES:
            raise ValueError("Tool output exceeds inspection budget")
        parts.append(part)
        if not key:
            values.append(part)

    def copy(item: Any, depth: int, *, key: bool = False) -> Any:
        nonlocal nodes
        nodes += 1
        if nodes > MAX_OUTPUT_NODES or depth > MAX_OUTPUT_DEPTH:
            raise ValueError("Tool output exceeds structural inspection budget")
        kind = type(item)
        if kind is str:
            text(item, key=key)
            return item
        if kind is bytes and depth == 0:
            if len(item) > MAX_OUTPUT_BYTES:
                raise ValueError("Tool output exceeds inspection budget")
            text(item.decode("utf-8"))
            return item
        if item is None or kind is bool or kind is int or kind is float:
            if kind is float and not math.isfinite(item):
                raise ValueError("Tool output contains non-finite data")
            text(str(item))
            return item
        if kind is not list and kind is not dict:
            raise TypeError("Tool output requires exact JSON types or UTF-8 bytes")
        if id(item) in ancestors:
            raise ValueError("Cyclic tool output is unsupported")
        ancestors.add(id(item))
        try:
            if kind is list:
                return [copy(child, depth + 1) for child in item]
            result = {}
            for key, child in item.items():
                if type(key) is not str:
                    raise TypeError("Tool output keys must be strings")
                copy(key, depth + 1, key=True)
                result[key] = copy(child, depth + 1)
            return result
        finally:
            ancestors.remove(id(item))

    snapshot = copy(value, 0)
    canonical = json.dumps(snapshot.decode("utf-8") if type(snapshot) is bytes else snapshot,
                           ensure_ascii=False, allow_nan=False, separators=(",", ":"))
    if len(canonical.encode("utf-8")) > MAX_OUTPUT_BYTES:
        raise ValueError("Serialized tool output exceeds inspection budget")
    # Preserve structure and also cover simple split-value reassembly. This cannot
    # predict arbitrary downstream transformations; delivered data remains tainted.
    return snapshot, "\n".join((canonical, "\n".join(parts), "".join(values)))
