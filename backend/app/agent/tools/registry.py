"""Declarative tool registry, schema exporter, and validated dispatch."""

import time
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum
import sqlite3

from pydantic import BaseModel, Field, ValidationError

from app.models import EvidenceClassification, SecurityEventResponse


class ToolCategory(str, Enum):
    """Execution category enforced by the orchestrator and policy engine."""

    READ_ONLY = "read_only"
    SIMULATED_ACTION = "simulated_action"
    VERIFICATION = "verification"


class EvidenceDraft(BaseModel):
    """Normalized finding emitted by a tool before deduplicated persistence."""

    source_tool: str
    structured_finding: dict[str, object]
    classification: EvidenceClassification
    deduplication_key: str


class ToolResult(BaseModel):
    """Structured output returned from a single tool execution."""

    success: bool
    tool_name: str
    data: dict[str, object] = Field(default_factory=dict)
    error: str | None = None
    evidence_drafts: list[EvidenceDraft] = Field(default_factory=list)
    duration_ms: int = 0


@dataclass
class ToolExecutionContext:
    """Runtime context passed to tool handlers."""

    conn: sqlite3.Connection
    investigation_id: str
    event: SecurityEventResponse


@dataclass
class ToolSpec:
    """Registered tool metadata and handler."""

    name: str
    description: str
    args_model: type[BaseModel]
    category: ToolCategory
    handler: Callable[[BaseModel, ToolExecutionContext], ToolResult]


def _inline_json_schema(schema: dict[str, object]) -> dict[str, object]:
    """Convert Pydantic JSON schema into a clean flat schema compatible with Gemini."""
    defs = schema.get("$defs", {})

    def _clean(node: object) -> object:
        if isinstance(node, list):
            return [_clean(item) for item in node]
        if not isinstance(node, dict):
            return node

        if "$ref" in node and isinstance(defs, dict):
            ref_name = str(node["$ref"]).split("/")[-1]
            if ref_name in defs:
                return _clean(defs[ref_name])

        if "anyOf" in node and isinstance(node["anyOf"], list):
            non_null = [
                opt for opt in node["anyOf"]
                if not (isinstance(opt, dict) and opt.get("type") == "null")
            ]
            if len(non_null) == 1:
                merged = dict(_clean(non_null[0]))  # type: ignore[arg-type]
                if "description" in node and "description" not in merged:
                    merged["description"] = node["description"]
                return merged

        cleaned: dict[str, object] = {}
        allowed_keys = {"type", "description", "properties", "required", "enum", "items"}
        for key, value in node.items():
            if key not in allowed_keys:
                continue
            if key == "properties" and isinstance(value, dict):
                cleaned[key] = {k: _clean(v) for k, v in value.items()}
            elif key == "items":
                cleaned[key] = _clean(value)
            else:
                cleaned[key] = value
        return cleaned

    result = _clean(schema)
    assert isinstance(result, dict)
    if "type" not in result:
        result["type"] = "object"
    return result


@dataclass
class ToolRegistry:
    """Registry holding all investigation, containment, and verification tools."""

    _tools: dict[str, ToolSpec] = field(default_factory=dict)

    def register(self, spec: ToolSpec) -> None:
        """Register a tool specification by unique name."""
        if spec.name in self._tools:
            raise ValueError(f"Duplicate tool registration: {spec.name}")
        self._tools[spec.name] = spec

    def get(self, name: str) -> ToolSpec | None:
        """Retrieve a tool specification by name."""
        return self._tools.get(name)

    def list_tools(self) -> list[ToolSpec]:
        """Return all registered tool specifications."""
        return list(self._tools.values())

    def list_gemini_declarations(self) -> list[dict[str, object]]:
        """Export tool definitions in Gemini functionDeclarations format."""
        declarations: list[dict[str, object]] = []
        for spec in self._tools.values():
            raw_schema = spec.args_model.model_json_schema()
            declarations.append(
                {
                    "name": spec.name,
                    "description": spec.description,
                    "parameters": _inline_json_schema(raw_schema),
                }
            )
        return declarations

    def validate_args(self, name: str, raw_args: dict[str, object]) -> tuple[BaseModel | None, str | None]:
        """Validate raw LLM tool arguments against the tool's Pydantic schema."""
        spec = self._tools.get(name)
        if spec is None:
            return None, f"Unknown tool '{name}'."
        try:
            validated = spec.args_model.model_validate(raw_args)
            return validated, None
        except ValidationError as exc:
            return None, f"Invalid arguments for tool '{name}': {exc.errors()}"

    def execute_validated(
        self,
        spec: ToolSpec,
        validated_args: BaseModel,
        ctx: ToolExecutionContext,
        *,
        allow_simulated_action: bool = False,
    ) -> ToolResult:
        """Execute a validated tool while enforcing category guards."""
        if spec.category == ToolCategory.SIMULATED_ACTION and not allow_simulated_action:
            return ToolResult(
                success=False,
                tool_name=spec.name,
                error="Simulated action execution blocked: policy approval is required.",
            )

        start = time.perf_counter()
        try:
            result = spec.handler(validated_args, ctx)
        except Exception as exc:  # noqa: BLE001
            elapsed_ms = int((time.perf_counter() - start) * 1000)
            return ToolResult(
                success=False,
                tool_name=spec.name,
                error=f"Tool execution failed: {exc}",
                duration_ms=elapsed_ms,
            )

        result.duration_ms = int((time.perf_counter() - start) * 1000)
        return result
