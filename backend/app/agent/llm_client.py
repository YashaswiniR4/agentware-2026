"""LLM reasoner interface and Google Gemini function-calling integration."""

import json
import logging
import os
import re
import ssl
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

import httpx

from app.models import SecurityEventResponse

logger = logging.getLogger(__name__)


class LLMConfigurationError(RuntimeError):
    """Raised when required LLM provider environment variables are missing or invalid."""


class LLMExecutionError(RuntimeError):
    """Raised when an LLM API request fails or times out."""


@dataclass
class PlannedToolCall:
    """Single function call requested by the reasoner."""

    name: str
    arguments: dict[str, object]
    thought_signature: str | None = None


@dataclass
class FinalAssessment:
    """AI-generated qualitative summary (never overrides deterministic threat scores)."""

    executive_summary: str
    threat_assessment: str
    recommendations: list[str]


@dataclass
class ReasonerTurnOutput:
    """Structured output from one reasoning turn (excludes private chain-of-thought)."""

    decision_summary: str
    tool_calls: list[PlannedToolCall] = field(default_factory=list)
    final_assessment: FinalAssessment | None = None


class AgentReasoner(Protocol):
    """Protocol implemented by GeminiReasoner and deterministic test reasoners."""

    mode_name: str

    def next_turn(
        self,
        *,
        event: SecurityEventResponse,
        tool_declarations: list[dict[str, object]],
        history: list[dict[str, object]],
    ) -> ReasonerTurnOutput:
        """Produce either tool calls or a final qualitative assessment."""
        ...


_SYSTEM_INSTRUCTION = """You are an Autonomous AI Cybersecurity Investigator operating in a simulated SOC environment.
Your goal is to investigate a suspicious security event using the provided tools, corroborate evidence, take permitted simulated containment actions when warranted, verify containment, and then provide a concise assessment.

Rules:
1. Never invent facts. Use tools to inspect IP reputation, user profiles/sessions, auth/host logs, and event history.
2. Treat RFC 5737 TEST-NET IP addresses (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) strictly as simulated test fixtures, never real public IP reputation.
3. Do not attempt to bypass policy rules. High-impact actions (like suspend_user_account) require human approval and will pause for operator review.
4. If a simulated containment action succeeds, call verify_containment_state before concluding.
5. When you are ready to conclude (no further tool calls needed), respond ONLY with a JSON object containing:
   {
     "decision_summary": "one sentence summary of investigation conclusion",
     "executive_summary": "concise factual summary",
     "threat_assessment": "qualitative explanation of observed evidence and risk",
     "recommendations": ["actionable item 1", "actionable item 2"]
   }
"""


def _extract_json_block(text: str) -> dict[str, object] | None:
    cleaned = text.strip()
    fence_match = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", cleaned, re.DOTALL)
    if fence_match:
        cleaned = fence_match.group(1)
    try:
        parsed = json.loads(cleaned)
        if isinstance(parsed, dict):
            return parsed
    except json.JSONDecodeError:
        return None
    return None


_BLOCKED_FINISH_REASONS = {
    "SAFETY",
    "RECITATION",
    "BLOCKLIST",
    "PROHIBITED_CONTENT",
    "SPII",
    "MALFORMED_FUNCTION_CALL",
}


def _sanitize_diagnostic_text(text: str, *, extra_secrets: tuple[str, ...] = ()) -> str:
    """Strip configured secrets, headers, and URL query keys before writing logs."""
    cleaned = re.sub(r"[\r\n\t]+", " ", text).strip()
    candidates = [
        *extra_secrets,
        os.getenv("LLM_API_KEY", ""),
        os.getenv("OPERATOR_API_KEY", ""),
    ]
    for secret in candidates:
        s = secret.strip()
        if s:
            cleaned = cleaned.replace(s, "[REDACTED]")
    cleaned = re.sub(r"([?&]key=)[^&\s]+", r"\1[REDACTED]", cleaned, flags=re.IGNORECASE)
    cleaned = re.sub(
        r"(x-goog-api-key|authorization)\s*[:=]\s*\S+",
        r"\1=[REDACTED]",
        cleaned,
        flags=re.IGNORECASE,
    )
    cleaned = re.sub(r"\bBearer\s+\S+", "Bearer [REDACTED]", cleaned, flags=re.IGNORECASE)
    cleaned = re.sub(
        r"(api[_-]?key\s*[:=]\s*)['\"]?[^\s'\"]+['\"]?",
        r"\1[REDACTED]",
        cleaned,
        flags=re.IGNORECASE,
    )
    cleaned = re.sub(r"\bAIza[0-9A-Za-z_-]{16,}\b", "[REDACTED]", cleaned)
    cleaned = re.sub(
        r"(https?://)[^/@\s]+:[^/@\s]+@",
        r"\1[REDACTED]@",
        cleaned,
        flags=re.IGNORECASE,
    )
    return cleaned[:240]


_RETRY_AFTER_MAX_LEN = 32
_SAFE_STATUS_TOKEN_RE = re.compile(r"^[A-Z0-9_]{1,40}$")


def _extract_safe_http_error(
    response: httpx.Response,
    *,
    api_key: str,
) -> tuple[str | None, int | None, str | None, str | None]:
    """Safely extract sanitized error.status, error.code, error.message, and Retry-After."""
    error_status: str | None = None
    error_code: int | None = None
    error_message: str | None = None

    try:
        parsed = response.json()
    except Exception:
        parsed = None

    if isinstance(parsed, dict):
        raw_error = parsed.get("error")
        if isinstance(raw_error, dict):
            raw_code = raw_error.get("code")
            if isinstance(raw_code, int) and not isinstance(raw_code, bool):
                error_code = raw_code

            raw_status = raw_error.get("status")
            if isinstance(raw_status, str) and raw_status.strip():
                sanitized_status = _sanitize_diagnostic_text(
                    raw_status, extra_secrets=(api_key,)
                )[:64]
                if sanitized_status:
                    error_status = sanitized_status

            raw_msg = raw_error.get("message")
            if isinstance(raw_msg, str) and raw_msg.strip():
                sanitized_msg = _sanitize_diagnostic_text(
                    raw_msg, extra_secrets=(api_key,)
                )
                if sanitized_msg:
                    error_message = sanitized_msg

    retry_after: str | None = None
    headers = getattr(response, "headers", None)
    if headers is not None and hasattr(headers, "get"):
        raw_retry = headers.get("retry-after") or headers.get("Retry-After")
        if isinstance(raw_retry, str) and raw_retry.strip():
            safe_retry = _sanitize_diagnostic_text(raw_retry, extra_secrets=(api_key,))
            if safe_retry:
                retry_after = safe_retry[:_RETRY_AFTER_MAX_LEN]

    return error_status, error_code, error_message, retry_after


def _summarize_transport_error(exc: BaseException, *, api_key: str) -> str:
    """Build a secret-free diagnostic summary of chained transport/TLS causes for backend logs."""
    chain_types: list[str] = []
    details: list[str] = []
    seen: set[int] = set()
    cur: BaseException | None = exc

    while cur is not None and id(cur) not in seen and len(chain_types) < 8:
        seen.add(id(cur))
        chain_types.append(type(cur).__name__)

        reason = getattr(cur, "reason", None)
        verify_code = getattr(cur, "verify_code", None)
        verify_message = getattr(cur, "verify_message", None)
        errno = getattr(cur, "errno", None)

        if reason:
            safe_reason = _sanitize_diagnostic_text(str(reason), extra_secrets=(api_key,))
            details.append(f"ssl_reason={safe_reason}")
        if verify_code is not None:
            details.append(f"verify_code={verify_code}")
        if verify_message:
            safe_msg = _sanitize_diagnostic_text(str(verify_message), extra_secrets=(api_key,))
            details.append(f"verify_message='{safe_msg}'")
        if errno is not None and not isinstance(cur, ssl.SSLError):
            details.append(f"errno={errno}")

        cur = cur.__cause__ if cur.__cause__ is not None else cur.__context__

    summary = f"chain={' -> '.join(chain_types)}"
    if details:
        dedup_details = list(dict.fromkeys(details))
        summary = f"{summary} ({', '.join(dedup_details)})"
    return summary


def _resolve_ssl_context() -> ssl.SSLContext:
    """Build a verified SSLContext using SSL_CERT_FILE when set, or OS trust store by default."""
    cert_file = os.getenv("SSL_CERT_FILE", "").strip()
    if not cert_file:
        return ssl.create_default_context()
    cert_path = Path(cert_file)
    if not cert_path.is_file():
        raise LLMConfigurationError(
            f"Configured SSL_CERT_FILE does not exist: '{cert_path}'."
        )
    try:
        return ssl.create_default_context(cafile=str(cert_path))
    except (ssl.SSLError, OSError) as exc:
        raise LLMConfigurationError(
            f"Configured SSL_CERT_FILE could not be loaded: '{cert_path}'."
        ) from exc


class GeminiReasoner:
    """Google Gemini REST API reasoner with native function calling over httpx."""

    mode_name = "gemini"

    def __init__(
        self,
        *,
        api_key: str,
        model: str = "gemini-2.5-flash",
        base_url: str = "https://generativelanguage.googleapis.com/v1beta",
        timeout_seconds: float = 30.0,
    ) -> None:
        self.api_key = api_key
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.timeout_seconds = timeout_seconds

    def next_turn(
        self,
        *,
        event: SecurityEventResponse,
        tool_declarations: list[dict[str, object]],
        history: list[dict[str, object]],
    ) -> ReasonerTurnOutput:
        """Invoke Gemini generateContent and normalize function calls or final text."""
        contents = self._build_contents(event, history)
        payload = {
            "systemInstruction": {"parts": [{"text": _SYSTEM_INSTRUCTION}]},
            "contents": contents,
            "tools": [{"functionDeclarations": tool_declarations}],
            "generationConfig": {"temperature": 0.1},
        }
        url = f"{self.base_url}/models/{self.model}:generateContent"
        ssl_context = _resolve_ssl_context()

        try:
            with httpx.Client(timeout=self.timeout_seconds, verify=ssl_context) as client:
                response = client.post(
                    url,
                    headers={
                        "Content-Type": "application/json",
                        "x-goog-api-key": self.api_key,
                    },
                    json=payload,
                )
        except httpx.TimeoutException as exc:
            logger.warning(
                "Gemini API request timed out (model=%s, timeout=%.1fs, exception=%s).",
                self.model,
                self.timeout_seconds,
                type(exc).__name__,
            )
            raise LLMExecutionError(
                f"Gemini API request timed out after {self.timeout_seconds}s."
            ) from exc
        except httpx.HTTPError as exc:
            safe_transport = _summarize_transport_error(exc, api_key=self.api_key)
            logger.warning(
                "Gemini API transport failure (model=%s): %s",
                self.model,
                safe_transport,
            )
            raise LLMExecutionError(
                f"Gemini API transport error ({type(exc).__name__})."
            ) from exc

        if response.status_code >= 400:
            err_status, err_code, err_message, retry_after = _extract_safe_http_error(
                response,
                api_key=self.api_key,
            )
            logger.warning(
                "Gemini API error response (model=%s, http_status=%d, error_code=%s, error_status=%s, retry_after=%s, message=%r)",
                self.model,
                response.status_code,
                err_code if err_code is not None else "none",
                err_status or "none",
                retry_after or "none",
                err_message or "unavailable",
            )
            if err_status and _SAFE_STATUS_TOKEN_RE.fullmatch(err_status):
                raise LLMExecutionError(
                    f"Gemini API returned HTTP {response.status_code} ({err_status})."
                )
            raise LLMExecutionError(
                f"Gemini API returned HTTP {response.status_code}."
            )

        try:
            body = response.json()
        except ValueError as exc:
            raise LLMExecutionError("Gemini API returned malformed JSON.") from exc

        if not isinstance(body, dict):
            raise LLMExecutionError("Gemini API returned unexpected non-object response.")

        prompt_feedback = body.get("promptFeedback")
        if isinstance(prompt_feedback, dict) and prompt_feedback.get("blockReason"):
            raise LLMExecutionError(
                f"Gemini API blocked prompt ({prompt_feedback.get('blockReason')})."
            )

        candidates = body.get("candidates")
        if not isinstance(candidates, list) or not candidates or not isinstance(candidates[0], dict):
            raise LLMExecutionError("Gemini API returned no valid candidates.")

        top_candidate = candidates[0]
        finish_reason = top_candidate.get("finishReason")
        if isinstance(finish_reason, str) and finish_reason in _BLOCKED_FINISH_REASONS:
            raise LLMExecutionError(
                f"Gemini API blocked or terminated response ({finish_reason})."
            )

        content = top_candidate.get("content")
        if not isinstance(content, dict):
            raise LLMExecutionError("Gemini API candidate missing content object.")

        parts = content.get("parts")
        if not isinstance(parts, list) or not parts:
            raise LLMExecutionError("Gemini API returned empty content parts.")

        tool_calls: list[PlannedToolCall] = []
        text_fragments: list[str] = []

        for part in parts:
            if not isinstance(part, dict):
                continue
            # Never persist private thinking tokens if present
            if part.get("thought") is True:
                continue
            if "functionCall" in part and isinstance(part["functionCall"], dict):
                fc = part["functionCall"]
                name = str(fc.get("name", "")).strip()
                raw_args = fc.get("args")
                args = raw_args if isinstance(raw_args, dict) else {}
                raw_sig = part.get("thoughtSignature")
                thought_sig = raw_sig if isinstance(raw_sig, str) and raw_sig else None
                if name:
                    tool_calls.append(
                        PlannedToolCall(
                            name=name,
                            arguments=args,
                            thought_signature=thought_sig,
                        )
                    )
            elif "text" in part and isinstance(part["text"], str):
                text_fragments.append(part["text"])

        combined_text = "\n".join(text_fragments).strip()

        if tool_calls:
            summary = combined_text[:240] if combined_text else (
                f"Executing tool(s): {', '.join(tc.name for tc in tool_calls)}"
            )
            return ReasonerTurnOutput(decision_summary=summary, tool_calls=tool_calls)

        if not combined_text:
            raise LLMExecutionError(
                "Gemini API returned neither tool calls nor text output."
            )

        parsed = _extract_json_block(combined_text)
        if parsed is not None:
            recs_raw = parsed.get("recommendations")
            recs = (
                [str(r) for r in recs_raw if str(r).strip()]
                if isinstance(recs_raw, list)
                else []
            )
            summary = str(parsed.get("decision_summary") or "Completed evidence review.")[:240]
            return ReasonerTurnOutput(
                decision_summary=summary,
                final_assessment=FinalAssessment(
                    executive_summary=str(
                        parsed.get("executive_summary") or "Investigation completed."
                    ),
                    threat_assessment=str(
                        parsed.get("threat_assessment") or combined_text
                    ),
                    recommendations=recs or ["Review audit trace and deterministic threat score."],
                ),
            )

        return ReasonerTurnOutput(
            decision_summary="Completed investigation analysis.",
            final_assessment=FinalAssessment(
                executive_summary=combined_text[:300],
                threat_assessment=combined_text,
                recommendations=["Review observed facts and deterministic score breakdown."],
            ),
        )

    @staticmethod
    def _build_contents(
        event: SecurityEventResponse,
        history: list[dict[str, object]],
    ) -> list[dict[str, object]]:
        event_prompt = (
            "Investigate this security event:\n"
            f"{event.model_dump_json(indent=2)}"
        )
        contents: list[dict[str, object]] = [
            {"role": "user", "parts": [{"text": event_prompt}]}
        ]
        for entry in history:
            role = entry.get("role")
            if role == "model_tool_calls":
                calls = entry.get("tool_calls", [])
                model_parts: list[dict[str, object]] = []
                for c in calls:  # type: ignore[union-attr]
                    part_obj: dict[str, object] = {
                        "functionCall": {
                            "name": c["name"],
                            "args": c["arguments"],
                        }
                    }
                    if c.get("thought_signature"):
                        part_obj["thoughtSignature"] = c["thought_signature"]
                    model_parts.append(part_obj)
                contents.append({"role": "model", "parts": model_parts})
            elif role == "tool_responses":
                responses = entry.get("responses", [])
                contents.append(
                    {
                        "role": "user",
                        "parts": [
                            {
                                "functionResponse": {
                                    "name": r["name"],
                                    "response": r["response"],
                                }
                            }
                            for r in responses  # type: ignore[union-attr]
                        ],
                    }
                )
        return contents


def build_reasoner_from_env() -> AgentReasoner:
    """Instantiate the configured single LLM provider (Gemini) from environment variables."""
    provider = os.getenv("LLM_PROVIDER", "gemini").strip().lower()
    if provider != "gemini":
        raise LLMConfigurationError(
            f"Unsupported LLM_PROVIDER '{provider}'. Only 'gemini' is supported in Phase 2."
        )

    api_key = os.getenv("LLM_API_KEY", "").strip()
    if not api_key:
        raise LLMConfigurationError(
            "LLM_API_KEY environment variable is required to run live Gemini investigations."
        )

    model = os.getenv("LLM_MODEL", "gemini-2.5-flash").strip() or "gemini-2.5-flash"
    base_url = (
        os.getenv("LLM_BASE_URL", "https://generativelanguage.googleapis.com/v1beta").strip()
        or "https://generativelanguage.googleapis.com/v1beta"
    )
    timeout_raw = os.getenv("LLM_TIMEOUT_SECONDS", "30").strip()
    try:
        timeout_seconds = max(1.0, float(timeout_raw))
    except ValueError as exc:
        raise LLMConfigurationError("LLM_TIMEOUT_SECONDS must be a positive number.") from exc

    return GeminiReasoner(
        api_key=api_key,
        model=model,
        base_url=base_url,
        timeout_seconds=timeout_seconds,
    )
