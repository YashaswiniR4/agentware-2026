"""Pydantic schemas for security events and health responses."""

from datetime import datetime, timezone
from enum import Enum
from pydantic import BaseModel, ConfigDict, Field, IPvAnyAddress, field_validator


class SeverityLevel(str, Enum):
    """Allowed severity classifications for ingested security events."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class SecurityEventCreate(BaseModel):
    """Validated payload for ingesting a suspicious security event."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    event_id: str | None = Field(
        default=None,
        min_length=1,
        max_length=64,
        pattern=r"^[A-Za-z0-9._:-]+$",
        description="Optional unique event identifier; auto-generated UUID if omitted.",
    )
    event_type: str = Field(
        ...,
        min_length=1,
        max_length=100,
        description="Category of security event (e.g. brute_force_login).",
    )
    source_ip: IPvAnyAddress = Field(
        ...,
        description="Originating IPv4 or IPv6 address.",
    )
    username: str = Field(
        ...,
        min_length=1,
        max_length=128,
        description="Username or account identifier associated with the event.",
    )
    timestamp: datetime = Field(
        ...,
        description="Event occurrence timestamp in ISO-8601 format.",
    )
    description: str = Field(
        ...,
        min_length=1,
        max_length=2000,
        description="Detailed description of the suspicious activity.",
    )
    severity: SeverityLevel = Field(
        ...,
        description="Severity level: low, medium, high, or critical.",
    )

    @field_validator("severity", mode="before")
    @classmethod
    def normalize_severity(cls, value: object) -> object:
        """Accept case-insensitive severity strings while rejecting invalid values."""
        if isinstance(value, str):
            return value.strip().lower()
        return value

    @field_validator("timestamp")
    @classmethod
    def normalize_timestamp_to_utc(cls, value: datetime) -> datetime:
        """Ensure timestamps are timezone-aware and normalized to UTC."""
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)


class SecurityEventResponse(BaseModel):
    """Serialized representation of a stored security event."""

    event_id: str
    event_type: str
    source_ip: str
    username: str
    timestamp: datetime
    description: str
    severity: SeverityLevel
    created_at: datetime


class SecurityEventListResponse(BaseModel):
    """Paginated response wrapper for listing security events."""

    events: list[SecurityEventResponse]
    total: int
    limit: int
    offset: int


class HealthResponse(BaseModel):
    """Service health check payload."""

    status: str
    service: str
    database: str


# --- Phase 2 Schemas ---


class InvestigationStatus(str, Enum):
    """Lifecycle states of an autonomous security investigation."""

    RUNNING = "running"
    AWAITING_APPROVAL = "awaiting_approval"
    COMPLETED = "completed"
    FAILED = "failed"


class InvestigationVerdict(str, Enum):
    """Deterministic assessment outcomes for an investigation."""

    FALSE_POSITIVE = "false_positive"
    SUSPICIOUS_MONITOR = "suspicious_monitor"
    CONFIRMED_THREAT_CONTAINED = "confirmed_threat_contained"
    ESCALATED_FOR_APPROVAL = "escalated_for_approval"
    INCONCLUSIVE = "inconclusive"


class EvidenceClassification(str, Enum):
    """Normalized categories for collected evidence items."""

    BENIGN_CONTEXT = "benign_context"
    SUSPICIOUS_INDICATOR = "suspicious_indicator"
    MALICIOUS_INDICATOR = "malicious_indicator"
    CORROBORATING_TELEMETRY = "corroborating_telemetry"
    CONTAINMENT_STATE = "containment_state"


class PolicyDecision(str, Enum):
    """Backend-enforced policy outcomes for simulated response actions."""

    PERMITTED = "permitted"
    REQUIRES_APPROVAL = "requires_approval"
    DENIED = "denied"


class ActionStatus(str, Enum):
    """Execution states for simulated response action requests."""

    PENDING_APPROVAL = "pending_approval"
    APPROVED = "approved"
    REJECTED = "rejected"
    EXECUTED = "executed"
    VERIFIED = "verified"
    DENIED = "denied"
    FAILED = "failed"


class StepType(str, Enum):
    """Structured audit step types (no private chain-of-thought)."""

    DECISION_SUMMARY = "decision_summary"
    TOOL_CALL = "tool_call"
    TOOL_OBSERVATION = "tool_observation"
    POLICY_DECISION = "policy_decision"
    APPROVAL_REQUESTED = "approval_requested"
    APPROVAL_DECISION = "approval_decision"
    VERIFICATION = "verification"
    REPORT_GENERATED = "report_generated"
    ERROR = "error"


class InvestigationCreateRequest(BaseModel):
    """Request payload to start a synchronous autonomous investigation."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    event_id: str = Field(..., min_length=1, max_length=64)


class EvidenceItemResponse(BaseModel):
    """Serialized deduplicated evidence record linked to an event and tool."""

    evidence_id: str
    investigation_id: str
    event_id: str
    source_tool: str
    timestamp: datetime
    structured_finding: dict[str, object]
    classification: EvidenceClassification
    deduplication_key: str


class InvestigationStepResponse(BaseModel):
    """Serialized auditable trace entry (excluding private chain-of-thought)."""

    step_number: int
    step_type: StepType
    decision_summary: str
    tool_name: str | None = None
    tool_input: dict[str, object] | None = None
    tool_observation: dict[str, object] | None = None
    evidence_refs: list[str] = Field(default_factory=list)
    policy_decision: str | None = None
    approval_decision: str | None = None
    verification_result: dict[str, object] | None = None
    duration_ms: int = 0
    created_at: datetime


class ActionRequestResponse(BaseModel):
    """Serialized simulated response action request and verification state."""

    action_id: str
    investigation_id: str
    tool_name: str
    target_entity: str
    arguments: dict[str, object]
    policy_decision: PolicyDecision
    policy_reason: str
    status: ActionStatus
    reviewer: str | None = None
    decision_reason: str | None = None
    verification: dict[str, object] | None = None
    created_at: datetime
    updated_at: datetime


class ScoreFactor(BaseModel):
    """Single deterministic rule contribution to the threat score."""

    rule_id: str
    description: str
    points: int
    evidence_refs: list[str] = Field(default_factory=list)


class ScoreBreakdown(BaseModel):
    """Complete deterministic threat-score breakdown independent of LLM output."""

    base_severity_points: int
    factors: list[ScoreFactor]
    raw_total: int
    final_score: int = Field(..., ge=0, le=100)


class ObservedFactsSection(BaseModel):
    """Strictly factual section of an incident report."""

    event: SecurityEventResponse
    evidence_items: list[EvidenceItemResponse]
    score_breakdown: ScoreBreakdown
    actions_taken: list[ActionRequestResponse]
    verification_results: list[dict[str, object]]


class AIInterpretationSection(BaseModel):
    """Clearly labeled AI-generated explanation and recommendations."""

    reasoner_mode: str
    executive_summary: str
    threat_assessment: str
    recommendations: list[str]


class IncidentReportResponse(BaseModel):
    """Auditable incident report separating observed facts from AI interpretation."""

    report_id: str
    investigation_id: str
    event_id: str
    threat_score: int = Field(..., ge=0, le=100)
    verdict: InvestigationVerdict
    confidence: float = Field(..., ge=0.0, le=1.0)
    uncertainty_notes: list[str]
    observed_facts: ObservedFactsSection
    ai_interpretation: AIInterpretationSection
    markdown_report: str
    generated_at: datetime


class InvestigationResponse(BaseModel):
    """Summary and detail payload for an investigation."""

    investigation_id: str
    event_id: str
    status: InvestigationStatus
    reasoner_mode: str
    threat_score: int | None = None
    verdict: InvestigationVerdict | None = None
    confidence: float | None = None
    iteration_count: int
    tool_call_count: int
    error_message: str | None = None
    started_at: datetime
    completed_at: datetime | None = None
    evidence_items: list[EvidenceItemResponse] = Field(default_factory=list)
    steps: list[InvestigationStepResponse] = Field(default_factory=list)
    actions: list[ActionRequestResponse] = Field(default_factory=list)
    report: IncidentReportResponse | None = None


class InvestigationListResponse(BaseModel):
    """Paginated list of investigations."""

    investigations: list[InvestigationResponse]
    total: int
    limit: int
    offset: int


class ActionDecisionRequest(BaseModel):
    """Operator approval or rejection payload for a pending high-impact action."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    reviewer: str = Field(..., min_length=1, max_length=100)
    decision_reason: str = Field(..., min_length=3, max_length=1000)


class EmergencyStopRequest(BaseModel):
    """Payload to enable or disable the simulated-action emergency stop."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    enabled: bool
    updated_by: str = Field(..., min_length=1, max_length=100)
    reason: str = Field(..., min_length=3, max_length=500)


class EmergencyStopResponse(BaseModel):
    """Current state of the simulated-action emergency stop."""

    enabled: bool
    reason: str
    updated_by: str
    updated_at: datetime


class EnvironmentResetRequest(BaseModel):
    """Explicit confirmation payload required to reset simulated environment state."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    confirm_reset: bool
    requested_by: str = Field(..., min_length=1, max_length=100)
    reason: str = Field(..., min_length=3, max_length=500)
    seed_scenario_events: bool = False


class EnvironmentStateResponse(BaseModel):
    """Snapshot of the simulated SOC environment tables."""

    emergency_stop: EmergencyStopResponse
    users: list[dict[str, object]]
    sessions: list[dict[str, object]]
    firewall_rules: list[dict[str, object]]
    threat_intel_ips: list[dict[str, object]]
    telemetry_log_count: int
