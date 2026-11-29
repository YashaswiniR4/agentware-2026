import type {
  ActionDecisionRequest,
  EmergencyStopRequest,
  EmergencyStopResponse,
  EnvironmentResetRequest,
  EnvironmentStateResponse,
  HealthResponse,
  IncidentReportResponse,
  InvestigationListResponse,
  InvestigationResponse,
  InvestigationStatus,
  InvestigationVerdict,
  ScenarioListResponse,
  SecurityEventCreate,
  SecurityEventListResponse,
  SecurityEventResponse,
  SeverityLevel,
} from "../types/api";

const API_BASE_URL = (import.meta.env.VITE_API_BASE_URL ?? "").replace(/\/$/, "");

export type OperatorAuthErrorListener = (status: number, detail: string) => void;

let operatorAuthErrorListener: OperatorAuthErrorListener | null = null;

export function setOperatorAuthErrorListener(
  listener: OperatorAuthErrorListener | null,
): void {
  operatorAuthErrorListener = listener;
}

export interface ValidationIssue {
  loc?: (string | number)[];
  msg: string;
  type?: string;
}

export class ApiClientError extends Error {
  status: number;
  detail: string;
  validationIssues: ValidationIssue[];

  constructor(status: number, detail: string, validationIssues: ValidationIssue[] = []) {
    super(detail);
    this.name = "ApiClientError";
    this.status = status;
    this.detail = detail;
    this.validationIssues = validationIssues;
  }
}

async function requestJson<T>(
  path: string,
  options: RequestInit = {},
  operatorKey?: string,
): Promise<T> {
  const headers = new Headers(options.headers);
  if (options.body !== undefined && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  if (operatorKey && operatorKey.trim().length > 0) {
    headers.set("X-Operator-Key", operatorKey.trim());
  }

  let response: Response;
  try {
    response = await fetch(`${API_BASE_URL}${path}`, {
      ...options,
      headers,
    });
  } catch {
    throw new ApiClientError(
      0,
      "Cannot reach backend API. Verify the FastAPI server is running on 127.0.0.1:8000.",
    );
  }

  let body: unknown = null;
  const text = await response.text();
  if (text) {
    try {
      body = JSON.parse(text);
    } catch {
      body = { detail: text };
    }
  }

  if (!response.ok) {
    let detail = `Request failed with HTTP ${response.status}.`;
    let issues: ValidationIssue[] = [];

    if (body && typeof body === "object" && "detail" in body) {
      const rawDetail = (body as { detail: unknown }).detail;
      if (typeof rawDetail === "string") {
        detail = rawDetail;
      } else if (Array.isArray(rawDetail)) {
        issues = rawDetail.filter(
          (item): item is ValidationIssue =>
            typeof item === "object" && item !== null && "msg" in item,
        );
        detail =
          issues
            .map((i) => {
              const field = i.loc ? i.loc.filter((p) => p !== "body").join(".") : "";
              return field ? `${field}: ${i.msg}` : i.msg;
            })
            .join("; ") || detail;
      }
    }

    if ((response.status === 401 || response.status === 403) && operatorKey !== undefined) {
      operatorAuthErrorListener?.(response.status, detail);
    }

    throw new ApiClientError(response.status, detail, issues);
  }

  return body as T;
}

function buildQuery(params: Record<string, string | number | boolean | undefined>): string {
  const sp = new URLSearchParams();
  for (const [key, val] of Object.entries(params)) {
    if (val !== undefined && val !== "") {
      sp.set(key, String(val));
    }
  }
  const qs = sp.toString();
  return qs ? `?${qs}` : "";
}

export const apiClient = {
  getHealth(): Promise<HealthResponse> {
    return requestJson<HealthResponse>("/health");
  },

  listEvents(params?: {
    severity?: SeverityLevel;
    limit?: number;
    offset?: number;
  }): Promise<SecurityEventListResponse> {
    const qs = buildQuery({
      severity: params?.severity,
      limit: params?.limit,
      offset: params?.offset,
    });
    return requestJson<SecurityEventListResponse>(`/api/events${qs}`);
  },

  getEvent(eventId: string): Promise<SecurityEventResponse> {
    return requestJson<SecurityEventResponse>(
      `/api/events/${encodeURIComponent(eventId)}`,
    );
  },

  createEvent(payload: SecurityEventCreate): Promise<SecurityEventResponse> {
    return requestJson<SecurityEventResponse>("/api/events", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  },

  startInvestigation(eventId: string): Promise<InvestigationResponse> {
    return requestJson<InvestigationResponse>("/api/investigations", {
      method: "POST",
      body: JSON.stringify({ event_id: eventId }),
    });
  },

  listInvestigations(params?: {
    status?: InvestigationStatus;
    verdict?: InvestigationVerdict;
    has_pending_approval?: boolean;
    limit?: number;
    offset?: number;
  }): Promise<InvestigationListResponse> {
    const qs = buildQuery({
      status: params?.status,
      verdict: params?.verdict,
      has_pending_approval: params?.has_pending_approval,
      limit: params?.limit,
      offset: params?.offset,
    });
    return requestJson<InvestigationListResponse>(`/api/investigations${qs}`);
  },

  getInvestigation(investigationId: string): Promise<InvestigationResponse> {
    return requestJson<InvestigationResponse>(
      `/api/investigations/${encodeURIComponent(investigationId)}`,
    );
  },

  getInvestigationReport(investigationId: string): Promise<IncidentReportResponse> {
    return requestJson<IncidentReportResponse>(
      `/api/investigations/${encodeURIComponent(investigationId)}/report`,
    );
  },

  approveAction(
    investigationId: string,
    actionId: string,
    payload: ActionDecisionRequest,
    operatorKey: string,
  ): Promise<InvestigationResponse> {
    return requestJson<InvestigationResponse>(
      `/api/investigations/${encodeURIComponent(investigationId)}/actions/${encodeURIComponent(actionId)}/approve`,
      {
        method: "POST",
        body: JSON.stringify(payload),
      },
      operatorKey,
    );
  },

  rejectAction(
    investigationId: string,
    actionId: string,
    payload: ActionDecisionRequest,
    operatorKey: string,
  ): Promise<InvestigationResponse> {
    return requestJson<InvestigationResponse>(
      `/api/investigations/${encodeURIComponent(investigationId)}/actions/${encodeURIComponent(actionId)}/reject`,
      {
        method: "POST",
        body: JSON.stringify(payload),
      },
      operatorKey,
    );
  },

  listScenarios(): Promise<ScenarioListResponse> {
    return requestJson<ScenarioListResponse>("/api/environment/scenarios");
  },

  getEnvironmentState(): Promise<EnvironmentStateResponse> {
    return requestJson<EnvironmentStateResponse>("/api/environment/state");
  },

  resetEnvironment(
    payload: EnvironmentResetRequest,
    operatorKey: string,
  ): Promise<EnvironmentStateResponse> {
    return requestJson<EnvironmentStateResponse>(
      "/api/environment/reset",
      {
        method: "POST",
        body: JSON.stringify(payload),
      },
      operatorKey,
    );
  },

  getEmergencyStop(): Promise<EmergencyStopResponse> {
    return requestJson<EmergencyStopResponse>("/api/safety/emergency-stop");
  },

  setEmergencyStop(
    payload: EmergencyStopRequest,
    operatorKey: string,
  ): Promise<EmergencyStopResponse> {
    return requestJson<EmergencyStopResponse>(
      "/api/safety/emergency-stop",
      {
        method: "POST",
        body: JSON.stringify(payload),
      },
      operatorKey,
    );
  },
};
