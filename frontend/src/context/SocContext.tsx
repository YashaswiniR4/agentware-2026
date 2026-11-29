import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useState,
  type ReactNode,
} from "react";
import {
  apiClient,
  ApiClientError,
  setOperatorAuthErrorListener,
} from "../api/client";
import type { EmergencyStopResponse, HealthResponse } from "../types/api";

const OPERATOR_KEY_SESSION_KEY = "agentware_soc_operator_key";
const OPERATOR_NAME_SESSION_KEY = "agentware_soc_operator_name";
const DEFAULT_OPERATOR_NAME = "soc-operator";

function readSessionValue(storageKey: string): string {
  if (typeof window === "undefined") return "";
  try {
    return (window.sessionStorage.getItem(storageKey) ?? "").trim();
  } catch {
    return "";
  }
}

function writeSessionValue(storageKey: string, value: string): void {
  if (typeof window === "undefined") return;
  try {
    window.sessionStorage.setItem(storageKey, value);
  } catch {
    // Graceful no-op when browser storage is restricted
  }
}

function removeSessionValue(storageKey: string): void {
  if (typeof window === "undefined") return;
  try {
    window.sessionStorage.removeItem(storageKey);
  } catch {
    // Graceful no-op when browser storage is restricted
  }
}

interface SocContextValue {
  // Persisted strictly in tab-scoped sessionStorage (never localStorage) and never logged/exposed
  operatorKey: string;
  operatorName: string;
  authError: string | null;
  setOperatorSession: (key: string, name: string) => void;
  updateOperatorName: (name: string) => void;
  clearOperatorSession: () => void;
  clearAuthError: () => void;
  isKeyModalOpen: boolean;
  openKeyModal: () => void;
  closeKeyModal: () => void;
  health: HealthResponse | null;
  healthError: string | null;
  emergencyStop: EmergencyStopResponse | null;
  pendingApprovalCount: number;
  refreshGlobalStatus: () => Promise<void>;
}

const SocContext = createContext<SocContextValue | null>(null);

export function SocProvider({ children }: { children: ReactNode }) {
  const [operatorKey, setOperatorKey] = useState<string>(() =>
    readSessionValue(OPERATOR_KEY_SESSION_KEY),
  );
  const [operatorName, setOperatorName] = useState<string>(() => {
    const storedKey = readSessionValue(OPERATOR_KEY_SESSION_KEY);
    if (!storedKey) return DEFAULT_OPERATOR_NAME;
    return readSessionValue(OPERATOR_NAME_SESSION_KEY) || DEFAULT_OPERATOR_NAME;
  });
  const [authError, setAuthError] = useState<string | null>(null);
  const [isKeyModalOpen, setIsKeyModalOpen] = useState<boolean>(false);

  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [healthError, setHealthError] = useState<string | null>(null);
  const [emergencyStop, setEmergencyStop] = useState<EmergencyStopResponse | null>(null);
  const [pendingApprovalCount, setPendingApprovalCount] = useState<number>(0);

  const clearOperatorSession = useCallback(() => {
    removeSessionValue(OPERATOR_KEY_SESSION_KEY);
    removeSessionValue(OPERATOR_NAME_SESSION_KEY);
    setOperatorKey("");
    setOperatorName(DEFAULT_OPERATOR_NAME);
    setAuthError(null);
  }, []);

  const setOperatorSession = useCallback(
    (key: string, name: string) => {
      const trimmedKey = key.trim();
      if (!trimmedKey) {
        clearOperatorSession();
        return;
      }
      const trimmedName = name.trim() || DEFAULT_OPERATOR_NAME;
      writeSessionValue(OPERATOR_KEY_SESSION_KEY, trimmedKey);
      writeSessionValue(OPERATOR_NAME_SESSION_KEY, trimmedName);
      setOperatorKey(trimmedKey);
      setOperatorName(trimmedName);
      setAuthError(null);
    },
    [clearOperatorSession],
  );

  const updateOperatorName = useCallback((name: string) => {
    const trimmedName = name.trim() || DEFAULT_OPERATOR_NAME;
    writeSessionValue(OPERATOR_NAME_SESSION_KEY, trimmedName);
    setOperatorName(trimmedName);
  }, []);

  const clearAuthError = useCallback(() => {
    setAuthError(null);
  }, []);

  const openKeyModal = useCallback(() => setIsKeyModalOpen(true), []);
  const closeKeyModal = useCallback(() => setIsKeyModalOpen(false), []);

  useEffect(() => {
    setOperatorAuthErrorListener((statusCode, detail) => {
      removeSessionValue(OPERATOR_KEY_SESSION_KEY);
      setOperatorKey("");
      if (statusCode === 401) {
        setAuthError(
          `Operator authentication required or session missing (HTTP 401: ${detail}). Enter a valid Operator API Key to continue.`,
        );
      } else {
        setAuthError(
          `Operator key was rejected or expired (HTTP ${statusCode}: ${detail}). Your stored tab session key has been cleared.`,
        );
      }
    });

    return () => {
      setOperatorAuthErrorListener(null);
    };
  }, []);

  const refreshGlobalStatus = useCallback(async () => {
    try {
      const [h, stop, awaiting] = await Promise.all([
        apiClient.getHealth(),
        apiClient.getEmergencyStop(),
        apiClient.listInvestigations({ has_pending_approval: true, limit: 100 }),
      ]);
      setHealth(h);
      setHealthError(null);
      setEmergencyStop(stop);
      const pendingTotal = awaiting.investigations.reduce(
        (acc, inv) =>
          acc + inv.actions.filter((a) => a.status === "pending_approval").length,
        0,
      );
      setPendingApprovalCount(pendingTotal);
    } catch (err) {
      if (err instanceof ApiClientError) {
        setHealthError(err.detail);
      } else {
        setHealthError("Failed to query backend status.");
      }
      setHealth(null);
    }
  }, []);

  useEffect(() => {
    void refreshGlobalStatus();
  }, [refreshGlobalStatus]);

  return (
    <SocContext.Provider
      value={{
        operatorKey,
        operatorName,
        authError,
        setOperatorSession,
        updateOperatorName,
        clearOperatorSession,
        clearAuthError,
        isKeyModalOpen,
        openKeyModal,
        closeKeyModal,
        health,
        healthError,
        emergencyStop,
        pendingApprovalCount,
        refreshGlobalStatus,
      }}
    >
      {children}
    </SocContext.Provider>
  );
}

export function useSoc(): SocContextValue {
  const ctx = useContext(SocContext);
  if (!ctx) {
    throw new Error("useSoc must be used within a SocProvider.");
  }
  return ctx;
}
