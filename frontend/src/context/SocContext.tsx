import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useState,
  type ReactNode,
} from "react";
import { apiClient, ApiClientError } from "../api/client";
import type { EmergencyStopResponse, HealthResponse } from "../types/api";

interface SocContextValue {
  // Kept strictly in React memory; never persisted to storage or logged
  operatorKey: string;
  operatorName: string;
  setOperatorSession: (key: string, name: string) => void;
  clearOperatorSession: () => void;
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
  const [operatorKey, setOperatorKey] = useState<string>("");
  const [operatorName, setOperatorName] = useState<string>("soc-operator");
  const [isKeyModalOpen, setIsKeyModalOpen] = useState<boolean>(false);

  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [healthError, setHealthError] = useState<string | null>(null);
  const [emergencyStop, setEmergencyStop] = useState<EmergencyStopResponse | null>(null);
  const [pendingApprovalCount, setPendingApprovalCount] = useState<number>(0);

  const setOperatorSession = useCallback((key: string, name: string) => {
    setOperatorKey(key.trim());
    if (name.trim()) {
      setOperatorName(name.trim());
    }
  }, []);

  const clearOperatorSession = useCallback(() => {
    setOperatorKey("");
  }, []);

  const openKeyModal = useCallback(() => setIsKeyModalOpen(true), []);
  const closeKeyModal = useCallback(() => setIsKeyModalOpen(false), []);

  const refreshGlobalStatus = useCallback(async () => {
    try {
      const [h, stop, awaiting] = await Promise.all([
        apiClient.getHealth(),
        apiClient.getEmergencyStop(),
        apiClient.listInvestigations({ status: "awaiting_approval", limit: 100 }),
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
        setOperatorSession,
        clearOperatorSession,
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
