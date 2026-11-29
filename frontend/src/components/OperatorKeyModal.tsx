import { FormEvent, useEffect, useState } from "react";
import { AlertTriangle, CheckCircle2, KeyRound, LogOut, ShieldCheck, X } from "lucide-react";
import { useSoc } from "../context/SocContext";

export function OperatorKeyModal() {
  const {
    isKeyModalOpen,
    closeKeyModal,
    operatorKey,
    operatorName,
    authError,
    setOperatorSession,
    updateOperatorName,
    clearOperatorSession,
  } = useSoc();

  const [keyInput, setKeyInput] = useState("");
  const [nameInput, setNameInput] = useState(operatorName);

  const hasActiveSession = Boolean(operatorKey);

  useEffect(() => {
    if (isKeyModalOpen) {
      // Never prefill or expose any previously saved operator key in the input field
      setKeyInput("");
      setNameInput(operatorName);
    }
  }, [isKeyModalOpen, operatorName]);

  useEffect(() => {
    if (!isKeyModalOpen) return;
    function onKeyDown(e: KeyboardEvent) {
      if (e.key === "Escape") closeKeyModal();
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [isKeyModalOpen, closeKeyModal]);

  if (!isKeyModalOpen) return null;

  const trimmedKey = keyInput.trim();
  const trimmedName = nameInput.trim() || "soc_operator";
  const canSubmit = hasActiveSession
    ? trimmedKey.length > 0 || trimmedName !== operatorName
    : trimmedKey.length > 0;

  function handleSave(e: FormEvent) {
    e.preventDefault();
    if (!canSubmit) return;
    if (trimmedKey) {
      setOperatorSession(trimmedKey, trimmedName);
    } else if (hasActiveSession) {
      updateOperatorName(trimmedName);
    }
    setKeyInput("");
    closeKeyModal();
  }

  function handleLogout() {
    clearOperatorSession();
    setKeyInput("");
    closeKeyModal();
  }

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/80 p-4 backdrop-blur-md"
      role="dialog"
      aria-modal="true"
      aria-labelledby="operator-key-modal-title"
    >
      <div className="soc-panel w-full max-w-md rounded-2xl shadow-2xl shadow-black/60">
        <div className="flex items-center justify-between border-b border-slate-800/80 px-5 py-4">
          <div className="flex items-center gap-2.5">
            <div className="flex h-8 w-8 items-center justify-center rounded-lg border border-cyan-500/35 bg-cyan-500/12 text-cyan-300">
              <KeyRound className="h-4 w-4" />
            </div>
            <div>
              <h2 id="operator-key-modal-title" className="text-sm font-semibold text-slate-100">
                Operator Authentication
              </h2>
              <p className="text-[11px] text-slate-400">
                Required for privileged containment &amp; safety actions
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={closeKeyModal}
            className="rounded-lg p-1.5 text-slate-400 transition-colors hover:bg-slate-800 hover:text-slate-100 focus:outline-none focus:ring-2 focus:ring-cyan-500/50"
            aria-label="Close operator authentication dialog"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <form onSubmit={handleSave} className="space-y-4 p-5">
          {authError && (
            <div
              role="alert"
              className="flex items-start gap-2.5 rounded-xl border border-rose-500/40 bg-rose-500/12 p-3 text-xs leading-relaxed text-rose-200"
            >
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
              <span>{authError}</span>
            </div>
          )}

          {hasActiveSession && (
            <div className="flex items-start gap-2.5 rounded-xl border border-emerald-500/35 bg-emerald-500/10 p-3 text-xs leading-relaxed text-emerald-100">
              <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
              <div>
                <div className="font-semibold text-emerald-200">
                  Active Tab Session ({operatorName})
                </div>
                <p className="mt-0.5 text-[11px] text-emerald-200/80">
                  Your <code className="font-mono">X-Operator-Key</code> is active for this tab and
                  hidden for security. Enter a new key below to rotate it, or log out explicitly.
                </p>
              </div>
            </div>
          )}

          <div className="flex items-start gap-2.5 rounded-xl border border-cyan-500/25 bg-cyan-500/8 p-3 text-xs leading-relaxed text-slate-300">
            <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-cyan-400" />
            <span>
              Sent via <code className="font-mono text-cyan-300">X-Operator-Key</code> for action
              approvals, rejections, emergency stop toggles, and environment resets. Stored only in
              this tab&apos;s <code className="font-mono text-cyan-300">sessionStorage</code> so it
              survives refreshes and clears automatically on logout or tab close (never saved to{" "}
              <code className="font-mono text-cyan-300">localStorage</code>).
            </span>
          </div>

          <div>
            <label htmlFor="soc-operator-name" className="mb-1.5 block text-xs font-medium text-slate-300">
              Operator Identifier (Audit Log)
            </label>
            <input
              id="soc-operator-name"
              type="text"
              value={nameInput}
              onChange={(e) => setNameInput(e.target.value)}
              placeholder="soc_operator"
              maxLength={64}
              className="w-full rounded-lg border border-slate-700/90 bg-slate-950/90 px-3 py-2 text-sm text-slate-100 placeholder-slate-500 transition-colors focus:border-cyan-500 focus:outline-none focus:ring-2 focus:ring-cyan-500/25"
            />
          </div>

          <div>
            <label htmlFor="soc-operator-key" className="mb-1.5 block text-xs font-medium text-slate-300">
              {hasActiveSession ? "Rotate Operator API Key (Optional)" : "Operator API Key"}
            </label>
            <input
              id="soc-operator-key"
              type="password"
              value={keyInput}
              onChange={(e) => setKeyInput(e.target.value)}
              placeholder={
                hasActiveSession
                  ? "Leave blank to keep existing session key"
                  : "Enter OPERATOR_API_KEY"
              }
              autoComplete="off"
              spellCheck={false}
              className="w-full rounded-lg border border-slate-700/90 bg-slate-950/90 px-3 py-2 font-mono text-sm text-slate-100 placeholder-slate-500 transition-colors focus:border-cyan-500 focus:outline-none focus:ring-2 focus:ring-cyan-500/25"
            />
          </div>

          <div className="flex items-center justify-between border-t border-slate-800/80 pt-4">
            {hasActiveSession ? (
              <button
                type="button"
                onClick={handleLogout}
                className="inline-flex items-center gap-1.5 rounded-lg border border-rose-500/35 bg-rose-500/12 px-3 py-1.5 text-xs font-medium text-rose-200 transition-colors hover:bg-rose-500/20"
              >
                <LogOut className="h-3.5 w-3.5" />
                Log Out
              </button>
            ) : (
              <span className="text-[11px] text-slate-500">Tab sessionStorage only</span>
            )}

            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={closeKeyModal}
                className="rounded-lg border border-slate-700 px-3 py-1.5 text-xs font-medium text-slate-300 transition-colors hover:bg-slate-800"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={!canSubmit}
                className="rounded-lg bg-cyan-500 px-3.5 py-1.5 text-xs font-semibold text-slate-950 shadow-sm shadow-cyan-500/30 transition-colors hover:bg-cyan-400 disabled:cursor-not-allowed disabled:opacity-45"
              >
                {hasActiveSession ? "Update Session" : "Save Session"}
              </button>
            </div>
          </div>
        </form>
      </div>
    </div>
  );
}
