import { useEffect, useState, type FormEvent } from "react";
import { KeyRound, ShieldAlert, X } from "lucide-react";
import { useSoc } from "../context/SocContext";

export function OperatorKeyModal() {
  const {
    operatorKey,
    operatorName,
    setOperatorSession,
    clearOperatorSession,
    isKeyModalOpen,
    closeKeyModal,
  } = useSoc();

  const [draftKey, setDraftKey] = useState("");
  const [draftName, setDraftName] = useState(operatorName);

  useEffect(() => {
    if (isKeyModalOpen) {
      setDraftKey("");
      setDraftName(operatorName);
    }
  }, [isKeyModalOpen, operatorName]);

  if (!isKeyModalOpen) return null;

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault();
    if (!draftKey.trim()) return;
    setOperatorSession(draftKey, draftName);
    setDraftKey("");
    closeKeyModal();
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/80 p-4 backdrop-blur-sm">
      <div className="w-full max-w-md rounded-xl border border-slate-700 bg-slate-900 p-6 shadow-2xl">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2 text-slate-100">
            <KeyRound className="h-5 w-5 text-cyan-400" />
            <h2 className="text-base font-semibold">Operator Session Credentials</h2>
          </div>
          <button
            type="button"
            onClick={closeKeyModal}
            className="rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-slate-100"
            aria-label="Close modal"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <p className="mt-2 text-xs leading-relaxed text-slate-400">
          Required for approving or rejecting high-impact simulated actions, toggling the
          emergency stop, and resetting the simulated environment. Sent only as{" "}
          <code className="font-mono text-slate-200">X-Operator-Key</code> and kept in
          React memory for this tab session only.
        </p>

        <form onSubmit={handleSubmit} className="mt-4 space-y-4">
          <div>
            <label className="block text-xs font-medium text-slate-300">
              Operator Identifier (Reviewer / Audit Name)
            </label>
            <input
              type="text"
              required
              minLength={1}
              maxLength={100}
              value={draftName}
              onChange={(e) => setDraftName(e.target.value)}
              placeholder="soc-lead"
              className="mt-1 w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-cyan-500 focus:outline-none"
            />
          </div>

          <div>
            <label className="block text-xs font-medium text-slate-300">
              Operator API Key (<code className="font-mono">OPERATOR_API_KEY</code>)
            </label>
            <input
              type="password"
              required
              autoComplete="off"
              value={draftKey}
              onChange={(e) => setDraftKey(e.target.value)}
              placeholder={operatorKey ? "Enter new key to replace current" : "Enter operator key"}
              className="mt-1 w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-100 focus:border-cyan-500 focus:outline-none"
            />
          </div>

          <div className="flex items-center gap-2 rounded border border-slate-800 bg-slate-950/60 p-2.5 text-[11px] text-slate-400">
            <ShieldAlert className="h-4 w-4 shrink-0 text-amber-400" />
            <span>
              Backend validates this key fail-closed on every protected action. Never saved
              to disk or browser storage.
            </span>
          </div>

          <div className="flex items-center justify-between pt-1">
            {operatorKey ? (
              <button
                type="button"
                onClick={() => {
                  clearOperatorSession();
                  closeKeyModal();
                }}
                className="rounded-md border border-rose-700/70 px-3 py-1.5 text-xs font-medium text-rose-300 hover:bg-rose-950/60"
              >
                Lock / Clear Key
              </button>
            ) : (
              <span />
            )}
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={closeKeyModal}
                className="rounded-md border border-slate-700 px-3 py-1.5 text-xs font-medium text-slate-300 hover:bg-slate-800"
              >
                Cancel
              </button>
              <button
                type="submit"
                className="rounded-md bg-cyan-600 px-4 py-1.5 text-xs font-semibold text-white hover:bg-cyan-500"
              >
                Unlock Operator Controls
              </button>
            </div>
          </div>
        </form>
      </div>
    </div>
  );
}
