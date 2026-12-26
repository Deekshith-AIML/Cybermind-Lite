"use client";

import type { SavedCase } from "@/lib/types";

interface SavedCasesPanelProps {
  cases: SavedCase[];
  loading: boolean;
  error: string | null;
  selectedThreadId: string | null;
  loadingThreadId: string | null;
  disabled: boolean;
  onSelect: (savedCase: SavedCase) => void;
  onRefresh: () => void;
}

function statusClasses(status?: string) {
  switch (status) {
    case "NEEDS_REVIEW":
      return "border-amber-300/35 bg-amber-400/15 text-amber-100";
    case "CLOSED_RESOLVED":
      return "border-emerald-300/25 bg-emerald-400/10 text-emerald-200";
    case "CLOSED_FALSE_POSITIVE":
      return "border-zinc-300/20 bg-zinc-400/10 text-zinc-300";
    case "IN_PROGRESS":
      return "border-sky-300/25 bg-sky-400/10 text-sky-200";
    default:
      return "border-white/10 bg-white/[0.05] text-zinc-300";
  }
}

function formatLabel(savedCase: SavedCase) {
  const raw = savedCase.alert_title || savedCase.event_type || "Saved investigation";
  return raw.replaceAll("_", " ");
}

export default function SavedCasesPanel({
  cases,
  loading,
  error,
  selectedThreadId,
  loadingThreadId,
  disabled,
  onSelect,
  onRefresh,
}: SavedCasesPanelProps) {
  return (
    <section aria-label="Saved cases" className="min-w-0">
      <div className="mb-3 flex items-center justify-between gap-3">
        <h2 className="text-[11px] font-semibold uppercase tracking-[0.18em] text-zinc-400">
          Saved Cases
        </h2>
        <button
          type="button"
          onClick={onRefresh}
          disabled={loading}
          className="rounded-md px-2 py-1 text-[11px] font-medium text-zinc-500 transition hover:bg-white/[0.05] hover:text-zinc-200 disabled:cursor-not-allowed disabled:opacity-50"
        >
          Refresh
        </button>
      </div>
      <p className="-mt-2 mb-3 text-[11px] leading-4 text-zinc-600">
        Shift handoff checkpoints.
      </p>

      {loading ? (
        <div className="space-y-2.5" aria-live="polite">
          {[0, 1].map((index) => (
            <div
              key={index}
              className="h-20 animate-pulse rounded-lg border border-white/[0.06] bg-white/[0.03]"
            />
          ))}
          <p className="text-xs text-zinc-500">Loading saved cases...</p>
        </div>
      ) : error ? (
        <div className="rounded-lg border border-rose-400/20 bg-rose-400/[0.08] p-3 text-[13px] leading-6 text-rose-100">
          <p className="font-semibold">Could not load saved cases</p>
          <p className="mt-1 text-xs text-rose-100/80">{error}</p>
        </div>
      ) : cases.length === 0 ? (
        <p className="rounded-lg border border-dashed border-white/[0.08] p-3.5 text-[13px] leading-5 text-zinc-500">
          No saved investigations yet. Run a sample alert to create a checkpoint.
        </p>
      ) : (
        <div className="max-h-[480px] space-y-2.5 overflow-y-auto pr-1">
          {cases.map((savedCase) => {
            const selected = selectedThreadId === savedCase.thread_id;
            const loadingCase = loadingThreadId === savedCase.thread_id;
            const confidence = Math.round((savedCase.confidence_score ?? 0) * 100);

            return (
              <button
                key={savedCase.thread_id}
                type="button"
                onClick={() => onSelect(savedCase)}
                disabled={disabled || loadingCase}
                title={savedCase.thread_id}
                className={`w-full rounded-lg border p-3 text-left transition focus:outline-none focus:ring-2 focus:ring-cyan-400/40 disabled:cursor-not-allowed disabled:opacity-60 ${
                  savedCase.needs_approval
                    ? "border-amber-400/30 bg-amber-400/[0.06] hover:border-amber-300/50"
                    : selected
                      ? "border-cyan-400/35 bg-cyan-400/[0.07]"
                      : "border-white/[0.07] bg-[#0d1117] hover:border-cyan-400/25"
                }`}
              >
                <div className="flex items-center gap-2">
                  <code className="rounded bg-white/[0.05] px-1.5 py-0.5 font-mono text-[11px] font-medium text-zinc-300">
                    {savedCase.thread_id.slice(0, 8)}
                  </code>
                  <span
                    className={`ml-auto rounded-full border px-2 py-0.5 text-[10px] font-bold tracking-wide ${statusClasses(savedCase.status)}`}
                  >
                    {savedCase.status ?? "UNKNOWN"}
                  </span>
                </div>
                <p className="mt-2 truncate text-[13px] font-medium text-zinc-100">
                  {formatLabel(savedCase)}
                </p>
                <p className="mt-1 text-xs text-zinc-400">
                  Confidence {confidence}% - {savedCase.completed_checks_count ?? 0} completed
                  check{(savedCase.completed_checks_count ?? 0) === 1 ? "" : "s"}
                </p>
                <p className="mt-1 text-[11px] font-medium text-zinc-500">
                  {loadingCase
                    ? "Loading checkpoint..."
                    : savedCase.needs_approval
                      ? "Paused - click to resume handoff"
                      : "Click to load checkpoint"}
                </p>
              </button>
            );
          })}
        </div>
      )}
    </section>
  );
}
