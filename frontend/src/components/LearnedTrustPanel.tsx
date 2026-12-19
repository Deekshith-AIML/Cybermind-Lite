"use client";

import type { EntityTrustItem } from "@/lib/types";

interface LearnedTrustPanelProps {
  entries: EntityTrustItem[];
  loading: boolean;
  error: string | null;
  onRefresh: () => void;
}

function trustClasses(status?: string) {
  switch (status) {
    case "trusted":
      return "border-emerald-300/25 bg-emerald-400/10 text-emerald-200";
    case "malicious":
      return "border-rose-300/25 bg-rose-400/10 text-rose-200";
    case "watch":
      return "border-amber-300/25 bg-amber-400/10 text-amber-200";
    default:
      return "border-white/10 bg-white/[0.05] text-zinc-300";
  }
}

export default function LearnedTrustPanel({
  entries,
  loading,
  error,
  onRefresh,
}: LearnedTrustPanelProps) {
  const visibleEntries = entries.slice(0, 8);

  return (
    <aside className="rounded-2xl border border-white/10 bg-white/[0.025] p-4 shadow-[0_18px_60px_rgba(0,0,0,0.35)]">
      <div className="mb-4 flex items-start justify-between gap-3">
        <div>
          <h2 className="text-sm font-semibold uppercase tracking-[0.18em] text-zinc-100">
            Learned Trust
          </h2>
          <p className="mt-1 text-xs leading-5 text-zinc-500">
            Analyst verdicts remembered for future investigations.
          </p>
        </div>
        <button
          type="button"
          onClick={onRefresh}
          disabled={loading}
          className="rounded-lg border border-white/10 bg-white/[0.04] px-2.5 py-1.5 text-xs font-medium text-zinc-300 transition hover:border-cyan-300/30 hover:text-cyan-100 disabled:cursor-not-allowed disabled:opacity-50"
        >
          Refresh
        </button>
      </div>

      {loading ? (
        <p className="text-xs text-zinc-500" aria-live="polite">
          Loading learned trust...
        </p>
      ) : error ? (
        <div className="rounded-xl border border-rose-300/20 bg-rose-500/10 p-3 text-xs leading-5 text-rose-100">
          {error}
        </div>
      ) : visibleEntries.length === 0 ? (
        <p className="rounded-xl border border-dashed border-white/10 bg-zinc-950/40 p-3.5 text-xs leading-5 text-zinc-500">
          No analyst verdicts learned yet. Reject a case or mark an entity trusted to teach
          CyberMind.
        </p>
      ) : (
        <div className="space-y-2.5">
          {visibleEntries.map((entry) => (
            <article
              key={`${entry.entity_type}-${entry.entity_value}`}
              className="rounded-xl border border-white/[0.07] bg-[#0b0f16] p-3"
            >
              <div className="flex items-center gap-2">
                <code className="min-w-0 truncate rounded bg-white/[0.06] px-1.5 py-0.5 text-[11px] text-zinc-100">
                  {entry.entity_value}
                </code>
                <span className="text-[10px] font-semibold uppercase tracking-wide text-zinc-500">
                  {entry.entity_type}
                </span>
                <span
                  className={`ml-auto rounded-full border px-2 py-0.5 text-[10px] font-bold ${trustClasses(entry.trust_status)}`}
                >
                  {entry.trust_status}
                </span>
              </div>
              {entry.reason ? (
                <p className="mt-1.5 line-clamp-2 text-[11px] leading-5 text-zinc-400">
                  {entry.reason}
                </p>
              ) : null}
            </article>
          ))}
          {entries.length > visibleEntries.length ? (
            <p className="text-[11px] text-zinc-600">
              +{entries.length - visibleEntries.length} more learned entities
            </p>
          ) : null}
        </div>
      )}
    </aside>
  );
}
