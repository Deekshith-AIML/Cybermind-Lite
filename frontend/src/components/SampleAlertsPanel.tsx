"use client";

import type { SampleAlert, SampleAlertSummary } from "@/lib/types";

interface SampleAlertsPanelProps {
  alerts: SampleAlert[];
  loading: boolean;
  error: string | null;
  runningFilename: string | null;
  actionDisabled: boolean;
  onInvestigate: (filename: string) => void;
  onRefresh: () => void;
}

const PREFERRED_ORDER: Record<string, number> = {
  "ssh_brute_force.json": 0,
  "sqli_attempt.json": 1,
  "false_positive.json": 2,
  "unfamiliar_login_vpn.json": 3,
};

function detail(item: SampleAlert, key: keyof SampleAlertSummary) {
  const value = item.summary?.[key] ?? item.alert?.[key];
  return value === undefined || value === null || value === "" ? "Unknown" : String(value);
}

function severityClasses(severity: string) {
  const normalized = severity.toLowerCase();
  if (normalized === "critical" || normalized === "high") {
    return "border-rose-300/20 bg-rose-400/10 text-rose-200";
  }
  if (normalized === "medium") return "border-amber-300/20 bg-amber-400/10 text-amber-200";
  if (normalized === "low") return "border-emerald-300/20 bg-emerald-400/10 text-emerald-200";
  return "border-white/10 bg-white/[0.05] text-zinc-300";
}

function sortAlerts(alerts: SampleAlert[]) {
  return [...alerts].sort((a, b) => {
    const aOrder = PREFERRED_ORDER[a.filename] ?? 99;
    const bOrder = PREFERRED_ORDER[b.filename] ?? 99;
    return aOrder - bOrder || a.filename.localeCompare(b.filename);
  });
}

export default function SampleAlertsPanel({
  alerts,
  loading,
  error,
  runningFilename,
  actionDisabled,
  onInvestigate,
  onRefresh,
}: SampleAlertsPanelProps) {
  const orderedAlerts = sortAlerts(alerts);

  return (
    <aside className="rounded-2xl border border-white/10 bg-white/[0.025] p-4 shadow-[0_18px_60px_rgba(0,0,0,0.35)]">
      <div className="mb-4 flex items-start justify-between gap-3">
        <div>
          <h2 className="text-sm font-semibold uppercase tracking-[0.18em] text-zinc-100">
            Sample Alerts
          </h2>
          <p className="mt-1 text-xs leading-5 text-zinc-500">
            Offline demo alerts served by FastAPI.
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
        <div className="space-y-3" aria-live="polite">
          {[0, 1, 2].map((index) => (
            <div
              key={index}
              className="h-36 animate-pulse rounded-xl border border-white/[0.06] bg-white/[0.03]"
            />
          ))}
          <p className="text-xs text-zinc-500">Loading sample alerts...</p>
        </div>
      ) : error ? (
        <div className="rounded-xl border border-rose-300/20 bg-rose-500/10 p-4 text-sm leading-6 text-rose-100">
          <p className="font-semibold">Could not load alerts</p>
          <p className="mt-1 text-rose-100/80">{error}</p>
          <p className="mt-2 text-xs text-rose-100/60">
            Start the backend on the configured API URL, then refresh.
          </p>
        </div>
      ) : orderedAlerts.length === 0 ? (
        <p className="rounded-xl border border-white/[0.06] bg-white/[0.02] p-4 text-sm text-zinc-400">
          No sample alerts were returned by the backend.
        </p>
      ) : (
        <div className="space-y-3">
          {orderedAlerts.map((item) => {
            const severity = detail(item, "severity");
            const eventType = detail(item, "event_type").replaceAll("_", " ");
            const running = runningFilename === item.filename;

            return (
              <article
                key={item.filename}
                className="group rounded-xl border border-white/[0.07] bg-[#0b0f16] p-4 transition hover:border-cyan-300/25 hover:bg-cyan-400/[0.04]"
              >
                <div className="flex items-start justify-between gap-3">
                  <code className="min-w-0 truncate text-sm font-semibold text-zinc-50">
                    {item.filename}
                  </code>
                  <span
                    className={`shrink-0 rounded-full border px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wide ${severityClasses(severity)}`}
                  >
                    {severity}
                  </span>
                </div>

                <p className="mt-2 text-xs font-medium uppercase tracking-[0.14em] text-cyan-200/80">
                  {eventType}
                </p>
                <p className="mt-2 text-sm leading-6 text-zinc-300">
                  {detail(item, "source_ip")}
                  <span className="mx-2 text-zinc-600">-&gt;</span>
                  {detail(item, "destination_host")}
                </p>
                <p className="mt-1 text-xs text-zinc-500">
                  Attempts: {detail(item, "attempts")} - {detail(item, "timestamp")}
                </p>

                {item.error ? (
                  <p className="mt-3 text-xs leading-5 text-rose-300">{item.error}</p>
                ) : null}

                <button
                  type="button"
                  onClick={() => onInvestigate(item.filename)}
                  disabled={actionDisabled || Boolean(item.error)}
                  className="mt-4 w-full rounded-lg bg-cyan-400 px-4 py-2.5 text-sm font-semibold text-zinc-950 transition hover:bg-cyan-300 focus:outline-none focus:ring-2 focus:ring-cyan-200/60 disabled:cursor-not-allowed disabled:bg-zinc-700 disabled:text-zinc-400"
                >
                  {running ? "Investigating..." : "Investigate"}
                </button>
              </article>
            );
          })}
        </div>
      )}
    </aside>
  );
}
