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
  onClearLive?: () => void;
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

function formatShortTime(value: string) {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  const day = date.toLocaleDateString([], { month: "short", day: "numeric" });
  const time = date.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hour12: false });
  return `${day} ${time}`;
}

function AlertCard({
  item,
  isLive,
  running,
  actionDisabled,
  onInvestigate,
}: {
  item: SampleAlert;
  isLive: boolean;
  running: boolean;
  actionDisabled: boolean;
  onInvestigate: (filename: string) => void;
}) {
  const severity = detail(item, "severity");
  const eventType = detail(item, "event_type").replaceAll("_", " ");
  const heading = isLive ? item.title || eventType : item.filename;
  const srcDisplay = isLive && item.src_ip ? item.src_ip : detail(item, "source_ip");
  const dstDisplay =
    isLive && item.dst_host ? item.dst_host : detail(item, "destination_host");

  return (
    <article
      className={`group rounded-lg border bg-[#0d1117] p-3 transition ${
        isLive
          ? "border-rose-400/25 hover:border-rose-300/50"
          : "border-white/[0.07] hover:border-cyan-400/25"
      }`}
    >
      {isLive ? (
        <>
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="rounded-full bg-rose-500 px-2 py-0.5 text-[10px] font-bold uppercase tracking-wide text-white">
              Live WAF
            </span>
            <span
              className={`rounded-full border px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wide ${severityClasses(severity)}`}
            >
              {severity}
            </span>
          </div>
          <p className="mt-2 text-[13px] font-semibold uppercase tracking-wide text-zinc-100">
            {eventType}
          </p>
          <p className="mt-1.5 flex flex-wrap items-center gap-x-2 font-mono text-xs text-zinc-300">
            <span>
              {srcDisplay}
              <span className="mx-1.5 text-zinc-600">-&gt;</span>
              {dstDisplay}
            </span>
            <span className="text-[11px] text-zinc-500">
              {formatShortTime(detail(item, "timestamp"))}
            </span>
          </p>
        </>
      ) : (
        <>
          <div className="flex items-start justify-between gap-2">
            <code className="min-w-0 truncate font-mono text-[13px] font-medium text-zinc-100" title={heading}>
              {heading}
            </code>
            <span
              className={`shrink-0 rounded-full border px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wide ${severityClasses(severity)}`}
            >
              {severity}
            </span>
          </div>
          <p className="mt-1.5 text-[11px] font-medium uppercase tracking-[0.12em] text-cyan-300/80">
            {eventType}
          </p>
          <p className="mt-1.5 truncate font-mono text-xs text-zinc-300">
            {srcDisplay}
            <span className="mx-1.5 text-zinc-600">-&gt;</span>
            {dstDisplay}
          </p>
          <p className="mt-1 truncate text-[11px] text-zinc-500">
            Attempts: {detail(item, "attempts")} - {detail(item, "timestamp")}
          </p>
        </>
      )}

      {item.error ? (
        <p className="mt-2 text-xs leading-5 text-rose-300">{item.error}</p>
      ) : null}

      <button
        type="button"
        onClick={() => onInvestigate(item.filename)}
        disabled={actionDisabled || Boolean(item.error)}
        className="mt-3 w-full rounded-lg bg-cyan-400 px-3 py-2 text-[13px] font-semibold text-zinc-950 transition hover:bg-cyan-300 focus:outline-none focus:ring-2 focus:ring-cyan-300/50 disabled:cursor-not-allowed disabled:bg-zinc-800 disabled:text-zinc-500"
      >
        {running ? "Investigating..." : "Investigate"}
      </button>
    </article>
  );
}

export default function SampleAlertsPanel({
  alerts,
  loading,
  error,
  runningFilename,
  actionDisabled,
  onInvestigate,
  onRefresh,
  onClearLive,
}: SampleAlertsPanelProps) {
  const liveAlerts = alerts.filter((item) => item.source === "live");
  const sampleAlerts = sortAlerts(alerts.filter((item) => item.source !== "live"));

  return (
    <section aria-label="Sample alerts" className="min-w-0">
      <div className="mb-3 flex items-center justify-between gap-3">
        <h2 className="text-[11px] font-semibold uppercase tracking-[0.18em] text-zinc-400">
          Sample Alerts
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

      {loading ? (
        <div className="space-y-2.5" aria-live="polite">
          {[0, 1, 2].map((index) => (
            <div
              key={index}
              className="h-24 animate-pulse rounded-lg border border-white/[0.06] bg-white/[0.03]"
            />
          ))}
          <p className="text-xs text-zinc-500">Loading sample alerts...</p>
        </div>
      ) : error && alerts.length === 0 ? (
        <div className="rounded-lg border border-rose-400/20 bg-rose-400/[0.08] p-3 text-[13px] leading-6 text-rose-100">
          <p className="font-semibold">Could not load alerts</p>
          <p className="mt-1 text-rose-100/80">{error}</p>
          <p className="mt-2 text-xs text-rose-100/60">
            Start the backend on the configured API URL, then refresh.
          </p>
        </div>
      ) : (
        <div className="space-y-5">
          {liveAlerts.length > 0 ? (
            <div>
              <div className="mb-2 flex items-center justify-between gap-3">
                <h3 className="text-[11px] font-semibold uppercase tracking-[0.16em] text-rose-300">
                  Live Ingested Alerts
                </h3>
                {onClearLive ? (
                  <button
                    type="button"
                    onClick={onClearLive}
                    disabled={actionDisabled}
                    className="rounded-md px-2 py-1 text-[11px] font-medium text-zinc-500 transition hover:bg-rose-400/10 hover:text-rose-200 disabled:cursor-not-allowed disabled:opacity-50"
                  >
                    Clear
                  </button>
                ) : null}
              </div>
              <div className="space-y-2.5">
                {liveAlerts.map((item) => (
                  <AlertCard
                    key={item.filename}
                    item={item}
                    isLive
                    running={runningFilename === item.filename}
                    actionDisabled={actionDisabled}
                    onInvestigate={onInvestigate}
                  />
                ))}
              </div>
            </div>
          ) : null}

          {sampleAlerts.length === 0 ? (
            <p className="rounded-lg border border-dashed border-white/[0.08] p-3.5 text-[13px] text-zinc-500">
              No sample alerts were returned by the backend.
            </p>
          ) : (
            <div className="space-y-2.5">
              {sampleAlerts.map((item) => (
                <AlertCard
                  key={item.filename}
                  item={item}
                  isLive={false}
                  running={runningFilename === item.filename}
                  actionDisabled={actionDisabled}
                  onInvestigate={onInvestigate}
                />
              ))}
            </div>
          )}
        </div>
      )}
    </section>
  );
}
