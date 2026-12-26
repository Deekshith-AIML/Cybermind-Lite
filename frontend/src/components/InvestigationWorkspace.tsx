"use client";

import { useState } from "react";

import type {
  DecisionItem,
  EntityTrustItem,
  EvidenceItem,
  EventLogItem,
  HistoricalIncident,
  HumanDecision,
  HypothesisItem,
  InvestigationResult,
  KbReference,
  ProposedAction,
} from "@/lib/types";

interface InvestigationWorkspaceProps {
  result: InvestigationResult | null;
  isInvestigating: boolean;
  isDeciding: boolean;
  error: string | null;
  showHandoffBanner?: boolean;
  onDecision: (
    decision: HumanDecision,
    options?: { analystNote: string; markEntityTrusted: boolean },
  ) => void;
}

type TabId = "overview" | "state" | "knowledge" | "report";

const TABS: { id: TabId; label: string }[] = [
  { id: "overview", label: "Overview & Triage" },
  { id: "state", label: "Adaptive State & Timeline" },
  { id: "knowledge", label: "Knowledge & Memory" },
  { id: "report", label: "Final Report" },
];

function statusClasses(status?: string) {
  switch (status) {
    case "NEEDS_REVIEW":
      return "border-amber-300/30 bg-amber-400/10 text-amber-200";
    case "CLOSED_RESOLVED":
      return "border-emerald-300/30 bg-emerald-400/10 text-emerald-200";
    case "CLOSED_FALSE_POSITIVE":
      return "border-zinc-300/20 bg-zinc-400/10 text-zinc-200";
    case "IN_PROGRESS":
      return "border-sky-300/30 bg-sky-400/10 text-sky-200";
    default:
      return "border-white/10 bg-white/[0.05] text-zinc-200";
  }
}

function confidencePercent(value?: number) {
  const percent = Math.round((value ?? 0) * 100);
  return Math.min(100, Math.max(0, percent));
}

function confidenceBarClass(percent: number) {
  if (percent >= 80) return "bg-rose-400";
  if (percent >= 50) return "bg-amber-400";
  if (percent >= 30) return "bg-sky-400";
  return "bg-emerald-400";
}

function IocChips({ label, values }: { label: string; values?: string[] }) {
  const chips = values ?? [];
  return (
    <div className="min-w-0">
      <p className="text-[11px] font-semibold uppercase tracking-[0.16em] text-zinc-500">{label}</p>
      {chips.length > 0 ? (
        <div className="mt-2 flex flex-wrap gap-1.5">
          {chips.map((ioc) => (
            <code
              key={ioc}
              className="rounded-md border border-white/[0.08] bg-[#111622] px-2 py-1 font-mono text-xs text-cyan-100"
            >
              {ioc}
            </code>
          ))}
        </div>
      ) : (
        <p className="mt-2 text-xs text-zinc-500">None</p>
      )}
    </div>
  );
}

function MitreChips({ techniques }: { techniques?: string[] }) {
  const chips = techniques ?? [];
  return (
    <div className="min-w-0">
      <p className="text-[11px] font-semibold uppercase tracking-[0.16em] text-zinc-500">
        MITRE ATT&amp;CK
      </p>
      {chips.length > 0 ? (
        <div className="mt-2 flex flex-wrap gap-1.5">
          {chips.map((technique) => (
            <code
              key={technique}
              className="rounded-md border border-cyan-400/20 bg-cyan-400/[0.08] px-2 py-1 font-mono text-xs text-cyan-100"
            >
              {technique}
            </code>
          ))}
        </div>
      ) : (
        <p className="mt-2 text-xs text-zinc-500">None</p>
      )}
    </div>
  );
}

function hypothesisStatusClasses(status?: string) {
  switch (status) {
    case "supported":
      return "border-emerald-300/25 bg-emerald-400/10 text-emerald-200";
    case "weakened":
      return "border-amber-300/25 bg-amber-400/10 text-amber-200";
    case "refuted":
      return "border-zinc-300/20 bg-zinc-400/10 text-zinc-300";
    default:
      return "border-sky-300/25 bg-sky-400/10 text-sky-200";
  }
}

/** Analyst-friendly hypothesis states (backend statuses stay untouched). */
function hypothesisStatusLabel(status?: string) {
  switch (status) {
    case "supported":
      return "Confirmed";
    case "weakened":
      return "Weakened";
    case "refuted":
      return "Refuted";
    default:
      return "Active";
  }
}

function EvidenceIdChips({ label, ids }: { label: string; ids?: string[] }) {
  const values = ids ?? [];
  return (
    <div>
      <p className="text-[11px] font-semibold uppercase tracking-[0.14em] text-zinc-500">{label}</p>
      {values.length > 0 ? (
        <div className="mt-1.5 flex flex-wrap gap-1.5">
          {values.map((id) => (
            <code
              key={`${label}-${id}`}
              className="rounded bg-white/[0.05] px-1.5 py-0.5 font-mono text-[11px] text-zinc-200"
            >
              [{id}]
            </code>
          ))}
        </div>
      ) : (
        <p className="mt-1 text-xs text-zinc-600">None</p>
      )}
    </div>
  );
}

function HypothesesPanel({ items }: { items?: HypothesisItem[] }) {
  const hypotheses = items ?? [];
  return (
    <section className="rounded-xl border border-white/[0.07] bg-[#0d1117] p-5">
      <div className="mb-4 flex items-center justify-between gap-3">
        <div>
          <h3 className="text-sm font-semibold text-zinc-50">Hypotheses</h3>
          <p className="mt-0.5 text-xs text-zinc-500">Adaptive state weighed by the correlator.</p>
        </div>
        <span className="rounded-full border border-white/10 bg-white/[0.04] px-2.5 py-1 text-xs text-sky-200">
          {hypotheses.length} tracked
        </span>
      </div>
      {hypotheses.length === 0 ? (
        <p className="rounded-xl border border-dashed border-white/10 bg-zinc-950/40 p-4 text-sm text-zinc-500">
          No hypotheses recorded yet.
        </p>
      ) : (
        <div className="space-y-3">
          {hypotheses.map((item) => (
            <article key={item.id} className="rounded-lg border border-white/[0.07] bg-[#111622] p-4">
              <div className="flex flex-wrap items-center gap-2">
                <code className="rounded bg-cyan-400/15 px-2 py-1 font-mono text-xs font-semibold text-cyan-100">
                  [{item.id}]
                </code>
                <span
                  className={`rounded-full border px-2 py-0.5 text-[11px] font-bold uppercase tracking-wide ${hypothesisStatusClasses(item.status)}`}
                  title={item.status}
                >
                  {hypothesisStatusLabel(item.status)}
                </span>
                <span className="ml-auto text-xs font-medium text-zinc-300">
                  {confidencePercent(item.confidence)}% confidence
                </span>
              </div>
              <p className="mt-2 text-sm font-medium leading-6 text-zinc-100">{item.statement}</p>
              <div className="mt-3 grid gap-3 sm:grid-cols-2">
                <EvidenceIdChips label="Supporting" ids={item.supporting_evidence} />
                <EvidenceIdChips label="Weakening" ids={item.weakening_evidence} />
              </div>
            </article>
          ))}
        </div>
      )}
    </section>
  );
}

function ChecksAndQuestionsPanel({
  completedChecks,
  openQuestions,
}: {
  completedChecks?: string[];
  openQuestions?: string[];
}) {
  const uniqueChecks = [...new Set(completedChecks ?? [])];
  return (
    <section className="rounded-xl border border-white/[0.07] bg-[#0d1117] p-5">
      <h3 className="text-sm font-semibold text-zinc-50">Adaptive State</h3>
      <p className="mt-0.5 text-xs text-zinc-500">Completed work is not repeated; open items drive pivots.</p>
      <div className="mt-4 space-y-5">
        <IocChips label="Completed Checks" values={uniqueChecks} />
        <div>
          <p className="text-[11px] font-semibold uppercase tracking-[0.16em] text-zinc-500">
            Open Questions
          </p>
          {(openQuestions?.length ?? 0) > 0 ? (
            <ul className="mt-2 space-y-2">
              {openQuestions?.map((question) => (
                <li
                  key={question}
                  className="rounded-lg border border-amber-300/15 bg-amber-400/[0.06] px-3 py-2 text-xs leading-5 text-amber-100"
                >
                  {question}
                </li>
              ))}
            </ul>
          ) : (
            <p className="mt-2 text-xs text-zinc-500">No open questions</p>
          )}
        </div>
      </div>
    </section>
  );
}

function DecisionHistoryPanel({ items }: { items?: DecisionItem[] }) {
  const decisions = items ?? [];
  return (
    <section className="rounded-xl border border-white/[0.07] bg-[#0d1117] p-5">
      <div className="mb-4 flex items-center justify-between gap-3">
        <div>
          <h3 className="text-sm font-semibold text-zinc-50">Decision History</h3>
          <p className="mt-0.5 text-xs text-zinc-500">Why the planner pivoted or continued.</p>
        </div>
        <span className="rounded-full border border-white/10 bg-white/[0.04] px-2.5 py-1 text-xs text-zinc-200">
          {decisions.length} steps
        </span>
      </div>
      {decisions.length === 0 ? (
        <p className="rounded-xl border border-dashed border-white/10 bg-zinc-950/40 p-4 text-sm text-zinc-500">
          No decisions recorded yet.
        </p>
      ) : (
        <ol className="max-h-96 space-y-3 overflow-y-auto pr-1">
          {decisions.map((item) => (
            <li key={`${item.step}-${item.agent}`} className="rounded-lg border border-white/[0.07] bg-[#111622] p-4">
              <div className="flex flex-wrap items-center gap-2">
                <code className="rounded bg-white/[0.05] px-1.5 py-0.5 font-mono text-[11px] text-zinc-300">
                  Step {item.step}
                </code>
                <span className="text-xs font-semibold text-zinc-100">{item.agent}</span>
              </div>
              <p className="mt-2 text-sm leading-6 text-zinc-300">{item.reason}</p>
              <p className="mt-1.5 text-xs leading-5 text-cyan-100/80">
                <span className="font-semibold">Next:</span> {item.next_action}
              </p>
            </li>
          ))}
        </ol>
      )}
    </section>
  );
}

function KnowledgeHistoricalPanel({
  kbReferences,
  historicalIncidents,
  entityTrustMatches,
}: {
  kbReferences?: KbReference[];
  historicalIncidents?: HistoricalIncident[];
  entityTrustMatches?: EntityTrustItem[];
}) {
  const kbItems = kbReferences ?? [];
  const historicalItems = historicalIncidents ?? [];
  const trustItems = entityTrustMatches ?? [];

  return (
    <section className="rounded-xl border border-white/[0.07] bg-[#0d1117] p-5">
      <div className="mb-4">
        <h3 className="text-sm font-semibold text-zinc-50">Knowledge &amp; Memory</h3>
        <p className="mt-0.5 text-xs leading-5 text-zinc-500">
          Local references guide checks; they do not override current evidence.
        </p>
      </div>

      <div className="space-y-6">
        <div>
          <p className="mb-2 text-[11px] font-bold uppercase tracking-[0.16em] text-zinc-400">
            Knowledge Base
          </p>
          {kbItems.length === 0 ? (
            <p className="text-xs text-zinc-500">No KB references retrieved.</p>
          ) : (
            <div className="space-y-2.5">
              {kbItems.map((item) => (
                <article key={item.id} className="rounded-lg border border-white/[0.07] bg-[#111622] p-4">
                  <div className="flex flex-wrap items-center gap-2">
                    <code className="rounded bg-violet-400/15 px-2 py-1 font-mono text-xs font-semibold text-violet-100">
                      [{item.id}]
                    </code>
                    <span className="min-w-0 truncate text-xs font-medium text-zinc-200">{item.title}</span>
                    {typeof item.score === "number" ? (
                      <span className="ml-auto text-[11px] text-zinc-500">{item.score.toFixed(2)}</span>
                    ) : null}
                  </div>
                  <p className="mt-1 text-[11px] text-zinc-500">{item.source}</p>
                  <p className="mt-1.5 line-clamp-3 text-[13px] leading-relaxed text-zinc-400">{item.snippet}</p>
                </article>
              ))}
            </div>
          )}
        </div>

        <div>
          <p className="mb-2 text-[11px] font-bold uppercase tracking-[0.16em] text-zinc-400">
            Historical Incidents
          </p>
          {historicalItems.length === 0 ? (
            <p className="text-xs text-zinc-500">No similar historical incidents retrieved.</p>
          ) : (
            <div className="space-y-2.5">
              {historicalItems.map((item) => (
                <article key={item.id} className="rounded-lg border border-white/[0.07] bg-[#111622] p-4">
                  <div className="flex flex-wrap items-center gap-2">
                    <code className="rounded bg-amber-400/15 px-2 py-1 font-mono text-xs font-semibold text-amber-100">
                      [{item.id}]
                    </code>
                    <span className="text-xs font-medium text-zinc-200">{item.title}</span>
                  </div>
                  <p className="mt-1.5 text-[11px] leading-5 text-zinc-500">
                    Outcome: {item.outcome} - Resolving check: {item.resolving_check}
                  </p>
                  <p className="mt-1 line-clamp-3 text-[13px] leading-relaxed text-zinc-400">{item.summary}</p>
                </article>
              ))}
            </div>
          )}
        </div>

        <div>
          <p className="mb-2 text-[11px] font-bold uppercase tracking-[0.16em] text-zinc-400">
            Learned Entity Trust Matches
          </p>
          {trustItems.length === 0 ? (
            <p className="text-xs text-zinc-500">No learned verdicts matched this case.</p>
          ) : (
            <div className="space-y-2.5">
              {trustItems.map((item) => (
                <article
                  key={`${item.entity_type}-${item.entity_value}`}
                  className="rounded-lg border border-white/[0.07] bg-[#111622] p-4"
                >
                  <div className="flex flex-wrap items-center gap-2">
                    <code className="rounded bg-emerald-400/15 px-2 py-1 text-xs font-semibold text-emerald-100">
                      {item.entity_value}
                    </code>
                    <span className="text-[11px] uppercase tracking-wide text-zinc-500">
                      {item.entity_type}
                    </span>
                    <span
                      className={`ml-auto rounded-full border px-2 py-0.5 text-[10px] font-bold uppercase ${
                        item.trust_status === "trusted"
                          ? "border-emerald-300/25 bg-emerald-400/10 text-emerald-200"
                          : item.trust_status === "malicious"
                            ? "border-rose-300/25 bg-rose-400/10 text-rose-200"
                            : "border-amber-300/25 bg-amber-400/10 text-amber-200"
                      }`}
                    >
                      {item.trust_status}
                    </span>
                  </div>
                  <p className="mt-1.5 text-xs leading-5 text-zinc-400">
                    {item.reason || "Analyst feedback"}
                  </p>
                </article>
              ))}
            </div>
          )}
        </div>
      </div>
    </section>
  );
}

/** Plain-English summary builder mirroring backend reporter._plain_summary. */
function buildPlainSummary(result: InvestigationResult): string {
  const report = result.final_report || "";
  const confidence = confidencePercent(result.confidence_score);
  const match = report.match(/([A-Za-z][A-Za-z ]+?) activity from (\S+) against (\S+?)(?: produced| involved|,|\.|$)/);
  const what = match
    ? `${match[1].trim().replace(/^./, (c) => c.toUpperCase())} activity was detected from ${match[2]} targeting ${match[3]}.`
    : `Suspicious activity was investigated with ${confidence}% confidence.`;
  const statusWords = (result.status || "NEEDS REVIEW").replaceAll("_", " ").toLowerCase();
  const risk = `The confidence is ${confidence}% (status: ${statusWords}).`;
  const next =
    confidence < 30
      ? "This looks like a false positive, so it can be closed without taking action."
      : "An analyst needs to review the evidence next; any response actions are drafted in dry-run mode and nothing is executed yet.";
  return `${what} ${risk} ${next}`;
}

/**
 * Remove the legacy duplicated "Recommended Actions" list from saved reports
 * and replace it with the plain-English Summary. New backend reports already
 * carry Summary natively, so this is a no-op for them. Used for both display
 * and .md export so recommendations appear exactly once (the cards below).
 */
function cleanReportText(result: InvestigationResult): string {
  const raw = result.final_report || "";
  if (!raw) return raw;
  const lines = raw.split("\n");
  const startIdx = lines.findIndex((line) =>
    /^#{0,6}\s*Recommended Actions\s*:?\s*$/i.test(line.trim()),
  );
  if (startIdx === -1) return raw;
  let endIdx = lines.length;
  for (let i = startIdx + 1; i < lines.length; i += 1) {
    if (/^#{1,6}\s+/.test(lines[i].trim())) {
      endIdx = i;
      break;
    }
  }
  const before = lines.slice(0, startIdx).join("\n").trimEnd();
  const after = endIdx < lines.length ? lines.slice(endIdx).join("\n").trim() : "";
  const summary = `Summary\n\n${buildPlainSummary(result)}`;
  return [before, summary, after].filter(Boolean).join("\n\n");
}

function downloadReport(result: InvestigationResult) {
  if (!result.final_report) return;
  const blob = new Blob([cleanReportText(result)], { type: "text/markdown;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = `cybermind-report-${result.thread_id}.md`;
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}

function EvidencePanel({
  title,
  description,
  items,
  accentClass,
}: {
  title: string;
  description: string;
  items?: EvidenceItem[];
  accentClass: string;
}) {
  const evidence = items ?? [];

  return (
    <section className="rounded-xl border border-white/[0.07] bg-[#0d1117] p-5">
      <div className="mb-4 flex items-center justify-between gap-3">
        <div>
          <h3 className="text-sm font-semibold text-zinc-50">{title}</h3>
          <p className="mt-0.5 text-xs text-zinc-500">{description}</p>
        </div>
        <span
          className={`rounded-full border border-white/10 bg-white/[0.04] px-2.5 py-1 text-xs font-medium ${accentClass}`}
        >
          {evidence.length} items
        </span>
      </div>

      {evidence.length === 0 ? (
        <p className="rounded-xl border border-dashed border-white/10 bg-zinc-950/40 p-4 text-sm text-zinc-500">
          No evidence in this channel yet.
        </p>
      ) : (
        <div className="space-y-3">
          {evidence.map((item) => (
            <article
              key={`${item.id}-${item.agent}`}
              className="rounded-lg border border-white/[0.07] bg-[#111622] p-4"
            >
              <div className="flex flex-wrap items-center gap-2">
                <code className="rounded-md bg-cyan-400/15 px-2 py-1 font-mono text-xs font-semibold text-cyan-100">
                  [{item.id}]
                </code>
                <span className="text-xs font-medium text-zinc-300">{item.agent}</span>
                {item.timestamp ? (
                  <span className="ml-auto font-mono text-[11px] text-zinc-500">{item.timestamp}</span>
                ) : null}
              </div>
              <p className="mt-2 text-sm leading-6 text-zinc-200">{item.finding}</p>
            </article>
          ))}
        </div>
      )}
    </section>
  );
}

function AuditTrail({ items }: { items?: EventLogItem[] }) {
  const events = items ?? [];

  return (
    <section className="rounded-xl border border-white/[0.07] bg-[#0d1117] p-5">
      <div className="mb-4">
        <h3 className="text-sm font-semibold text-zinc-50">Agent Event Log</h3>
        <p className="mt-0.5 text-xs text-zinc-500">Chronological agent actions and decisions.</p>
      </div>

      {events.length === 0 ? (
        <p className="rounded-xl border border-dashed border-white/10 bg-zinc-950/40 p-4 text-sm text-zinc-500">
          No audit events yet.
        </p>
      ) : (
        <ol className="max-h-96 space-y-0 overflow-y-auto pr-1">
          {events.map((event, index) => (
            <li key={`${event.id}-${index}`} className="relative flex gap-3 pb-4 last:pb-0">
              <div className="flex flex-col items-center">
                <span className="z-10 h-2.5 w-2.5 rounded-full border border-cyan-300/50 bg-cyan-400" />
                {index < events.length - 1 ? (
                  <span className="mt-1 w-px flex-1 bg-white/[0.08]" aria-hidden="true" />
                ) : null}
              </div>
              <div className="min-w-0 flex-1 pb-1">
                <div className="flex flex-wrap items-center gap-2">
                  <code className="rounded bg-white/[0.05] px-1.5 py-0.5 font-mono text-[11px] text-zinc-300">
                    {event.id}
                  </code>
                  <span className="text-xs font-semibold text-zinc-100">{event.agent}</span>
                  <span className="text-xs text-cyan-100/80">{event.action}</span>
                  {event.timestamp ? (
                    <span className="ml-auto font-mono text-[11px] text-zinc-500">{event.timestamp}</span>
                  ) : null}
                </div>
                <p className="mt-1 text-sm leading-6 text-zinc-400">{event.note}</p>
              </div>
            </li>
          ))}
        </ol>
      )}
    </section>
  );
}

function confidenceRisk(pct: number): { label: string; stroke: string; textClass: string } {
  if (pct >= 75) return { label: "High", stroke: "#fb7185", textClass: "text-rose-300" };
  if (pct >= 40) return { label: "Moderate", stroke: "#fbbf24", textClass: "text-amber-300" };
  return { label: "Low", stroke: "#34d399", textClass: "text-emerald-300" };
}

function ConfidenceGaugeCard({ score, status }: { score?: number; status?: string }) {
  const pct = confidencePercent(score);
  const risk = confidenceRisk(pct);
  return (
    <div className="min-w-0 rounded-xl border border-white/[0.07] bg-[#111622] p-4">
      <p className="text-[11px] font-semibold uppercase tracking-[0.16em] text-zinc-500">
        Confidence &amp; Risk
      </p>
      <div className="relative mx-auto mt-3 w-full max-w-[180px]">
        <svg
          viewBox="0 0 120 68"
          className="w-full"
          role="img"
          aria-label={`Confidence ${pct} percent, ${risk.label} risk`}
        >
          <path
            d="M 8 62 A 52 52 0 0 1 112 62"
            fill="none"
            stroke="rgba(148,163,184,0.25)"
            strokeWidth="10"
            strokeLinecap="round"
          />
          <path
            d="M 8 62 A 52 52 0 0 1 112 62"
            fill="none"
            stroke={risk.stroke}
            strokeWidth="10"
            strokeLinecap="round"
            pathLength={100}
            strokeDasharray="100"
            strokeDashoffset={100 - pct}
          />
        </svg>
        <div className="absolute inset-x-0 bottom-0 text-center">
          <span className="text-2xl font-bold leading-none text-zinc-50">{pct}%</span>
        </div>
      </div>
      <div className="mt-2.5 flex flex-wrap items-center justify-center gap-1.5">
        <span
          className={`rounded-full border border-white/[0.08] bg-white/[0.03] px-2.5 py-1 text-xs font-semibold ${risk.textClass}`}
        >
          {risk.label} risk
        </span>
        <span className="rounded-full border border-white/[0.08] bg-white/[0.03] px-2.5 py-1 font-mono text-[11px] text-zinc-300">
          {status || "UNKNOWN"}
        </span>
      </div>
    </div>
  );
}

function CoverageBreakdownCard({
  evidenceCount,
  kbCount,
  histCount,
  checksCount,
}: {
  evidenceCount: number;
  kbCount: number;
  histCount: number;
  checksCount: number;
}) {
  const total = evidenceCount + kbCount + histCount;
  const segments = [
    { label: "Evidence items", count: evidenceCount, barClass: "bg-cyan-400" },
    { label: "KB playbooks cited", count: kbCount, barClass: "bg-violet-400" },
    { label: "Historical incidents", count: histCount, barClass: "bg-amber-400" },
  ];
  return (
    <div className="min-w-0 rounded-xl border border-white/[0.07] bg-[#111622] p-4">
      <p className="text-[11px] font-semibold uppercase tracking-[0.16em] text-zinc-500">
        Evidence &amp; Coverage
      </p>
      {total > 0 ? (
        <>
          <div className="mt-3 flex h-2.5 w-full overflow-hidden rounded-full bg-white/[0.06]">
            {segments
              .filter((s) => s.count > 0)
              .map((s) => (
                <div
                  key={s.label}
                  className={`h-full ${s.barClass}`}
                  style={{ width: `${Math.round((s.count / total) * 100)}%` }}
                />
              ))}
          </div>
          <ul className="mt-3 space-y-1.5">
            {segments.map((s) => (
              <li key={s.label} className="flex items-center gap-2 text-[13px] text-zinc-300">
                <span aria-hidden="true" className={`h-2 w-2 shrink-0 rounded-full ${s.barClass}`} />
                <span className="min-w-0 flex-1 truncate">{s.label}</span>
                <span className="font-mono text-xs text-zinc-400">{s.count}</span>
              </li>
            ))}
          </ul>
        </>
      ) : (
        <p className="mt-3 text-[13px] leading-6 text-zinc-500">
          No evidence, KB, or historical items were collected for this case.
        </p>
      )}
      <div className="mt-3.5 flex flex-wrap items-center gap-1.5 border-t border-white/[0.06] pt-3">
        <span className="rounded-full border border-white/[0.08] bg-white/[0.03] px-2.5 py-1 font-mono text-[11px] text-zinc-300">
          {checksCount} completed checks
        </span>
        <span className="rounded-full border border-emerald-300/25 bg-emerald-400/10 px-2.5 py-1 text-[11px] font-semibold text-emerald-200">
          0 repeated checks
        </span>
      </div>
    </div>
  );
}

function hypothesisBarClass(status?: string) {
  switch (status) {
    case "supported":
      return "bg-emerald-400";
    case "weakened":
      return "bg-amber-400";
    case "refuted":
      return "bg-zinc-500";
    default:
      return "bg-sky-400";
  }
}

function HypothesisOutcomeCard({ items }: { items?: HypothesisItem[] }) {
  const hypotheses = (items ?? []).slice(0, 5);
  return (
    <div className="min-w-0 rounded-xl border border-white/[0.07] bg-[#111622] p-4">
      <p className="text-[11px] font-semibold uppercase tracking-[0.16em] text-zinc-500">
        Hypothesis Outcomes
      </p>
      {hypotheses.length === 0 ? (
        <p className="mt-3 text-[13px] leading-6 text-zinc-500">
          No hypotheses were recorded for this case.
        </p>
      ) : (
        <ul className="mt-3 space-y-3">
          {hypotheses.map((item) => (
            <li key={item.id}>
              <div className="flex items-center gap-2">
                <code className="shrink-0 rounded bg-cyan-400/15 px-1.5 py-0.5 font-mono text-[11px] font-semibold text-cyan-100">
                  [{item.id}]
                </code>
                <span
                  className={`shrink-0 rounded-full border px-2 py-0.5 text-[10px] font-bold uppercase tracking-wide ${hypothesisStatusClasses(item.status)}`}
                  title={item.status}
                >
                  {hypothesisStatusLabel(item.status)}
                </span>
                <span className="ml-auto font-mono text-[11px] text-zinc-400">
                  {confidencePercent(item.confidence)}%
                </span>
              </div>
              <p className="mt-1.5 line-clamp-2 text-xs leading-5 text-zinc-400">{item.statement}</p>
              <div className="mt-1.5 h-1.5 overflow-hidden rounded-full bg-white/[0.06]">
                <div
                  className={`h-full rounded-full ${hypothesisBarClass(item.status)}`}
                  style={{ width: `${confidencePercent(item.confidence)}%` }}
                />
              </div>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

function MitreFlowStrip({ techniques }: { techniques?: string[] }) {
  const list = techniques ?? [];
  return (
    <div className="min-w-0 rounded-xl border border-white/[0.07] bg-[#111622] p-4">
      <p className="text-[11px] font-semibold uppercase tracking-[0.16em] text-zinc-500">
        MITRE ATT&amp;CK Flow
      </p>
      {list.length > 0 ? (
        <div className="mt-2.5 flex flex-wrap items-center gap-1.5">
          {list.map((technique, index) => (
            <span key={`${technique}-${index}`} className="flex items-center gap-1.5">
              {index > 0 ? (
                <span aria-hidden="true" className="text-xs text-zinc-600">
                  &rarr;
                </span>
              ) : null}
              <code className="rounded-md border border-cyan-400/25 bg-cyan-400/[0.08] px-2 py-1 font-mono text-xs text-cyan-100">
                {technique}
              </code>
            </span>
          ))}
        </div>
      ) : (
        <p className="mt-2 text-[13px] text-zinc-500">No MITRE techniques detected.</p>
      )}
    </div>
  );
}

function actionStatusClasses(status?: string) {
  switch (status) {
    case "executed_dry_run":
      return "border-emerald-300/30 bg-emerald-400/10 text-emerald-200";
    case "skipped":
      return "border-zinc-300/20 bg-zinc-400/10 text-zinc-300";
    default:
      return "border-amber-300/30 bg-amber-400/10 text-amber-200";
  }
}

function connectorClasses(connector?: string) {
  switch (connector) {
    case "firewall":
      return "border-rose-300/25 bg-rose-400/10 text-rose-200";
    case "identity":
      return "border-sky-300/25 bg-sky-400/10 text-sky-200";
    case "edr":
      return "border-violet-300/25 bg-violet-400/10 text-violet-200";
    default:
      return "border-white/10 bg-white/[0.05] text-zinc-200";
  }
}

function ResponseActionsPanel({ actions }: { actions?: ProposedAction[] }) {
  const draftedActions = actions ?? [];

  return (
    <section className="h-full min-w-0 rounded-xl border border-white/[0.07] bg-[#0d1117] p-5">
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <div>
          <h3 className="text-sm font-semibold text-zinc-50">Dry-Run Response Actions</h3>
          <p className="mt-0.5 text-xs leading-5 text-zinc-500">
            Governed connector drafts — audit payloads only. Nothing is executed until an
            analyst approves, and even then only in dry-run mode.
          </p>
        </div>
        <span className="rounded-full border border-white/10 bg-white/[0.04] px-2.5 py-1 text-xs text-zinc-200">
          {draftedActions.length} drafted
        </span>
      </div>

      {draftedActions.length === 0 ? (
        <p className="rounded-xl border border-dashed border-white/10 bg-zinc-950/40 p-4 text-sm text-zinc-500">
          No response actions drafted for this case — confidence is below the response
          threshold or no eligible target was found.
        </p>
      ) : (
        <div className="grid gap-3">
          {draftedActions.map((action) => (
            <article
              key={action.id}
              className="rounded-lg border border-white/[0.07] bg-[#111622] p-4"
            >
              <div className="flex flex-wrap items-center gap-2">
                <span
                  className={`rounded-full border px-2 py-0.5 text-[10px] font-bold uppercase tracking-wide ${connectorClasses(action.connector)}`}
                >
                  {action.connector}
                </span>
                <code className="rounded bg-white/[0.06] px-1.5 py-0.5 text-[11px] text-zinc-200">
                  {action.id}
                </code>
                <span
                  className={`ml-auto rounded-full border px-2 py-0.5 text-[10px] font-bold uppercase tracking-wide ${actionStatusClasses(action.status)}`}
                >
                  {action.status.replace(/_/g, " ")}
                </span>
              </div>
              <p className="mt-2 text-sm font-medium text-zinc-100">
                Target: <span className="font-mono text-cyan-100">{action.target}</span>
                <span className="ml-2 text-[10px] font-bold uppercase tracking-wide text-zinc-500">
                  {action.mode}
                </span>
              </p>
              <pre className="mt-2.5 w-full max-w-full overflow-x-auto whitespace-pre-wrap break-words rounded-lg border border-white/[0.06] bg-zinc-950/70 p-3 font-mono text-[11px] leading-5 text-emerald-100/90">
                {action.command_or_payload}
              </pre>
              <p className="mt-2 text-xs leading-5 text-zinc-400">{action.reason}</p>
            </article>
          ))}
        </div>
      )}
    </section>
  );
}

export default function InvestigationWorkspace({
  result,
  isInvestigating,
  isDeciding,
  error,
  showHandoffBanner = false,
  onDecision,
}: InvestigationWorkspaceProps) {
  const confidence = confidencePercent(result?.confidence_score);
  const [analystNote, setAnalystNote] = useState("");
  const [markEntityTrusted, setMarkEntityTrusted] = useState(false);
  const [activeTab, setActiveTab] = useState<TabId>("overview");

  const resultThreadId = result?.thread_id;
  const [lastThreadId, setLastThreadId] = useState(resultThreadId);
  if (lastThreadId !== resultThreadId) {
    // Reset to Overview whenever a new investigation/thread loads.
    setLastThreadId(resultThreadId);
    setActiveTab("overview");
  }

  const tabButtonClass = (tabId: TabId) =>
    `-mb-px border-b-2 px-3.5 py-2.5 text-sm font-medium transition focus:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400/40 sm:px-4 ${
      activeTab === tabId
        ? "border-cyan-400 text-zinc-50"
        : "border-transparent text-zinc-500 hover:border-white/[0.14] hover:text-zinc-200"
    }`;

  return (
    <section className="min-w-0 space-y-5 scroll-mt-16">
      {error ? (
        <div
          role="alert"
          className="rounded-xl border border-rose-400/25 bg-rose-400/[0.08] p-4 text-sm leading-6 text-rose-100"
        >
          <p className="font-semibold">Investigation request failed</p>
          <p className="mt-1 text-rose-100/80">{error}</p>
        </div>
      ) : null}

      {isInvestigating ? (
        /* The live trace card renders directly above this workspace. */
        <div className="flex min-h-[420px] items-center justify-center rounded-xl border border-dashed border-white/[0.08] bg-[#0d1117] p-8 text-center">
          <div>
            <svg
              aria-hidden="true"
              className="mx-auto h-10 w-10 animate-spin text-cyan-300"
              fill="none"
              stroke="currentColor"
              strokeWidth="2"
              viewBox="0 0 24 24"
            >
              <path
                className="opacity-25"
                strokeLinecap="round"
                d="M12 3a9 9 0 019 9"
              />
              <path
                strokeLinecap="round"
                d="M21 12a9 9 0 11-18 0 9 9 0 0118 0z"
              />
            </svg>
            <h2 className="mt-5 text-lg font-semibold text-zinc-50">
              Investigation in progress
            </h2>
            <p className="mx-auto mt-2 max-w-md text-sm leading-6 text-zinc-400">
              The live agent trace above streams each check as it runs. The
              four-tab workspace fills in when the final report arrives.
            </p>
          </div>
        </div>
      ) : !result ? (
        <div className="rounded-xl border border-white/[0.07] bg-[#0d1117] px-6 py-14 text-center sm:px-10">
          <div className="relative mx-auto flex h-16 w-16 items-center justify-center rounded-full border border-cyan-400/25 bg-cyan-400/[0.07] text-cyan-300">
            <span aria-hidden="true" className="absolute inset-0 animate-ping rounded-full border border-cyan-400/15" />
            <svg
              aria-hidden="true"
              className="relative h-8 w-8"
              fill="none"
              stroke="currentColor"
              strokeWidth="1.6"
              viewBox="0 0 24 24"
            >
              <path
                strokeLinecap="round"
                strokeLinejoin="round"
                d="M12 3l7 2.8v5.4c0 4.4-2.9 7.4-7 9.3-4.1-1.9-7-4.9-7-9.3V5.8L12 3z"
              />
              <path strokeLinecap="round" strokeLinejoin="round" d="M9 12l2 2 4-4.2" />
            </svg>
          </div>
          <h2 className="mt-6 text-xl font-semibold tracking-tight text-zinc-50">
            Adaptive SOC Investigation Workspace
          </h2>
          <p className="mx-auto mt-2.5 max-w-lg text-sm leading-6 text-zinc-400">
            Select a sample alert from the sidebar to run the six-agent pipeline. Evidence,
            confidence reasoning, and the full audit trail will appear here in real time.
          </p>

          <div className="mx-auto mt-9 grid max-w-3xl gap-3 text-left sm:grid-cols-3">
            <div className="rounded-lg border border-white/[0.07] bg-[#111622] p-4">
              <svg
                aria-hidden="true"
                className="h-5 w-5 text-cyan-300"
                fill="none"
                stroke="currentColor"
                strokeWidth="1.8"
                viewBox="0 0 24 24"
              >
                <circle cx="5" cy="6" r="2.2" />
                <circle cx="19" cy="6" r="2.2" />
                <circle cx="12" cy="18" r="2.2" />
                <path strokeLinecap="round" d="M7 7l3.5 8.5M17 7l-3.5 8.5M7.2 6h9.6" />
              </svg>
              <p className="mt-3 text-sm font-semibold text-zinc-100">6-Agent LangGraph Pipeline</p>
              <p className="mt-1 text-xs leading-5 text-zinc-500">
                Planner-led loop streams every agent step live over SSE.
              </p>
            </div>
            <div className="rounded-lg border border-white/[0.07] bg-[#111622] p-4">
              <svg
                aria-hidden="true"
                className="h-5 w-5 text-cyan-300"
                fill="none"
                stroke="currentColor"
                strokeWidth="1.8"
                viewBox="0 0 24 24"
              >
                <circle cx="12" cy="12" r="8.5" />
                <circle cx="12" cy="12" r="4" />
                <path strokeLinecap="round" d="M12 1.8v3M12 19.2v3M1.8 12h3M19.2 12h3" />
              </svg>
              <p className="mt-3 text-sm font-semibold text-zinc-100">MITRE ATT&amp;CK Mapping</p>
              <p className="mt-1 text-xs leading-5 text-zinc-500">
                Correlated techniques grounded in the local playbook KB.
              </p>
            </div>
            <div className="rounded-lg border border-white/[0.07] bg-[#111622] p-4">
              <svg
                aria-hidden="true"
                className="h-5 w-5 text-emerald-300"
                fill="none"
                stroke="currentColor"
                strokeWidth="1.8"
                viewBox="0 0 24 24"
              >
                <path
                  strokeLinecap="round"
                  strokeLinejoin="round"
                  d="M12 3l7 2.8v5.4c0 4.4-2.9 7.4-7 9.3-4.1-1.9-7-4.9-7-9.3V5.8L12 3z"
                />
                <path strokeLinecap="round" strokeLinejoin="round" d="M9 12l2 2 4-4.2" />
              </svg>
              <p className="mt-3 text-sm font-semibold text-zinc-100">Closed-Loop Entity Trust</p>
              <p className="mt-1 text-xs leading-5 text-zinc-500">
                Analyst verdicts are remembered and reused on future cases.
              </p>
            </div>
          </div>
        </div>
      ) : (
        <>
          <nav
            aria-label="Investigation workspace tabs"
            className="sticky top-14 z-20 flex flex-wrap gap-0.5 border-b border-white/[0.08] bg-[#06090f]/95 backdrop-blur-md"
          >
            {TABS.map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => setActiveTab(tab.id)}
                aria-current={activeTab === tab.id ? "page" : undefined}
                className={tabButtonClass(tab.id)}
              >
                {tab.label}
              </button>
            ))}
          </nav>

          {activeTab === "overview" ? (
            <div className="space-y-5">
              {showHandoffBanner && result.needs_approval ? (
                <div className="rounded-lg border border-cyan-400/25 bg-cyan-400/[0.06] px-4 py-3 text-sm font-medium text-cyan-100">
                  Resumed from SQLite checkpoint — {result.completed_checks?.length ?? 0} completed
                  check(s) preserved; no checks will be repeated.
                </div>
              ) : null}

              <div className="rounded-xl border border-white/[0.07] bg-[#0d1117] p-5">
                <div className="flex flex-wrap items-center gap-3">
                  <span
                    className={`rounded-full border px-3 py-1 text-xs font-bold tracking-wide ${statusClasses(result.status)}`}
                  >
                    {result.status ?? "UNKNOWN"}
                  </span>
                  <span className="rounded-full border border-white/[0.08] bg-white/[0.03] px-3 py-1 text-xs font-medium text-zinc-300">
                    Loop {result.loop_count ?? 0}
                  </span>
                  <span className="min-w-0 truncate font-mono text-xs text-zinc-500">
                    {result.thread_id}
                  </span>
                  <span className="ml-auto text-right">
                    <span className="block text-[10px] font-semibold uppercase tracking-[0.16em] text-zinc-500">
                      Confidence
                    </span>
                    <span className="block text-lg font-semibold leading-tight text-zinc-50">
                      {confidence}%
                    </span>
                  </span>
                </div>

                <div
                  className="mt-4 h-1.5 overflow-hidden rounded-full bg-white/[0.06]"
                  role="progressbar"
                  aria-valuenow={confidence}
                  aria-valuemin={0}
                  aria-valuemax={100}
                  aria-label="Confidence score"
                >
                  <div
                    className={`h-full rounded-full transition-all duration-500 ${confidenceBarClass(confidence)}`}
                    style={{ width: `${confidence}%` }}
                  />
                </div>

                <div className="mt-4 grid gap-4 sm:grid-cols-2">
                  <IocChips label="Checked IOCs" values={result.checked_iocs} />
                  <IocChips label="New IOCs" values={result.new_iocs} />
                </div>

                <div className="mt-4">
                  <MitreChips techniques={result.mitre_techniques} />
                </div>
              </div>

              <div
                className={
                  result.needs_approval
                    ? "grid items-stretch gap-5 lg:grid-cols-2"
                    : undefined
                }
              >
                {result.needs_approval ? (
                  <div className="flex h-full min-w-0 flex-col justify-between gap-5 rounded-xl border border-amber-400/25 bg-amber-400/[0.05] p-5 lg:order-2">
                    <div className="space-y-3.5">
                    <p className="text-[11px] font-bold uppercase tracking-[0.2em] text-amber-300">
                      Human-in-the-Loop Gate
                    </p>
                    <h2 className="mt-2 text-base font-semibold text-zinc-50">
                      Analyst approval required
                    </h2>
                    <p className="mt-1.5 text-sm leading-6 text-amber-100/75">
                      Review the evidence and final report, then approve to close as resolved
                      or reject to close as a false positive. Approving executes the drafted
                      response actions in dry-run mode only.
                    </p>
                    <label className="block">
                      <span className="sr-only">Analyst Note</span>
                      <input
                        type="text"
                        value={analystNote}
                        onChange={(event) => setAnalystNote(event.target.value)}
                        disabled={isDeciding}
                        placeholder="Analyst Note: Verified corporate branch VPN"
                        className="w-full rounded-lg border border-white/[0.08] bg-[#0d1117] px-3 py-2.5 text-sm text-zinc-100 placeholder:text-zinc-500 outline-none transition focus:border-amber-300/50 focus:ring-2 focus:ring-amber-300/20 disabled:opacity-50"
                      />
                    </label>
                    <label className="flex cursor-pointer items-center gap-2 text-xs font-medium text-amber-100/90">
                      <input
                        type="checkbox"
                        checked={markEntityTrusted}
                        onChange={(event) => setMarkEntityTrusted(event.target.checked)}
                        disabled={isDeciding}
                        className="h-4 w-4 rounded border-white/20 bg-zinc-950 accent-emerald-400"
                      />
                      Mark entity trusted
                    </label>
                    </div>
                    <div className="flex gap-2">
                      <button
                        type="button"
                        onClick={() =>
                          onDecision("APPROVED", { analystNote, markEntityTrusted })
                        }
                        disabled={isDeciding}
                        className="rounded-lg bg-emerald-400 px-4 py-2.5 text-sm font-semibold text-zinc-950 transition hover:bg-emerald-300 focus:outline-none focus:ring-2 focus:ring-emerald-200/60 disabled:cursor-not-allowed disabled:opacity-50"
                      >
                        {isDeciding ? "Submitting..." : "Approve"}
                      </button>
                      <button
                        type="button"
                        onClick={() =>
                          onDecision("REJECTED", { analystNote, markEntityTrusted })
                        }
                        disabled={isDeciding}
                        className="rounded-lg bg-rose-500 px-4 py-2.5 text-sm font-semibold text-white transition hover:bg-rose-400 focus:outline-none focus:ring-2 focus:ring-rose-200/60 disabled:cursor-not-allowed disabled:opacity-50"
                      >
                        Reject
                      </button>
                    </div>
                  </div>
                ) : null}

                <div className={result.needs_approval ? "min-w-0 lg:order-1" : "min-w-0"}>
                  <ResponseActionsPanel actions={result.proposed_actions} />
                </div>
              </div>
            </div>
          ) : null}

          {activeTab === "state" ? (
            <div className="space-y-5">
              <div className="grid gap-5 xl:grid-cols-2">
                <HypothesesPanel items={result.hypotheses} />
                <ChecksAndQuestionsPanel
                  completedChecks={result.completed_checks}
                  openQuestions={result.open_questions}
                />
              </div>

              <div className="grid gap-5 xl:grid-cols-2">
                <EvidencePanel
                  title="Log Evidence"
                  description="Findings from the LogAgent channel."
                  items={result.logs_evidence}
                  accentClass="text-cyan-200"
                />
                <EvidencePanel
                  title="Threat Intelligence"
                  description="Findings from the ThreatIntelAgent channel."
                  items={result.threat_intel_evidence}
                  accentClass="text-amber-200"
                />
              </div>

              <div className="grid gap-5 xl:grid-cols-2">
                <DecisionHistoryPanel items={result.decision_history} />
                <AuditTrail items={result.event_log} />
              </div>
            </div>
          ) : null}

          {activeTab === "knowledge" ? (
            <KnowledgeHistoricalPanel
              kbReferences={result.kb_references}
              historicalIncidents={result.historical_incidents}
              entityTrustMatches={result.entity_trust_matches}
            />
          ) : null}

          {activeTab === "report" ? (
            <section className="rounded-xl border border-white/[0.07] bg-[#0d1117] p-5">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <h3 className="text-sm font-semibold text-zinc-50">Final XAI Report</h3>
                <button
                  type="button"
                  onClick={() => downloadReport(result)}
                  disabled={!result.final_report}
                  className="rounded-lg border border-white/[0.08] bg-white/[0.03] px-3 py-1.5 text-xs font-semibold text-zinc-200 transition hover:border-cyan-400/40 hover:text-cyan-100 focus:outline-none focus:ring-2 focus:ring-cyan-400/40 disabled:cursor-not-allowed disabled:border-white/[0.08] disabled:bg-white/[0.02] disabled:text-zinc-600"
                >
                  Export .md
                </button>
              </div>

              {result.final_report ? (
                <div className="mt-4 max-h-[680px] overflow-y-auto rounded-lg border border-white/[0.07] bg-[#111622] p-5 sm:p-6">
                  <pre className="whitespace-pre-wrap font-sans text-[13.5px] leading-7 text-zinc-200">
                    {cleanReportText(result)}
                  </pre>
                </div>
              ) : (
                <p className="mt-3 rounded-xl border border-dashed border-white/10 bg-zinc-950/40 p-4 text-sm text-zinc-500">
                  No final report has been drafted yet.
                </p>
              )}

              {(result.recommendations?.length ?? 0) > 0 ? (
                <div className="mt-5">
                  <h4 className="text-xs font-bold uppercase tracking-[0.18em] text-zinc-400">
                    Recommendations
                  </h4>
                  <ul className="mt-3 space-y-2">
                    {result.recommendations?.map((recommendation) => (
                      <li
                        key={recommendation}
                        className="flex gap-3 rounded-xl border border-white/[0.06] bg-zinc-950/50 p-3 text-sm leading-6 text-zinc-200"
                      >
                        <span className="mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-emerald-400/15 text-emerald-200">
                          <svg
                            aria-hidden="true"
                            className="h-3 w-3"
                            fill="none"
                            stroke="currentColor"
                            strokeWidth="2.4"
                            viewBox="0 0 24 24"
                          >
                            <path strokeLinecap="round" strokeLinejoin="round" d="M5 13l4 4L19 7" />
                          </svg>
                        </span>
                        <span>{recommendation}</span>
                      </li>
                    ))}
                  </ul>
                </div>
              ) : null}

              <h4 className="mt-7 text-xs font-bold uppercase tracking-[0.18em] text-zinc-400">
                Visual Summary
              </h4>
              <div className="mt-3 grid grid-cols-1 items-stretch gap-4 md:grid-cols-3">
                <ConfidenceGaugeCard score={result.confidence_score} status={result.status} />
                <CoverageBreakdownCard
                  evidenceCount={
                    (result.logs_evidence?.length ?? 0) +
                    (result.threat_intel_evidence?.length ?? 0)
                  }
                  kbCount={result.kb_references?.length ?? 0}
                  histCount={result.historical_incidents?.length ?? 0}
                  checksCount={new Set(result.completed_checks ?? []).size}
                />
                <HypothesisOutcomeCard items={result.hypotheses} />
              </div>
              <div className="mt-4">
                <MitreFlowStrip techniques={result.mitre_techniques} />
              </div>
            </section>
          ) : null}
        </>
      )}
    </section>
  );
}
