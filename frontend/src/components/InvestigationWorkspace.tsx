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
              className="rounded-md border border-white/10 bg-zinc-950/80 px-2 py-1 text-xs text-cyan-100"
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
              className="rounded-md border border-fuchsia-300/20 bg-fuchsia-400/10 px-2 py-1 text-xs text-fuchsia-100"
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
              className="rounded bg-white/[0.06] px-1.5 py-0.5 text-[11px] text-zinc-200"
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
    <section className="rounded-2xl border border-white/10 bg-white/[0.025] p-4">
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
            <article key={item.id} className="rounded-xl border border-white/[0.07] bg-[#0b0f16] p-3.5">
              <div className="flex flex-wrap items-center gap-2">
                <code className="rounded bg-cyan-400/15 px-2 py-1 text-xs font-semibold text-cyan-100">
                  [{item.id}]
                </code>
                <span
                  className={`rounded-full border px-2 py-0.5 text-[11px] font-bold uppercase tracking-wide ${hypothesisStatusClasses(item.status)}`}
                >
                  {item.status}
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
  return (
    <section className="rounded-2xl border border-white/10 bg-white/[0.025] p-4">
      <h3 className="text-sm font-semibold text-zinc-50">Adaptive State</h3>
      <p className="mt-0.5 text-xs text-zinc-500">Completed work is not repeated; open items drive pivots.</p>
      <div className="mt-4 space-y-5">
        <IocChips label="Completed Checks" values={completedChecks} />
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
    <section className="rounded-2xl border border-white/10 bg-white/[0.025] p-4">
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
            <li key={`${item.step}-${item.agent}`} className="rounded-xl border border-white/[0.07] bg-[#0b0f16] p-3.5">
              <div className="flex flex-wrap items-center gap-2">
                <code className="rounded bg-white/[0.06] px-1.5 py-0.5 text-[11px] text-zinc-300">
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
    <section className="rounded-2xl border border-white/10 bg-white/[0.025] p-4">
      <div className="mb-4">
        <h3 className="text-sm font-semibold text-zinc-50">Knowledge &amp; Memory</h3>
        <p className="mt-0.5 text-xs leading-5 text-zinc-500">
          Local references guide checks; they do not override current evidence.
        </p>
      </div>

      <div className="max-h-[640px] space-y-5 overflow-y-auto pr-1">
        <div>
          <p className="mb-2 text-[11px] font-bold uppercase tracking-[0.16em] text-zinc-400">
            Knowledge Base
          </p>
          {kbItems.length === 0 ? (
            <p className="text-xs text-zinc-500">No KB references retrieved.</p>
          ) : (
            <div className="space-y-2.5">
              {kbItems.map((item) => (
                <article key={item.id} className="rounded-xl border border-white/[0.07] bg-[#0b0f16] p-3">
                  <div className="flex flex-wrap items-center gap-2">
                    <code className="rounded bg-violet-400/15 px-2 py-1 text-xs font-semibold text-violet-100">
                      [{item.id}]
                    </code>
                    <span className="min-w-0 truncate text-xs font-medium text-zinc-200">{item.title}</span>
                    {typeof item.score === "number" ? (
                      <span className="ml-auto text-[11px] text-zinc-500">{item.score.toFixed(2)}</span>
                    ) : null}
                  </div>
                  <p className="mt-1 text-[11px] text-zinc-500">{item.source}</p>
                  <p className="mt-1.5 line-clamp-3 text-xs leading-5 text-zinc-400">{item.snippet}</p>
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
                <article key={item.id} className="rounded-xl border border-white/[0.07] bg-[#0b0f16] p-3">
                  <div className="flex flex-wrap items-center gap-2">
                    <code className="rounded bg-amber-400/15 px-2 py-1 text-xs font-semibold text-amber-100">
                      [{item.id}]
                    </code>
                    <span className="text-xs font-medium text-zinc-200">{item.title}</span>
                  </div>
                  <p className="mt-1.5 text-[11px] leading-5 text-zinc-500">
                    Outcome: {item.outcome} - Resolving check: {item.resolving_check}
                  </p>
                  <p className="mt-1 line-clamp-3 text-xs leading-5 text-zinc-400">{item.summary}</p>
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
                  className="rounded-xl border border-white/[0.07] bg-[#0b0f16] p-3"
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

function downloadReport(result: InvestigationResult) {
  if (!result.final_report) return;
  const blob = new Blob([result.final_report], { type: "text/markdown;charset=utf-8" });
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
    <section className="rounded-2xl border border-white/10 bg-white/[0.025] p-4">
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
              className="rounded-xl border border-white/[0.07] bg-[#0b0f16] p-3.5"
            >
              <div className="flex flex-wrap items-center gap-2">
                <code className="rounded-md bg-cyan-400/15 px-2 py-1 text-xs font-semibold text-cyan-100">
                  [{item.id}]
                </code>
                <span className="text-xs font-medium text-zinc-300">{item.agent}</span>
                {item.timestamp ? (
                  <span className="ml-auto text-[11px] text-zinc-500">{item.timestamp}</span>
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
    <section className="rounded-2xl border border-white/10 bg-white/[0.025] p-4">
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
                <span className="z-10 h-2.5 w-2.5 rounded-full border border-cyan-200/60 bg-cyan-300" />
                {index < events.length - 1 ? (
                  <span className="mt-1 w-px flex-1 bg-white/10" aria-hidden="true" />
                ) : null}
              </div>
              <div className="min-w-0 flex-1 pb-1">
                <div className="flex flex-wrap items-center gap-2">
                  <code className="rounded bg-white/[0.06] px-1.5 py-0.5 text-[11px] text-zinc-300">
                    {event.id}
                  </code>
                  <span className="text-xs font-semibold text-zinc-100">{event.agent}</span>
                  <span className="text-xs text-cyan-100/80">{event.action}</span>
                  {event.timestamp ? (
                    <span className="ml-auto text-[11px] text-zinc-500">{event.timestamp}</span>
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
    <section className="rounded-2xl border border-white/10 bg-white/[0.025] p-4 shadow-[0_18px_60px_rgba(0,0,0,0.3)]">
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
        <div className="grid gap-3 xl:grid-cols-2">
          {draftedActions.map((action) => (
            <article
              key={action.id}
              className="rounded-xl border border-white/[0.07] bg-[#0b0f16] p-3.5"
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
              <pre className="mt-2 overflow-x-auto rounded-lg border border-white/[0.07] bg-zinc-950/80 p-2.5 text-[11px] leading-5 text-emerald-100">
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
    `rounded-xl border px-3.5 py-2 text-xs font-semibold transition focus:outline-none focus:ring-2 focus:ring-cyan-300/40 ${
      activeTab === tabId
        ? "border-cyan-300/40 bg-cyan-400/10 text-cyan-100"
        : "border-white/10 bg-white/[0.03] text-zinc-400 hover:border-white/20 hover:text-zinc-200"
    }`;

  return (
    <section className="min-w-0 space-y-5">
      {error ? (
        <div
          role="alert"
          className="rounded-2xl border border-rose-300/25 bg-rose-500/10 p-4 text-sm leading-6 text-rose-100"
        >
          <p className="font-semibold">Investigation request failed</p>
          <p className="mt-1 text-rose-100/80">{error}</p>
        </div>
      ) : null}

      {isInvestigating ? (
        /* The live trace card renders directly above this workspace. */
        <div className="flex min-h-[420px] items-center justify-center rounded-2xl border border-dashed border-white/10 bg-white/[0.02] p-8 text-center">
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
        <div className="flex min-h-[420px] items-center justify-center rounded-2xl border border-dashed border-white/10 bg-white/[0.02] p-8 text-center">
          <div>
            <div className="mx-auto flex h-14 w-14 items-center justify-center rounded-2xl border border-cyan-300/20 bg-cyan-400/10 text-cyan-200">
              <svg
                aria-hidden="true"
                className="h-7 w-7"
                fill="none"
                stroke="currentColor"
                strokeWidth="1.7"
                viewBox="0 0 24 24"
              >
                <path
                  strokeLinecap="round"
                  strokeLinejoin="round"
                  d="M21 21l-4.35-4.35M17 10.5a6.5 6.5 0 11-13 0 6.5 6.5 0 0113 0z"
                />
              </svg>
            </div>
            <h2 className="mt-5 text-lg font-semibold text-zinc-50">Investigation workspace</h2>
            <p className="mx-auto mt-2 max-w-md text-sm leading-6 text-zinc-400">
              Choose a sample alert on the left to start. Evidence, confidence, and the audit
              trail will appear here.
            </p>
          </div>
        </div>
      ) : (
        <>
          <nav
            aria-label="Investigation workspace tabs"
            className="flex flex-wrap gap-2 rounded-2xl border border-white/10 bg-white/[0.025] p-2"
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
                <div className="rounded-xl border border-cyan-300/25 bg-cyan-400/[0.08] px-4 py-3 text-sm font-medium text-cyan-100">
                  Resumed from SQLite checkpoint — {result.completed_checks?.length ?? 0} completed
                  check(s) preserved; no checks will be repeated.
                </div>
              ) : null}

              <div className="rounded-2xl border border-white/10 bg-white/[0.025] p-4 shadow-[0_18px_60px_rgba(0,0,0,0.3)]">
                <div className="flex flex-wrap items-center gap-3">
                  <span
                    className={`rounded-full border px-3 py-1 text-xs font-bold tracking-wide ${statusClasses(result.status)}`}
                  >
                    {result.status ?? "UNKNOWN"}
                  </span>
                  <span className="rounded-full border border-white/10 bg-zinc-950/70 px-3 py-1 text-xs font-medium text-zinc-300">
                    Loop {result.loop_count ?? 0}
                  </span>
                  <span className="min-w-0 truncate font-mono text-xs text-zinc-500">
                    {result.thread_id}
                  </span>
                  <span className="ml-auto text-sm font-semibold text-zinc-100">
                    Confidence {confidence}%
                  </span>
                </div>

                <div
                  className="mt-4 h-2.5 overflow-hidden rounded-full bg-zinc-800"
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

              {result.needs_approval ? (
                <div className="rounded-2xl border border-amber-300/30 bg-amber-400/[0.08] p-5 shadow-[0_0_0_1px_rgba(251,191,36,0.08),0_18px_50px_rgba(0,0,0,0.35)]">
                  <div className="flex flex-wrap items-start gap-4">
                    <div className="min-w-0 flex-1">
                      <p className="text-xs font-bold uppercase tracking-[0.2em] text-amber-200">
                        Human-in-the-Loop Gate
                      </p>
                      <h2 className="mt-2 text-lg font-semibold text-zinc-50">
                        Analyst approval required
                      </h2>
                      <p className="mt-1 max-w-2xl text-sm leading-6 text-amber-100/80">
                        Review the evidence and final report, then approve to close as resolved
                        or reject to close as a false positive. Approving executes the drafted
                        response actions in dry-run mode only.
                      </p>
                      <div className="mt-4 flex flex-wrap items-center gap-3">
                        <label className="min-w-[220px] flex-1">
                          <span className="sr-only">Analyst Note</span>
                          <input
                            type="text"
                            value={analystNote}
                            onChange={(event) => setAnalystNote(event.target.value)}
                            disabled={isDeciding}
                            placeholder="Analyst Note: Verified corporate branch VPN"
                            className="w-full rounded-xl border border-white/15 bg-zinc-950/80 px-3 py-2.5 text-sm text-zinc-100 placeholder:text-zinc-500 outline-none transition focus:border-amber-300/50 focus:ring-2 focus:ring-amber-300/20 disabled:opacity-50"
                          />
                        </label>
                        <label className="flex cursor-pointer items-center gap-2 text-xs font-medium text-amber-100">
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
                    </div>
                    <div className="flex gap-2">
                      <button
                        type="button"
                        onClick={() =>
                          onDecision("APPROVED", { analystNote, markEntityTrusted })
                        }
                        disabled={isDeciding}
                        className="rounded-xl bg-emerald-400 px-4 py-2.5 text-sm font-semibold text-zinc-950 transition hover:bg-emerald-300 focus:outline-none focus:ring-2 focus:ring-emerald-200/60 disabled:cursor-not-allowed disabled:opacity-50"
                      >
                        {isDeciding ? "Submitting..." : "Approve"}
                      </button>
                      <button
                        type="button"
                        onClick={() =>
                          onDecision("REJECTED", { analystNote, markEntityTrusted })
                        }
                        disabled={isDeciding}
                        className="rounded-xl bg-rose-500 px-4 py-2.5 text-sm font-semibold text-white transition hover:bg-rose-400 focus:outline-none focus:ring-2 focus:ring-rose-200/60 disabled:cursor-not-allowed disabled:opacity-50"
                      >
                        Reject
                      </button>
                    </div>
                  </div>
                </div>
              ) : null}

              <ResponseActionsPanel actions={result.proposed_actions} />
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
            <section className="rounded-2xl border border-white/10 bg-white/[0.025] p-4">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <h3 className="text-sm font-semibold text-zinc-50">Final XAI Report</h3>
                <button
                  type="button"
                  onClick={() => downloadReport(result)}
                  disabled={!result.final_report}
                  className="rounded-lg border border-cyan-300/25 bg-cyan-400/10 px-3 py-1.5 text-xs font-semibold text-cyan-100 transition hover:bg-cyan-400/20 focus:outline-none focus:ring-2 focus:ring-cyan-300/40 disabled:cursor-not-allowed disabled:border-white/10 disabled:bg-white/[0.04] disabled:text-zinc-500"
                >
                  Export Report .md
                </button>
              </div>

              {result.final_report ? (
                <div className="mt-3 max-h-[640px] overflow-y-auto rounded-xl border border-white/[0.07] bg-[#0b0f16] p-4">
                  <pre className="whitespace-pre-wrap font-sans text-sm leading-7 text-zinc-200">
                    {result.final_report}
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
            </section>
          ) : null}
        </>
      )}
    </section>
  );
}
