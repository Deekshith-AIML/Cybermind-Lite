"use client";

import { useEffect, useState } from "react";

import type { TraceStep } from "@/lib/types";

/** Canonical six-agent pipeline shown in the header strip. */
const PIPELINE = [
  "planner",
  "log_agent",
  "threat_intel_agent",
  "correlator",
  "response_agent",
  "reporter",
] as const;

interface AgentMeta {
  label: string;
  /** Compact label for the horizontal pipeline strip. */
  shortLabel: string;
  chipClass: string;
  dotClass: string;
}

const AGENT_META: Record<string, AgentMeta> = {
  planner: {
    label: "Planner",
    shortLabel: "Planner",
    chipClass: "border-cyan-300/30 bg-cyan-400/10 text-cyan-100",
    dotClass: "bg-cyan-300",
  },
  log_agent: {
    label: "Log Agent",
    shortLabel: "Log",
    chipClass: "border-sky-300/30 bg-sky-400/10 text-sky-100",
    dotClass: "bg-sky-300",
  },
  threat_intel_agent: {
    label: "Threat Intel Agent",
    shortLabel: "Intel",
    chipClass: "border-amber-300/30 bg-amber-400/10 text-amber-100",
    dotClass: "bg-amber-300",
  },
  correlator: {
    label: "Correlator",
    shortLabel: "Correlator",
    chipClass: "border-violet-300/30 bg-violet-400/10 text-violet-100",
    dotClass: "bg-violet-300",
  },
  response_agent: {
    label: "Response Agent",
    shortLabel: "Response",
    chipClass: "border-emerald-300/30 bg-emerald-400/10 text-emerald-100",
    dotClass: "bg-emerald-300",
  },
  reporter: {
    label: "Reporter",
    shortLabel: "Reporter",
    chipClass: "border-fuchsia-300/30 bg-fuchsia-400/10 text-fuchsia-100",
    dotClass: "bg-fuchsia-300",
  },
  close_false_positive: {
    label: "FP Closure",
    shortLabel: "FP Closure",
    chipClass: "border-zinc-300/25 bg-zinc-400/10 text-zinc-200",
    dotClass: "bg-zinc-300",
  },
  human_approval: {
    label: "Human Approval",
    shortLabel: "Approval",
    chipClass: "border-amber-300/30 bg-amber-400/10 text-amber-100",
    dotClass: "bg-amber-300",
  },
};

const DEFAULT_META: AgentMeta = {
  label: "Agent",
  shortLabel: "Agent",
  chipClass: "border-white/10 bg-white/[0.05] text-zinc-200",
  dotClass: "bg-zinc-400",
};

function agentMeta(node: string): AgentMeta {
  const meta = AGENT_META[node];
  if (meta) return meta;
  const label = node.replace(/_/g, " ").replace(/\b\w/g, (c) => c.toUpperCase());
  return {
    ...DEFAULT_META,
    label,
    shortLabel: label,
  };
}

function formatClock(totalMs: number): string {
  const totalSeconds = Math.floor(totalMs / 1000);
  const minutes = Math.floor(totalSeconds / 60);
  const seconds = totalSeconds % 60;
  return `${String(minutes).padStart(2, "0")}:${String(seconds).padStart(2, "0")}`;
}

function formatOffset(totalMs: number): string {
  return `+${(totalMs / 1000).toFixed(1)}s`;
}

function percent(value: number): number {
  return Math.min(100, Math.max(0, Math.round(value * 100)));
}

type PipelineStatus = "done" | "running" | "queued";

/** Agents currently executing: planner, then the parallel pair, then downstream. */
function runningAgents(seen: Set<string>): Set<string> {
  if (!seen.has("planner")) return new Set(["planner"]);
  const parallel = ["log_agent", "threat_intel_agent"].filter(
    (agent) => !seen.has(agent),
  );
  if (parallel.length > 0) return new Set(parallel);
  if (!seen.has("correlator")) return new Set(["correlator"]);
  if (!seen.has("response_agent")) return new Set(["response_agent"]);
  if (!seen.has("reporter")) return new Set(["reporter"]);
  return new Set();
}

function StatusIcon({ status }: { status: PipelineStatus }) {
  if (status === "done") {
    return (
      <svg
        aria-hidden="true"
        className="h-3 w-3"
        fill="none"
        stroke="currentColor"
        strokeWidth="2.6"
        viewBox="0 0 24 24"
      >
        <path strokeLinecap="round" strokeLinejoin="round" d="M5 13l4 4L19 7" />
      </svg>
    );
  }
  if (status === "running") {
    return (
      <svg
        aria-hidden="true"
        className="h-3 w-3 animate-spin"
        fill="none"
        stroke="currentColor"
        strokeWidth="2.4"
        viewBox="0 0 24 24"
      >
        <path
          className="opacity-30"
          strokeLinecap="round"
          d="M12 3a9 9 0 019 9"
        />
        <path strokeLinecap="round" d="M21 12a9 9 0 11-18 0 9 9 0 0118 0z" />
      </svg>
    );
  }
  return (
    <span
      aria-hidden="true"
      className="h-2.5 w-2.5 rounded-full border border-white/20"
    />
  );
}

function MitreMiniChips({ techniques }: { techniques: string[] }) {
  if (techniques.length === 0) return null;
  const visible = techniques.slice(0, 3);
  const hidden = techniques.length - visible.length;
  return (
    <span className="flex flex-wrap gap-1">
      {visible.map((technique) => (
        <code
          key={technique}
          className="rounded bg-fuchsia-400/10 px-1.5 py-0.5 text-[10px] text-fuchsia-100"
        >
          {technique}
        </code>
      ))}
      {hidden > 0 ? (
        <code className="rounded bg-white/[0.06] px-1.5 py-0.5 text-[10px] text-zinc-400">
          +{hidden}
        </code>
      ) : null}
    </span>
  );
}

interface LiveTraceCardProps {
  steps: TraceStep[];
  /** True once the SSE `event: complete` payload has arrived. */
  isComplete?: boolean;
  /** Collapsed/expanded state of the full step timeline while complete. */
  isExpanded?: boolean;
  /** Toggle handler for the Show/Hide Trace button (complete state only). */
  onToggle?: () => void;
}

export default function LiveTraceCard({
  steps,
  isComplete = false,
  isExpanded = true,
  onToggle,
}: LiveTraceCardProps) {
  const [elapsedMs, setElapsedMs] = useState(0);

  useEffect(() => {
    const startedAt = Date.now();
    const timer = window.setInterval(() => {
      setElapsedMs(Date.now() - startedAt);
    }, 250);
    return () => window.clearInterval(timer);
  }, []);

  const seen = new Set(steps.map((step) => step.node));
  // Once complete, nothing is still executing — never spin a chip forever.
  const running = isComplete ? new Set<string>() : runningAgents(seen);
  const completedAgents = PIPELINE.filter((agent) => seen.has(agent)).length;
  const lastStep = steps.length > 0 ? steps[steps.length - 1] : null;

  // Freeze the clock on the final stream offset when the run finishes.
  const displayMs =
    isComplete && lastStep ? (lastStep.elapsed_ms ?? elapsedMs) : elapsedMs;
  // Running = always expanded; complete = Show/Hide Trace toggle controls it.
  const showTimeline = !isComplete || isExpanded;

  const pipelineStatus = (agent: string): PipelineStatus => {
    if (seen.has(agent)) return "done";
    if (running.has(agent)) return "running";
    return "queued";
  };

  return (
    <section
      aria-label="Live agent execution trace"
      className="rounded-xl border border-white/[0.08] bg-[#0d1117]/90 p-4 backdrop-blur-sm"
    >
      {/* Header: status pulse, elapsed clock, step counter, trace toggle */}
      <div className="flex flex-wrap items-center gap-3">
        <span className="flex items-center gap-2.5 text-sm font-semibold text-zinc-50">
          <span className="relative flex h-2.5 w-2.5">
            {isComplete ? (
              <span className="inline-flex h-2.5 w-2.5 rounded-full bg-emerald-400" />
            ) : (
              <>
                <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-emerald-400 opacity-70" />
                <span className="relative inline-flex h-2.5 w-2.5 rounded-full bg-emerald-400" />
              </>
            )}
          </span>
          {isComplete ? "Agent Execution Trace" : "Live Agent Execution Trace"}
        </span>
        <span className="rounded-full border border-white/10 bg-zinc-950/70 px-2.5 py-1 font-mono text-xs text-zinc-300">
          {formatClock(displayMs)}
        </span>
        <span className="rounded-full border border-cyan-300/25 bg-cyan-400/10 px-2.5 py-1 text-xs font-semibold text-cyan-100">
          {isComplete
            ? `${completedAgents}/${PIPELINE.length} done`
            : `Step ${completedAgents}/${PIPELINE.length}`}
        </span>
        {lastStep ? (
          <span className="text-xs text-zinc-500">
            {formatOffset(lastStep.elapsed_ms ?? 0)} · {steps.length} event
            {steps.length === 1 ? "" : "s"}
          </span>
        ) : null}
        {isComplete && onToggle ? (
          <button
            type="button"
            onClick={onToggle}
            aria-expanded={showTimeline}
            className="ml-auto flex items-center gap-1.5 rounded-lg border border-white/[0.08] bg-white/[0.03] px-2.5 py-1 text-xs font-medium text-zinc-300 transition hover:border-white/[0.14] hover:text-zinc-100 focus:outline-none focus:ring-2 focus:ring-cyan-400/40"
          >
            <svg
              aria-hidden="true"
              className={`h-3 w-3 transition-transform ${showTimeline ? "rotate-180" : ""}`}
              fill="none"
              stroke="currentColor"
              strokeWidth="2.4"
              viewBox="0 0 24 24"
            >
              <path
                strokeLinecap="round"
                strokeLinejoin="round"
                d="M19 9l-7 7-7-7"
              />
            </svg>
            {showTimeline ? "Hide Trace" : "Show Trace"}
          </button>
        ) : null}
      </div>

      {/* Pipeline strip: done / running / queued for each agent */}
      <div className="mt-4 flex flex-wrap items-center gap-1.5">
        {PIPELINE.map((agent, index) => {
          const meta = agentMeta(agent);
          const status = pipelineStatus(agent);
          return (
            <span key={agent} className="flex items-center gap-1.5">
              {index > 0 ? (
                <span aria-hidden="true" className="text-xs text-zinc-600">
                  &rarr;
                </span>
              ) : null}
              <span
                className={`flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-[11px] font-semibold transition-colors ${
                  status === "queued"
                    ? "border-white/[0.08] bg-white/[0.02] text-zinc-600"
                    : `${meta.chipClass} ${status === "running" ? "animate-pulse" : ""}`
                }`}
              >
                <StatusIcon status={status} />
                {meta.shortLabel}
              </span>
            </span>
          );
        })}
      </div>

      {showTimeline ? (
        <>
          {/* Latest live message */}
          <p className="mt-4 rounded-lg border border-cyan-400/15 bg-cyan-400/[0.05] px-3.5 py-2.5 text-sm leading-6 text-cyan-50">
            {lastStep ? (
              <>
                <span className="font-semibold text-cyan-100">
                  {agentMeta(lastStep.node).label}:
                </span>{" "}
                {lastStep.message}
              </>
            ) : (
              <span className="text-zinc-400">
                Starting the planner against the alert…
              </span>
            )}
          </p>

          {/* Step timeline */}
          {steps.length === 0 ? (
            <p className="mt-4 text-xs text-zinc-500">
              Waiting for the first agent event from the backend…
            </p>
          ) : (
            <ol className="mt-4 max-h-[380px] space-y-2.5 overflow-y-auto pr-1">
              {steps.map((step) => {
                const meta = agentMeta(step.node);
                return (
                  <li
                    key={`${step.step}-${step.node}`}
                    className="rounded-lg border border-white/[0.07] bg-[#111622] p-3"
                  >
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="rounded bg-white/[0.06] px-1.5 py-0.5 text-[11px] font-semibold text-zinc-300">
                        #{step.step}
                      </span>
                      <span
                        className={`rounded-full border px-2 py-0.5 text-[11px] font-bold ${meta.chipClass}`}
                      >
                        {meta.label}
                      </span>
                      <span className="flex items-center gap-1 text-[11px] font-semibold text-emerald-300">
                        <svg
                          aria-hidden="true"
                          className="h-3 w-3"
                          fill="none"
                          stroke="currentColor"
                          strokeWidth="2.6"
                          viewBox="0 0 24 24"
                        >
                          <path
                            strokeLinecap="round"
                            strokeLinejoin="round"
                            d="M5 13l4 4L19 7"
                          />
                        </svg>
                        done
                      </span>
                      <span className="ml-auto font-mono text-[11px] text-zinc-500">
                        {formatOffset(step.elapsed_ms ?? 0)}
                      </span>
                    </div>
                    <p className="mt-1.5 text-sm leading-6 text-zinc-200">
                      {step.message}
                    </p>
                    <div className="mt-2 flex flex-wrap items-center gap-1.5">
                      <span className="rounded bg-white/[0.05] px-1.5 py-0.5 text-[10px] text-zinc-400">
                        conf {percent(step.confidence_score)}%
                      </span>
                      <span className="rounded bg-white/[0.05] px-1.5 py-0.5 text-[10px] text-zinc-400">
                        checks {step.completed_checks.length}
                      </span>
                      <span className="rounded bg-white/[0.05] px-1.5 py-0.5 text-[10px] text-zinc-400">
                        hyp {step.hypotheses_count}
                      </span>
                      <MitreMiniChips techniques={step.mitre_techniques} />
                    </div>
                  </li>
                );
              })}
            </ol>
          )}

          <p className="mt-4 text-[11px] leading-5 text-zinc-600">
            {isComplete
              ? "Trace complete — the four-tab workspace below holds the final report."
              : "Agents report as they execute; the four-tab workspace fills in when the final report arrives."}
          </p>
        </>
      ) : (
        /* Collapsed summary: header + pipeline chips stay, timeline hides. */
        <p className="mt-4 flex items-center gap-2 text-xs leading-5 text-zinc-400">
          <svg
            aria-hidden="true"
            className="h-3.5 w-3.5 shrink-0 text-emerald-300"
            fill="none"
            stroke="currentColor"
            strokeWidth="2.6"
            viewBox="0 0 24 24"
          >
            <path
              strokeLinecap="round"
              strokeLinejoin="round"
              d="M5 13l4 4L19 7"
            />
          </svg>
          Investigation complete — {steps.length} agent event
          {steps.length === 1 ? "" : "s"} recorded. Use Show Trace to replay every
          step.
        </p>
      )}
    </section>
  );
}
