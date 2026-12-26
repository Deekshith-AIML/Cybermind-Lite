"use client";

import { useCallback, useEffect, useState } from "react";

import Header, { type HealthStacks } from "@/components/Header";
import InvestigationWorkspace from "@/components/InvestigationWorkspace";
import LearnedTrustPanel from "@/components/LearnedTrustPanel";
import LiveTraceCard from "@/components/LiveTraceCard";
import SampleAlertsPanel from "@/components/SampleAlertsPanel";
import SavedCasesPanel from "@/components/SavedCasesPanel";
import type {
  BackendStatus,
  DecisionResult,
  EntityTrustItem,
  HumanDecision,
  InvestigationResult,
  Provider,
  SampleAlert,
  SavedCase,
  TraceStep,
} from "@/lib/types";

const API_BASE_URL = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";

async function readErrorMessage(response: Response, fallback: string) {
  try {
    const data = (await response.json()) as { detail?: unknown };
    return typeof data.detail === "string" ? data.detail : fallback;
  } catch {
    return fallback;
  }
}

interface SseParsedEvent {
  event: string;
  data: unknown;
}

/** Parse one SSE block ("event: x\\ndata: {...}") into an event name + payload. */
function parseSseBlock(block: string): SseParsedEvent | null {
  let event = "message";
  const dataLines: string[] = [];
  for (const line of block.split("\n")) {
    if (line.startsWith("event:")) {
      event = line.slice("event:".length).trim();
    } else if (line.startsWith("data:")) {
      dataLines.push(line.slice("data:".length).trim());
    }
  }
  if (dataLines.length === 0) return null;
  try {
    return { event, data: JSON.parse(dataLines.join("\n")) };
  } catch {
    return null;
  }
}

export default function Home() {
  const [backendStatus, setBackendStatus] = useState<BackendStatus>("checking");
  const [provider, setProvider] = useState<Provider>("ollama");
  const [apiKey, setApiKey] = useState("");
  const [alerts, setAlerts] = useState<SampleAlert[]>([]);
  const [alertsLoading, setAlertsLoading] = useState(true);
  const [alertsError, setAlertsError] = useState<string | null>(null);
  const [result, setResult] = useState<InvestigationResult | null>(null);
  const [isInvestigating, setIsInvestigating] = useState(false);
  const [runningFilename, setRunningFilename] = useState<string | null>(null);
  const [traceSteps, setTraceSteps] = useState<TraceStep[]>([]);
  const [traceComplete, setTraceComplete] = useState(false);
  const [traceExpanded, setTraceExpanded] = useState(true);
  const [isDeciding, setIsDeciding] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);
  const [savedCases, setSavedCases] = useState<SavedCase[]>([]);
  const [savedLoading, setSavedLoading] = useState(true);
  const [savedError, setSavedError] = useState<string | null>(null);
  const [selectedSavedThreadId, setSelectedSavedThreadId] = useState<string | null>(null);
  const [loadingSavedThreadId, setLoadingSavedThreadId] = useState<string | null>(null);
  const [resumedFromHandoff, setResumedFromHandoff] = useState(false);
  const [trustEntries, setTrustEntries] = useState<EntityTrustItem[]>([]);
  const [trustLoading, setTrustLoading] = useState(true);
  const [trustError, setTrustError] = useState<string | null>(null);
  const [healthStacks, setHealthStacks] = useState<HealthStacks | null>(null);
  const [sidebarOpen, setSidebarOpen] = useState(true);
  const [libraryTab, setLibraryTab] = useState<"saved" | "trust">("saved");

  const checkHealth = useCallback(async () => {
    try {
      const response = await fetch(`${API_BASE_URL}/api/health`);
      setBackendStatus(response.ok ? "online" : "offline");
      if (response.ok) {
        const data = (await response.json()) as {
          memory_backend?: string;
          rag_backend?: string;
        };
        setHealthStacks({
          memoryBackend:
            typeof data.memory_backend === "string" ? data.memory_backend : "sqlite",
          ragBackend: typeof data.rag_backend === "string" ? data.rag_backend : "tfidf",
        });
      }
    } catch {
      setBackendStatus("offline");
    }
  }, []);

  const loadAlerts = useCallback(async (options?: { silent?: boolean }) => {
    const silent = options?.silent === true;
    if (!silent) {
      setAlertsLoading(true);
      setAlertsError(null);
    }
    try {
      const response = await fetch(`${API_BASE_URL}/api/alerts`);
      if (!response.ok) {
        throw new Error(await readErrorMessage(response, "Backend returned an error."));
      }
      const data: unknown = await response.json();
      if (!Array.isArray(data)) {
        throw new Error("Backend did not return an alert list.");
      }
      setAlerts(data as SampleAlert[]);
      setBackendStatus("online");
    } catch (error) {
      if (!silent) {
        setAlerts([]);
        setAlertsError(
          error instanceof Error
            ? error.message
            : "Could not reach the CyberMind Lite backend.",
        );
      }
    } finally {
      if (!silent) {
        setAlertsLoading(false);
      }
    }
  }, []);

  const fetchSavedCases = useCallback(async (): Promise<SavedCase[]> => {
    const response = await fetch(`${API_BASE_URL}/api/investigations`);
    if (!response.ok) {
      throw new Error(await readErrorMessage(response, "Saved cases could not be loaded."));
    }
    const data: unknown = await response.json();
    if (!Array.isArray(data)) {
      throw new Error("Backend did not return a saved-case list.");
    }
    return data as SavedCase[];
  }, []);

  const refreshSavedCases = useCallback(async () => {
    setSavedLoading(true);
    setSavedError(null);
    try {
      const cases = await fetchSavedCases();
      setSavedCases(cases);
      setBackendStatus("online");
    } catch (error) {
      setSavedError(
        error instanceof Error ? error.message : "Saved cases could not be loaded.",
      );
    } finally {
      setSavedLoading(false);
    }
  }, [fetchSavedCases]);

  const fetchTrustEntries = useCallback(async (): Promise<EntityTrustItem[]> => {
    const response = await fetch(`${API_BASE_URL}/api/memory/trust`);
    if (!response.ok) {
      throw new Error(await readErrorMessage(response, "Learned trust could not be loaded."));
    }
    const data: unknown = await response.json();
    if (!Array.isArray(data)) {
      throw new Error("Backend did not return a trust list.");
    }
    return data as EntityTrustItem[];
  }, []);

  const refreshTrustEntries = useCallback(async () => {
    setTrustLoading(true);
    setTrustError(null);
    try {
      const entries = await fetchTrustEntries();
      setTrustEntries(entries);
      setBackendStatus("online");
    } catch (error) {
      setTrustError(
        error instanceof Error ? error.message : "Learned trust could not be loaded.",
      );
    } finally {
      setTrustLoading(false);
    }
  }, [fetchTrustEntries]);

  useEffect(() => {
    let cancelled = false;

    async function initialise() {
      try {
        const healthResponse = await fetch(`${API_BASE_URL}/api/health`);
        if (healthResponse.ok) {
          const healthData = (await healthResponse.json()) as {
            memory_backend?: string;
            rag_backend?: string;
          };
          if (!cancelled) {
            setHealthStacks({
              memoryBackend:
                typeof healthData.memory_backend === "string"
                  ? healthData.memory_backend
                  : "sqlite",
              ragBackend:
                typeof healthData.rag_backend === "string"
                  ? healthData.rag_backend
                  : "tfidf",
            });
          }
        }
        if (!cancelled) {
          setBackendStatus(healthResponse.ok ? "online" : "offline");
        }
      } catch {
        if (!cancelled) {
          setBackendStatus("offline");
        }
      }

      try {
        const alertsResponse = await fetch(`${API_BASE_URL}/api/alerts`);
        if (!alertsResponse.ok) {
          throw new Error(
            await readErrorMessage(alertsResponse, "Backend returned an error."),
          );
        }
        const data: unknown = await alertsResponse.json();
        if (!Array.isArray(data)) {
          throw new Error("Backend did not return an alert list.");
        }
        if (!cancelled) {
          setAlerts(data as SampleAlert[]);
          setBackendStatus("online");
        }
      } catch (error) {
        if (!cancelled) {
          setAlerts([]);
          setAlertsError(
            error instanceof Error
              ? error.message
              : "Could not reach the CyberMind Lite backend.",
          );
        }
      } finally {
        if (!cancelled) {
          setAlertsLoading(false);
        }
      }

      try {
        const cases = await fetchSavedCases();
        if (!cancelled) {
          setSavedCases(cases);
        }
      } catch (error) {
        if (!cancelled) {
          setSavedError(
            error instanceof Error ? error.message : "Saved cases could not be loaded.",
          );
        }
      } finally {
        if (!cancelled) {
          setSavedLoading(false);
        }
      }

      try {
        const trustResponse = await fetch(`${API_BASE_URL}/api/memory/trust`);
        if (!trustResponse.ok) {
          throw new Error(
            await readErrorMessage(trustResponse, "Learned trust could not be loaded."),
          );
        }
        const trustData: unknown = await trustResponse.json();
        if (!Array.isArray(trustData)) {
          throw new Error("Backend did not return a trust list.");
        }
        if (!cancelled) {
          setTrustEntries(trustData as EntityTrustItem[]);
        }
      } catch (error) {
        if (!cancelled) {
          setTrustError(
            error instanceof Error ? error.message : "Learned trust could not be loaded.",
          );
        }
      } finally {
        if (!cancelled) {
          setTrustLoading(false);
        }
      }
    }

    void initialise();
    return () => {
      cancelled = true;
    };
  }, [fetchSavedCases]);

  // Poll for live alerts fired from target_app so new WAF attacks pop into
  // the sidebar without a manual refresh (skipped while the tab is hidden).
  useEffect(() => {
    const timer = window.setInterval(() => {
      if (!document.hidden) {
        void loadAlerts({ silent: true });
      }
    }, 5000);
    return () => window.clearInterval(timer);
  }, [loadAlerts]);

  async function clearLiveAlerts() {
    try {
      await fetch(`${API_BASE_URL}/api/alerts/live`, { method: "DELETE" });
    } catch {
      // The refresh below surfaces the resulting state either way.
    }
    await loadAlerts();
  }

  async function investigate(sampleName: string) {
    setIsInvestigating(true);
    setIsDeciding(false);
    setRunningFilename(sampleName);
    setActionError(null);
    setResult(null);
    setResumedFromHandoff(false);
    setSelectedSavedThreadId(null);
    setTraceSteps([]);
    setTraceComplete(false);
    setTraceExpanded(true);

    try {
      const trimmedKey = apiKey.trim();
      const body: Record<string, string> = {
        sample_name: sampleName,
        provider,
      };
      if (provider !== "ollama" && trimmedKey) {
        body.api_key = trimmedKey;
      }

      const response = await fetch(`${API_BASE_URL}/api/investigate/stream`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
      if (!response.ok || !response.body) {
        throw new Error(
          await readErrorMessage(response, "The investigation could not be started."),
        );
      }

      const streamStartedAt = performance.now();
      const reader = response.body.getReader();
      const decoder = new TextDecoder();
      let buffer = "";
      let completed: InvestigationResult | null = null;

      /** Apply one SSE event; returns the final payload for `complete`. */
      const applyEvent = (parsed: SseParsedEvent): InvestigationResult | null => {
        if (parsed.event === "node") {
          const step = parsed.data as TraceStep;
          setTraceSteps((previous) => [
            ...previous,
            {
              ...step,
              elapsed_ms: Math.round(performance.now() - streamStartedAt),
            },
          ]);
          return null;
        }
        if (parsed.event === "complete") {
          // Keep the trace on screen, but auto-collapse the timeline so the
          // four-tab workspace sits comfortably in view (Show Trace reopens it).
          setTraceComplete(true);
          setTraceExpanded(false);
          return parsed.data as InvestigationResult;
        }
        if (parsed.event === "error") {
          const detail = parsed.data as { detail?: string; error?: string };
          throw new Error(
            detail.detail
              ? `${detail.detail}${detail.error ? ` (${detail.error})` : ""}`
              : "The investigation stream failed.",
          );
        }
        return null;
      };

      const consumeBlock = (block: string): InvestigationResult | null => {
        const parsed = parseSseBlock(block);
        return parsed ? applyEvent(parsed) : null;
      };

      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        const blocks = buffer.split("\n\n");
        buffer = blocks.pop() ?? "";
        for (const block of blocks) {
          const finalPayload = consumeBlock(block);
          if (finalPayload) completed = finalPayload;
        }
      }
      buffer += decoder.decode();
      const trailingPayload = consumeBlock(buffer);
      if (trailingPayload) completed = trailingPayload;

      if (!completed) {
        throw new Error(
          "The investigation stream ended before the final report arrived.",
        );
      }

      setResult(completed);
      setSelectedSavedThreadId(completed.thread_id);
      setBackendStatus("online");
      await refreshSavedCases();
      await refreshTrustEntries();
    } catch (error) {
      setActionError(
        error instanceof Error ? error.message : "The investigation could not be started.",
      );
    } finally {
      setIsInvestigating(false);
      setRunningFilename(null);
      // traceSteps intentionally survives: the completed trace card stays
      // visible above the workspace until the next investigation starts.
    }
  }

  async function submitDecision(
    decision: HumanDecision,
    options?: { analystNote: string; markEntityTrusted: boolean },
  ) {
    if (!result?.thread_id) return;

    setIsDeciding(true);
    setActionError(null);
    try {
      const trimmedNote = options?.analystNote.trim() ?? "";
      const payload: Record<string, unknown> = { decision };
      if (trimmedNote) {
        payload.analyst_note = trimmedNote;
      }
      if (options?.markEntityTrusted) {
        payload.mark_entity_trusted = true;
      }
      const response = await fetch(
        `${API_BASE_URL}/api/investigations/${encodeURIComponent(result.thread_id)}/decision`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
        },
      );
      if (!response.ok) {
        throw new Error(await readErrorMessage(response, "The decision could not be recorded."));
      }
      const data = (await response.json()) as DecisionResult;
      setResult((previous) =>
        previous
          ? { ...previous, ...data, thread_id: previous.thread_id, needs_approval: false }
          : { ...data, thread_id: result.thread_id, needs_approval: false },
      );
      setResumedFromHandoff(false);
      await refreshSavedCases();
      await refreshTrustEntries();
    } catch (error) {
      setActionError(
        error instanceof Error ? error.message : "The decision could not be recorded.",
      );
    } finally {
      setIsDeciding(false);
    }
  }

  async function loadSavedCase(savedCase: SavedCase) {
    if (isInvestigating || isDeciding || loadingSavedThreadId) return;

    setLoadingSavedThreadId(savedCase.thread_id);
    setActionError(null);
    try {
      const response = await fetch(
        `${API_BASE_URL}/api/investigations/${encodeURIComponent(savedCase.thread_id)}`,
      );
      if (!response.ok) {
        throw new Error(
          await readErrorMessage(response, "Saved case could not be loaded."),
        );
      }
      const data = (await response.json()) as InvestigationResult;
      const loaded: InvestigationResult = {
        ...data,
        thread_id: data.thread_id || savedCase.thread_id,
      };
      setResult(loaded);
      setSelectedSavedThreadId(savedCase.thread_id);
      // Saved cases carry no live trace data — clear any previous run's card.
      setTraceSteps([]);
      setTraceComplete(false);
      setTraceExpanded(true);
      setResumedFromHandoff(loaded.needs_approval === true);
      setBackendStatus("online");
    } catch (error) {
      setActionError(
        error instanceof Error ? error.message : "Saved case could not be loaded.",
      );
    } finally {
      setLoadingSavedThreadId(null);
    }
  }

  return (
    <div className="min-h-screen bg-[#06090f] text-zinc-100">
      <Header
        backendStatus={backendStatus}
        provider={provider}
        onProviderChange={setProvider}
        apiKey={apiKey}
        onApiKeyChange={setApiKey}
        healthStacks={healthStacks}
        sidebarOpen={sidebarOpen}
        onToggleSidebar={() => setSidebarOpen((value) => !value)}
      />

      <div className="flex flex-col lg:flex-row">
        <aside
          className={`w-full shrink-0 border-b border-white/[0.06] p-4 lg:sticky lg:top-14 lg:h-[calc(100vh-3.5rem)] lg:w-[272px] lg:overflow-y-auto lg:border-b-0 lg:border-r ${
            sidebarOpen ? "" : "lg:hidden"
          }`}
          aria-label="Investigation library"
        >
          <div className="space-y-5">
            <SampleAlertsPanel
              alerts={alerts}
              loading={alertsLoading}
              error={alertsError}
              runningFilename={runningFilename}
              actionDisabled={isInvestigating || isDeciding}
              onInvestigate={investigate}
              onRefresh={() => {
                void checkHealth();
                void loadAlerts();
              }}
              onClearLive={() => {
                void clearLiveAlerts();
              }}
            />

            <div>
              <div
                role="tablist"
                aria-label="Case library"
                className="mb-3 flex gap-1 border-b border-white/[0.06]"
              >
                <button
                  type="button"
                  role="tab"
                  aria-selected={libraryTab === "saved"}
                  onClick={() => setLibraryTab("saved")}
                  className={`-mb-px border-b-2 px-2.5 py-2 text-xs font-semibold transition focus:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400/40 ${
                    libraryTab === "saved"
                      ? "border-cyan-400 text-zinc-50"
                      : "border-transparent text-zinc-500 hover:text-zinc-200"
                  }`}
                >
                  Saved Cases
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={libraryTab === "trust"}
                  onClick={() => setLibraryTab("trust")}
                  className={`-mb-px border-b-2 px-2.5 py-2 text-xs font-semibold transition focus:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400/40 ${
                    libraryTab === "trust"
                      ? "border-cyan-400 text-zinc-50"
                      : "border-transparent text-zinc-500 hover:text-zinc-200"
                  }`}
                >
                  Learned Trust
                </button>
              </div>

              {libraryTab === "saved" ? (
                <SavedCasesPanel
                  cases={savedCases}
                  loading={savedLoading}
                  error={savedError}
                  selectedThreadId={selectedSavedThreadId}
                  loadingThreadId={loadingSavedThreadId}
                  disabled={isInvestigating || isDeciding}
                  onSelect={loadSavedCase}
                  onRefresh={() => {
                    void refreshSavedCases();
                  }}
                />
              ) : (
                <LearnedTrustPanel
                  entries={trustEntries}
                  loading={trustLoading}
                  error={trustError}
                  onRefresh={() => {
                    void refreshTrustEntries();
                  }}
                />
              )}
            </div>
          </div>
        </aside>

        <main className="min-w-0 flex-1">
          <div className="mx-auto max-w-[1160px] space-y-6 px-4 py-6 sm:px-6">
            {/* Persistent trace card above the 4-tab workspace. */}
            {isInvestigating || traceSteps.length > 0 ? (
              <LiveTraceCard
                steps={traceSteps}
                isComplete={traceComplete}
                isExpanded={traceExpanded}
                onToggle={() => setTraceExpanded((value) => !value)}
              />
            ) : null}
            <InvestigationWorkspace
              result={result}
              isInvestigating={isInvestigating}
              isDeciding={isDeciding}
              error={actionError}
              showHandoffBanner={resumedFromHandoff}
              onDecision={submitDecision}
            />
          </div>
        </main>
      </div>
    </div>
  );
}
