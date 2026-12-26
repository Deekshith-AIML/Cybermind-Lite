"use client";

import { useEffect, useState, useSyncExternalStore } from "react";

import type { BackendStatus, Provider } from "@/lib/types";

export interface HealthStacks {
  memoryBackend: string;
  ragBackend: string;
}

interface HeaderProps {
  backendStatus: BackendStatus;
  provider: Provider;
  onProviderChange: (provider: Provider) => void;
  apiKey: string;
  onApiKeyChange: (value: string) => void;
  /** Stack labels parsed from GET /api/health (Step C backends). */
  healthStacks?: HealthStacks | null;
  sidebarOpen?: boolean;
  onToggleSidebar?: () => void;
}

const PROVIDERS: Array<{ value: Provider; label: string }> = [
  { value: "ollama", label: "Ollama (local)" },
  { value: "gemini", label: "Gemini" },
  { value: "groq", label: "Groq" },
  { value: "openrouter", label: "OpenRouter" },
];

/** Light/Dark/System theme, persisted in localStorage (default: dark). */
type ThemeMode = "dark" | "light" | "system";
const THEME_STORAGE_KEY = "cybermind-theme-mode";

const themeListeners = new Set<() => void>();

function subscribeThemeMode(onStoreChange: () => void) {
  themeListeners.add(onStoreChange);
  const onStorage = (event: StorageEvent) => {
    if (event.key === THEME_STORAGE_KEY) onStoreChange();
  };
  window.addEventListener("storage", onStorage);
  return () => {
    themeListeners.delete(onStoreChange);
    window.removeEventListener("storage", onStorage);
  };
}

function getThemeModeSnapshot(): ThemeMode {
  try {
    const saved = window.localStorage.getItem(THEME_STORAGE_KEY);
    return saved === "light" || saved === "system" ? saved : "dark";
  } catch {
    return "dark";
  }
}

function getServerThemeMode(): ThemeMode {
  return "dark";
}

function storeThemeMode(mode: ThemeMode) {
  try {
    window.localStorage.setItem(THEME_STORAGE_KEY, mode);
  } catch {
    // Storage unavailable (private mode); the toggle still applies in-memory.
  }
  themeListeners.forEach((listener) => listener());
}

function subscribeSystemPreference(onStoreChange: () => void) {
  const query = window.matchMedia("(prefers-color-scheme: light)");
  query.addEventListener("change", onStoreChange);
  return () => query.removeEventListener("change", onStoreChange);
}

function getSystemPrefersLight() {
  return window.matchMedia("(prefers-color-scheme: light)").matches;
}

function getServerSystemPrefersLight() {
  return false;
}

function nextThemeMode(mode: ThemeMode): ThemeMode {
  if (mode === "dark") return "light";
  if (mode === "light") return "system";
  return "dark";
}

function ThemeIcon({ mode }: { mode: ThemeMode }) {
  if (mode === "light") {
    return (
      <svg aria-hidden="true" className="h-4 w-4" fill="none" stroke="currentColor" strokeWidth="1.8" viewBox="0 0 24 24">
        <circle cx="12" cy="12" r="4" />
        <path strokeLinecap="round" d="M12 2.5v2M12 19.5v2M2.5 12h2M19.5 12h2M5 5l1.4 1.4M17.6 17.6L19 19M19 5l-1.4 1.4M6.4 17.6L5 19" />
      </svg>
    );
  }
  if (mode === "system") {
    return (
      <svg aria-hidden="true" className="h-4 w-4" fill="none" stroke="currentColor" strokeWidth="1.8" viewBox="0 0 24 24">
        <rect x="3" y="4.5" width="18" height="12" rx="2" />
        <path strokeLinecap="round" d="M9 20.5h6M12 16.5v4" />
      </svg>
    );
  }
  return (
    <svg aria-hidden="true" className="h-4 w-4" fill="none" stroke="currentColor" strokeWidth="1.8" viewBox="0 0 24 24">
      <path strokeLinecap="round" strokeLinejoin="round" d="M20 13.2A8.5 8.5 0 1 1 10.8 4 6.8 6.8 0 0 0 20 13.2z" />
    </svg>
  );
}

export default function Header({
  provider,
  onProviderChange,
  apiKey,
  onApiKeyChange,
  sidebarOpen = true,
  onToggleSidebar,
}: HeaderProps) {
  const [settingsOpen, setSettingsOpen] = useState(false);
  const themeMode = useSyncExternalStore(subscribeThemeMode, getThemeModeSnapshot, getServerThemeMode);
  const systemPrefersLight = useSyncExternalStore(
    subscribeSystemPreference,
    getSystemPrefersLight,
    getServerSystemPrefersLight,
  );
  const resolvedTheme = themeMode === "system" ? (systemPrefersLight ? "light" : "dark") : themeMode;

  useEffect(() => {
    document.documentElement.dataset.theme = resolvedTheme;
  }, [resolvedTheme]);

  return (
    <header className="sticky top-0 z-40 border-b border-white/[0.06] bg-[#06090f]/90 backdrop-blur-md">
      <div className="flex h-14 items-center gap-3 px-4 sm:px-5">
        {onToggleSidebar ? (
          <button
            type="button"
            onClick={onToggleSidebar}
            aria-expanded={sidebarOpen}
            aria-label={sidebarOpen ? "Hide sidebar panels" : "Show sidebar panels"}
            title={sidebarOpen ? "Hide panels" : "Show panels"}
            className="hidden h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-white/[0.08] bg-white/[0.03] text-zinc-400 transition hover:border-white/[0.14] hover:text-zinc-100 focus:outline-none focus:ring-2 focus:ring-cyan-400/40 lg:inline-flex"
          >
            <svg
              aria-hidden="true"
              className="h-4 w-4"
              fill="none"
              stroke="currentColor"
              strokeWidth="1.8"
              viewBox="0 0 24 24"
            >
              <rect x="3" y="4" width="18" height="16" rx="2.5" />
              <line x1="9.5" y1="4" x2="9.5" y2="20" />
            </svg>
          </button>
        ) : null}

        <div className="flex min-w-0 items-center gap-2.5">
          <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-cyan-400/20 bg-cyan-400/[0.08] text-cyan-300">
            <svg
              aria-hidden="true"
              className="h-4.5 w-4.5"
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
          </div>
          <h1 className="truncate text-[15px] font-semibold tracking-tight text-zinc-50">
            CyberMind Lite
          </h1>
          <span className="hidden text-xs text-zinc-500 xl:inline">Adaptive SOC investigations</span>
        </div>

        <div className="ml-auto flex items-center gap-2">
          <button
            type="button"
            onClick={() => storeThemeMode(nextThemeMode(themeMode))}
            aria-label={`Theme: ${themeMode}. Switch to ${nextThemeMode(themeMode)}`}
            title={`Theme: ${themeMode} — click for ${nextThemeMode(themeMode)}`}
            className="inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-white/[0.08] bg-white/[0.03] text-zinc-300 transition hover:border-white/[0.14] hover:text-zinc-100 focus:outline-none focus:ring-2 focus:ring-cyan-400/40"
          >
            <ThemeIcon mode={themeMode} />
          </button>
          <button
            type="button"
            onClick={() => setSettingsOpen((value) => !value)}
            aria-expanded={settingsOpen}
            className="rounded-lg px-3 py-1.5 text-sm font-medium text-zinc-300 transition hover:bg-white/[0.05] hover:text-zinc-50 focus:outline-none focus:ring-2 focus:ring-cyan-400/40"
          >
            Model / BYOK
          </button>
        </div>
      </div>

      {settingsOpen ? (
        <div className="border-t border-white/[0.06] bg-[#0a0e15]">
          <div className="grid gap-4 px-4 py-4 sm:px-5 md:grid-cols-[220px_minmax(0,1fr)_auto] md:items-end">
            <label className="block">
              <span className="mb-2 block text-[11px] font-semibold uppercase tracking-[0.16em] text-zinc-500">
                Provider
              </span>
              <select
                value={provider}
                onChange={(event) => onProviderChange(event.target.value as Provider)}
                className="w-full rounded-lg border border-white/[0.08] bg-[#0d1117] px-3 py-2.5 text-sm text-zinc-100 outline-none focus:border-cyan-400/50 focus:ring-2 focus:ring-cyan-400/20"
              >
                {PROVIDERS.map((option) => (
                  <option key={option.value} value={option.value}>
                    {option.label}
                  </option>
                ))}
              </select>
            </label>

            <label className="block">
              <span className="mb-2 block text-[11px] font-semibold uppercase tracking-[0.16em] text-zinc-500">
                API key
              </span>
              <input
                type="password"
                value={apiKey}
                onChange={(event) => onApiKeyChange(event.target.value)}
                disabled={provider === "ollama"}
                autoComplete="off"
                spellCheck={false}
                placeholder={
                  provider === "ollama"
                    ? "Ollama runs locally - no key needed"
                    : "Paste BYOK key for this investigation"
                }
                className="w-full rounded-lg border border-white/[0.08] bg-[#0d1117] px-3 py-2.5 text-sm text-zinc-100 placeholder:text-zinc-500 outline-none transition focus:border-cyan-400/50 focus:ring-2 focus:ring-cyan-400/20 disabled:cursor-not-allowed disabled:opacity-50"
              />
            </label>

            <p className="max-w-sm text-xs leading-5 text-zinc-500">
              The key is kept only in React state for this session. It is sent with the
              investigation request and is never saved to localStorage.
            </p>
          </div>
        </div>
      ) : null}
    </header>
  );
}
