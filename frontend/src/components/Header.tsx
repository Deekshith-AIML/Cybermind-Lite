"use client";

import { useState } from "react";

import type { BackendStatus, Provider } from "@/lib/types";

interface HeaderProps {
  backendStatus: BackendStatus;
  provider: Provider;
  onProviderChange: (provider: Provider) => void;
  apiKey: string;
  onApiKeyChange: (value: string) => void;
}

const PROVIDERS: Array<{ value: Provider; label: string }> = [
  { value: "ollama", label: "Ollama (local)" },
  { value: "gemini", label: "Gemini" },
  { value: "groq", label: "Groq" },
  { value: "openrouter", label: "OpenRouter" },
];

function backendDotClass(status: BackendStatus) {
  if (status === "online") return "bg-emerald-400 shadow-[0_0_12px_rgba(52,211,153,0.8)]";
  if (status === "checking") return "bg-amber-400 shadow-[0_0_12px_rgba(251,191,36,0.7)]";
  return "bg-rose-400 shadow-[0_0_12px_rgba(251,113,133,0.7)]";
}

function backendLabel(status: BackendStatus) {
  if (status === "online") return "Backend online";
  if (status === "checking") return "Checking backend";
  return "Backend offline";
}

export default function Header({
  backendStatus,
  provider,
  onProviderChange,
  apiKey,
  onApiKeyChange,
}: HeaderProps) {
  const [settingsOpen, setSettingsOpen] = useState(false);

  return (
    <header className="border-b border-white/10 bg-[#0a0d13]/90 backdrop-blur">
      <div className="mx-auto flex max-w-[1600px] flex-wrap items-center gap-4 px-4 py-4 sm:px-6 lg:px-8">
        <div className="flex min-w-0 items-center gap-3">
          <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl border border-cyan-300/20 bg-cyan-400/10 text-cyan-200">
            <svg
              aria-hidden="true"
              className="h-6 w-6"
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
          <div className="min-w-0">
            <h1 className="truncate text-xl font-semibold tracking-tight text-zinc-50">
              CyberMind Lite
            </h1>
            <p className="text-xs font-medium uppercase tracking-[0.22em] text-cyan-200/70">
              Adaptive SOC investigations
            </p>
          </div>
        </div>

        <div className="ml-auto flex flex-wrap items-center gap-3">
          <div
            className="flex items-center gap-2 rounded-full border border-white/10 bg-white/[0.04] px-3 py-1.5 text-xs font-medium text-zinc-200"
            aria-live="polite"
          >
            <span className={`h-2 w-2 rounded-full ${backendDotClass(backendStatus)}`} />
            {backendLabel(backendStatus)}
          </div>
          <button
            type="button"
            onClick={() => setSettingsOpen((value) => !value)}
            aria-expanded={settingsOpen}
            className="rounded-full border border-white/10 bg-white/[0.04] px-4 py-2 text-sm font-medium text-zinc-100 transition hover:border-cyan-300/30 hover:bg-cyan-400/10 focus:outline-none focus:ring-2 focus:ring-cyan-300/50"
          >
            Model / BYOK Settings
          </button>
        </div>
      </div>

      {settingsOpen ? (
        <div className="border-t border-white/10 bg-white/[0.02]">
          <div className="mx-auto grid max-w-[1600px] gap-4 px-4 py-4 sm:px-6 md:grid-cols-[220px_minmax(0,1fr)_auto] md:items-end lg:px-8">
            <label className="block">
              <span className="mb-2 block text-xs font-semibold uppercase tracking-[0.16em] text-zinc-400">
                Provider
              </span>
              <select
                value={provider}
                onChange={(event) => onProviderChange(event.target.value as Provider)}
                className="w-full rounded-xl border border-white/10 bg-zinc-950 px-3 py-2.5 text-sm text-zinc-100 outline-none focus:border-cyan-300/50 focus:ring-2 focus:ring-cyan-300/20"
              >
                {PROVIDERS.map((option) => (
                  <option key={option.value} value={option.value}>
                    {option.label}
                  </option>
                ))}
              </select>
            </label>

            <label className="block">
              <span className="mb-2 block text-xs font-semibold uppercase tracking-[0.16em] text-zinc-400">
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
                className="w-full rounded-xl border border-white/10 bg-zinc-950 px-3 py-2.5 text-sm text-zinc-100 placeholder:text-zinc-500 outline-none transition focus:border-cyan-300/50 focus:ring-2 focus:ring-cyan-300/20 disabled:cursor-not-allowed disabled:opacity-50"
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
