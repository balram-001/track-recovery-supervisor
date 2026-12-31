"use client";

import { useCallback, useEffect, useState } from "react";
import DiffModal from "./DiffModal";

const API_BASE = (
  process.env.NEXT_PUBLIC_API_URL || "http://127.0.0.1:8000"
).replace(/\/$/, "");

interface Kpis {
  total_actions: number;
  clean_pass: number;
  caught_and_fixed: number;
  avg_latency_ms: number;
  frozen_all: boolean;
  disk_storage_bytes: number;
}

interface ControlEvent {
  id: number;
  record_ref?: string | null;
  idempotency_key?: string | null;
  commit_outcome?: string | null;
  timestamp: string;
  agent_id: string;
  status: string;
  detected_columns?: string[];
  extra_columns?: string[];
  raw_payload: Record<string, unknown>;
  cleaned_payload: Record<string, unknown> | null;
  error_caught: string | null;
  re_anchor_instruction: string | null;
  recovery_steps?: string[];
  drift_mode?: string | null;
  forwarded?: boolean;
  forward_status_code?: number | null;
  forward_detail?: string | null;
  review_forwarded?: boolean;
  can_resolve?: boolean;
  trust_score?: number | null;
  review_flag?: string | null;
  source_check?: string | null;
  mismatched_fields?: { field: string; reason: string }[];
  ambiguity_flags?: string[];
  latency_ms: number;
}

interface LastTimeoutTest {
  payload: Record<string, unknown>;
  recordRef: string;
  destUrl: string;
}

type ResolveAction =
  | "approve"
  | "reject"
  | "confirm_committed"
  | "allow_retry";

const RULE_META: Record<string, { label: string; desc: string }> = {
  block_duplicates: {
    label: "Duplicate Email Shield",
    desc: "Blocks repeated emails within the same session",
  },
  block_duplicate_domains: {
    label: "Duplicate Domain Shield",
    desc: "Blocks repeated company domains, excluding public email providers",
  },
  block_error_text: {
    label: "Error & HTML Shield",
    desc: "Blocks 404, 502, Cloudflare, CAPTCHA, and HTML-tag content",
  },
  block_fake_contacts: {
    label: "Fake Email / Phone Shield",
    desc: "Blocks dummy contacts such as test@test.com and 9999999999",
  },
  auto_fix_casing: {
    label: "Name Casing Auto-Fix",
    desc: 'Converts "rohan sharma" to "Rohan Sharma"',
  },
  auto_format_phones: {
    label: "Phone Auto-Normalize",
    desc: "Converts international (+/00) numbers to E.164 and normalizes local numbers using the country hint",
  },
  strict_phone_check: {
    label: "Strict Phone Check",
    desc: "Blocks invalid phone numbers or numbers shorter than 8 digits",
  },
  auto_normalize_url: {
    label: "URL Auto-Normalize",
    desc: "Adds https:// to website and LinkedIn URLs",
  },
  loop_breaker: {
    label: "SHA-256 Loop Breaker",
    desc: "Breaks an infinite loop when the same payload arrives more than 3 times",
  },
  verify_source_text: {
    label: "Source Text Match Shield",
    desc: "Matches the AI payload against raw source_text (20k/1.5L normalizer, RAM-only)",
  },
  guard_ambiguous_dates: {
    label: "Ambiguous Date Shield",
    desc: "Routes ambiguous DD/MM vs MM/DD dates (e.g. 03/04/25) to NEEDS_REVIEW; auto-fixes clear dates to ISO",
  },
};

function getRuleDisplay(ruleKey: string) {
  return (
    RULE_META[ruleKey] || {
      label: ruleKey
        .split("_")
        .map((w) => w.charAt(0).toUpperCase() + w.slice(1))
        .join(" "),
      desc: "Active deterministic rule gate",
    }
  );
}

function getStatusBadgeClass(status: string, isDark: boolean): string {
  switch (status) {
    case "PASSED":
    case "APPROVED_BY_HUMAN":
    case "CONFIRMED_ALREADY_COMMITTED":
      return isDark
        ? "bg-emerald-500/15 text-emerald-300 border-emerald-500/40"
        : "bg-emerald-50 text-emerald-700 border-emerald-200";
    case "ALREADY_COMMITTED":
      return isDark
        ? "bg-teal-500/15 text-teal-300 border-teal-500/40"
        : "bg-teal-50 text-teal-700 border-teal-200";
    case "AUTO_FIXED_AND_PASSED":
      return isDark
        ? "bg-sky-500/15 text-sky-300 border-sky-500/40"
        : "bg-sky-50 text-sky-700 border-sky-200";
    case "IN_FLIGHT":
      return isDark
        ? "bg-indigo-500/15 text-indigo-300 border-indigo-500/40"
        : "bg-indigo-50 text-indigo-700 border-indigo-200";
    case "NEEDS_REVIEW":
      return isDark
        ? "bg-amber-500/15 text-amber-300 border-amber-500/40"
        : "bg-amber-50 text-amber-700 border-amber-200";
    case "TIMEOUT_UNKNOWN":
      return isDark
        ? "bg-amber-500/25 text-amber-200 border-amber-400/60"
        : "bg-amber-100 text-amber-900 border-amber-400";
    case "DESTINATION_FAILED":
    case "SOURCE_MISMATCH":
    case "REJECTED_BY_HUMAN":
      return isDark
        ? "bg-rose-500/15 text-rose-300 border-rose-500/40"
        : "bg-rose-50 text-rose-700 border-rose-200";
    case "BLOCKED_DUPLICATE":
      return isDark
        ? "bg-amber-500/15 text-amber-300 border-amber-500/40"
        : "bg-amber-50 text-amber-700 border-amber-200";
    case "LOOP_BLOCKED":
      return isDark
        ? "bg-purple-500/15 text-purple-300 border-purple-500/40"
        : "bg-purple-50 text-purple-700 border-purple-200";
    case "DRIFT_DETECTED":
      return isDark
        ? "bg-orange-500/15 text-orange-300 border-orange-500/40"
        : "bg-orange-50 text-orange-700 border-orange-200";
    case "RECOVERED_AND_REANCHORED":
      return isDark
        ? "bg-yellow-500/15 text-yellow-300 border-yellow-500/40"
        : "bg-yellow-50 text-yellow-800 border-yellow-200";
    case "FROZEN":
      return isDark
        ? "bg-rose-500/20 text-rose-300 border-rose-500/50"
        : "bg-rose-100 text-rose-800 border-rose-300";
    default:
      return isDark
        ? "bg-slate-700/40 text-slate-300 border-slate-600"
        : "bg-slate-100 text-slate-700 border-slate-200";
  }
}

function getTrustBadgeClass(score: number, isDark: boolean): string {
  if (score >= 80) {
    return isDark
      ? "bg-emerald-500/15 text-emerald-300 border-emerald-500/35"
      : "bg-emerald-50 text-emerald-700 border-emerald-200";
  }
  if (score >= 55) {
    return isDark
      ? "bg-amber-500/15 text-amber-300 border-amber-500/35"
      : "bg-amber-50 text-amber-700 border-amber-200";
  }
  return isDark
    ? "bg-rose-500/15 text-rose-300 border-rose-500/35"
    : "bg-rose-50 text-rose-700 border-rose-200";
}

function getSourceCheckClass(sourceCheck: string, isDark: boolean): string {
  switch (sourceCheck) {
    case "PASSED":
      return isDark
        ? "bg-emerald-500/10 text-emerald-300 border-emerald-500/30"
        : "bg-emerald-50 text-emerald-700 border-emerald-200";
    case "MISMATCH":
      return isDark
        ? "bg-rose-500/15 text-rose-300 border-rose-500/35"
        : "bg-rose-50 text-rose-700 border-rose-200";
    case "NEEDS_REVIEW":
      return isDark
        ? "bg-amber-500/15 text-amber-300 border-amber-500/35"
        : "bg-amber-50 text-amber-700 border-amber-200";
    default:
      return isDark
        ? "bg-slate-800 text-slate-400 border-slate-700"
        : "bg-slate-100 text-slate-600 border-slate-200";
  }
}

function formatCellValue(value: unknown): string {
  if (value === undefined) return "—";
  if (value === null) return "null";
  if (typeof value === "object") return JSON.stringify(value);
  return String(value);
}

function randomTag(): string {
  return Math.random().toString(36).slice(2, 7);
}

export default function ControlRoomPage() {
  // White (light) theme is default priority
  const [theme, setTheme] = useState<"light" | "dark">("light");
  const isDark = theme === "dark";

  const [kpis, setKpis] = useState<Kpis>({
    total_actions: 0,
    clean_pass: 0,
    caught_and_fixed: 0,
    avg_latency_ms: 0,
    frozen_all: false,
    disk_storage_bytes: 0,
  });
  const [events, setEvents] = useState<ControlEvent[]>([]);
  const [rules, setRules] = useState<Record<string, boolean>>({});
  const [selectedEventId, setSelectedEventId] = useState<number | null>(null);
  const [modalEvent, setModalEvent] = useState<ControlEvent | null>(null);
  const [backendOnline, setBackendOnline] = useState<boolean>(false);
  const [lastUpdated, setLastUpdated] = useState<string>("--:--:--");
  const [busyRule, setBusyRule] = useState<string | null>(null);
  const [busyFreeze, setBusyFreeze] = useState<boolean>(false);
  const [busySim, setBusySim] = useState<string | null>(null);
  const [busyResolve, setBusyResolve] = useState<boolean>(false);
  const [toastMsg, setToastMsg] = useState<string | null>(null);

  // Timeout / Idempotency simulator controls
  const [simDestUrl, setSimDestUrl] = useState<string>("");
  const [simLookupUrl, setSimLookupUrl] = useState<string>("");
  const [lastTimeoutTest, setLastTimeoutTest] =
    useState<LastTimeoutTest | null>(null);

  const toggleTheme = () => {
    setTheme((prev) => (prev === "light" ? "dark" : "light"));
  };

  const fetchDashboard = useCallback(async () => {
    try {
      const [kpiRes, eventRes, ruleRes] = await Promise.all([
        fetch(`${API_BASE}/v1/control/kpis`, { cache: "no-store" }),
        fetch(`${API_BASE}/v1/control/events`, { cache: "no-store" }),
        fetch(`${API_BASE}/v1/control/rules`, { cache: "no-store" }),
      ]);

      if (!kpiRes.ok || !eventRes.ok || !ruleRes.ok) {
        setBackendOnline(false);
        return;
      }

      const kpiData: Kpis = await kpiRes.json();
      const eventData: { events?: ControlEvent[] } = await eventRes.json();
      const ruleData: { rules?: Record<string, boolean> } = await ruleRes.json();

      setKpis(kpiData);
      setEvents(Array.isArray(eventData.events) ? eventData.events : []);
      setRules(ruleData.rules || {});
      setBackendOnline(true);
      setLastUpdated(new Date().toLocaleTimeString());
    } catch {
      setBackendOnline(false);
    }
  }, []);

  useEffect(() => {
    const initialLoad = setTimeout(fetchDashboard, 0);
    const timer = setInterval(fetchDashboard, 2000);
    return () => {
      clearTimeout(initialLoad);
      clearInterval(timer);
    };
  }, [fetchDashboard]);

  const showToast = (msg: string) => {
    setToastMsg(msg);
    setTimeout(() => setToastMsg(null), 4000);
  };

  const handleToggleRule = async (ruleName: string, currentVal: boolean) => {
    setBusyRule(ruleName);
    try {
      const res = await fetch(`${API_BASE}/v1/control/rules`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ rule_name: ruleName, enabled: !currentVal }),
      });
      if (res.ok) {
        const data: { rules: Record<string, boolean> } = await res.json();
        setRules(data.rules);
        showToast(
          `${getRuleDisplay(ruleName).label}: ${!currentVal ? "ON" : "OFF"}`
        );
      }
    } catch {
      showToast("Could not connect to the backend — check the server.");
    } finally {
      setBusyRule(null);
    }
  };

  const handleToggleFreeze = async () => {
    setBusyFreeze(true);
    try {
      const nextFrozen = !kpis.frozen_all;
      const res = await fetch(`${API_BASE}/v1/control/freeze`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ frozen: nextFrozen }),
      });
      if (res.ok) {
        setKpis((prev) => ({ ...prev, frozen_all: nextFrozen }));
        showToast(
          nextFrozen
            ? "FREEZE ALL is active — all CRM writes are paused."
            : "Agents resumed — the proxy is active again."
        );
        fetchDashboard();
      }
    } catch {
      showToast("Could not update freeze status — is the backend running?");
    } finally {
      setBusyFreeze(false);
    }
  };

  const handleResolveReview = async (
    eventId: number,
    action: ResolveAction,
    updatedPayload?: Record<string, unknown>
  ) => {
    setBusyResolve(true);
    try {
      const res = await fetch(
        `${API_BASE}/v1/control/events/${eventId}/resolve`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            action,
            updated_payload: updatedPayload,
          }),
        }
      );
      const data: { event?: ControlEvent; error?: string } = await res.json();
      const updatedEvent = data.event;
      if (updatedEvent) {
        setModalEvent((prev) =>
          prev && prev.id === eventId ? updatedEvent : prev
        );
      }
      if (!res.ok) {
        showToast(
          data.error ||
            updatedEvent?.error_caught ||
            `Could not resolve event #${eventId} (HTTP ${res.status}).`
        );
        await fetchDashboard();
        return;
      }

      const toastByAction: Record<ResolveAction, string> = {
        approve: `Event #${eventId} approved & resumed!`,
        reject: `Event #${eventId} cancelled — CRM write aborted.`,
        confirm_committed: `Event #${eventId} marked Already Saved — duplicate write blocked.`,
        allow_retry: `Event #${eventId} marked Not Saved — hold cleared, safe to retry.`,
      };
      showToast(toastByAction[action]);
      await fetchDashboard();
    } catch {
      showToast("Could not reach backend to resolve this review.");
    } finally {
      setBusyResolve(false);
    }
  };

  const runSimulation = async (
    simId: string,
    payload: Record<string, unknown>,
    sourceText?: string,
    recordRef?: string,
    destinationWebhook?: string,
    lookupWebhook?: string
  ) => {
    setBusySim(simId);
    try {
      const body: Record<string, unknown> = {
        agent_id: "control-room-sim-01",
        root_goal: "Extract clean B2B company contact and sync to HubSpot",
        payload,
      };
      if (sourceText !== undefined) {
        body.source_text = sourceText;
      }
      if (recordRef) {
        body.record_ref = recordRef;
      }
      if (destinationWebhook) {
        body.destination_webhook = destinationWebhook;
      }
      if (lookupWebhook) {
        body.lookup_webhook = lookupWebhook;
      }

      const res = await fetch(`${API_BASE}/v1/proxy/sync`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
      const data: {
        status?: string;
        trust_score?: number;
        source_check?: string;
        latency_ms?: number;
      } = await res.json();
      const scorePart =
        typeof data.trust_score === "number"
          ? ` · Trust ${data.trust_score}/100`
          : "";
      const sourcePart = data.source_check
        ? ` · Source ${data.source_check}`
        : "";
      showToast(
        `HTTP ${res.status} · ${data.status || res.status}${scorePart}${sourcePart} (${
          data.latency_ms ?? 0
        } ms)`
      );
      await fetchDashboard();
    } catch {
      showToast("Simulation request failed — check backend status.");
    } finally {
      setBusySim(null);
    }
  };

  const selectedEvent =
    events.find((ev) => ev.id === selectedEventId) || events[0] || null;

  const selectedColumns = selectedEvent
    ? Array.from(
        new Set([
          ...Object.keys(selectedEvent.raw_payload || {}),
          ...Object.keys(selectedEvent.cleaned_payload || {}),
        ])
      )
    : [];

  const selectedMismatchSet = new Set(
    (selectedEvent?.mismatched_fields || []).map((m) => m.field)
  );

  const selectedIsTimeoutReview =
    selectedEvent?.status === "TIMEOUT_UNKNOWN" &&
    selectedEvent?.can_resolve !== false;
  const selectedNeedsHumanAction =
    (selectedEvent?.status === "NEEDS_REVIEW" &&
      selectedEvent?.can_resolve !== false) ||
    (selectedEvent?.status === "DESTINATION_FAILED" &&
      selectedEvent?.can_resolve === true);

  // Theme helper tokens (White priority)
  const cardCls = isDark
    ? "rounded-xl border border-slate-800 bg-slate-900/70"
    : "rounded-xl border border-slate-200 bg-white shadow-sm";
  const subCardCls = isDark
    ? "rounded-lg border border-slate-800/80 bg-slate-950/60"
    : "rounded-lg border border-slate-200/80 bg-slate-50/70";
  const borderCls = isDark ? "border-slate-800" : "border-slate-200";
  const titleCls = isDark ? "text-white" : "text-slate-900";
  const mutedCls = isDark ? "text-slate-400" : "text-slate-500";
  const inputCls = isDark
    ? "rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
    : "rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs text-slate-900 placeholder:text-slate-400 focus:border-sky-500 focus:outline-none";

  return (
    <div
      className={`min-h-screen transition-colors duration-200 ${
        isDark ? "bg-slate-950 text-slate-100" : "bg-slate-50 text-slate-900"
      }`}
    >
      <div className="mx-auto max-w-7xl px-4 py-6 sm:px-6 lg:px-8">
        {/* Header */}
        <header
          className={`flex flex-col gap-4 border-b pb-5 sm:flex-row sm:items-center sm:justify-between ${borderCls}`}
        >
          <div>
            <div className="flex flex-wrap items-center gap-3">
              <h1
                className={`text-2xl font-semibold tracking-tight ${titleCls}`}
              >
                Track-Recovery Supervisor
              </h1>
              <span
                className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-medium ${
                  !backendOnline
                    ? isDark
                      ? "border-rose-500/40 bg-rose-500/15 text-rose-300"
                      : "border-rose-200 bg-rose-50 text-rose-700"
                    : kpis.frozen_all
                    ? isDark
                      ? "border-amber-500/40 bg-amber-500/15 text-amber-300"
                      : "border-amber-200 bg-amber-50 text-amber-700"
                    : isDark
                    ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-300"
                    : "border-emerald-200 bg-emerald-50 text-emerald-700"
                }`}
              >
                <span
                  className={`h-2 w-2 rounded-full ${
                    !backendOnline
                      ? "bg-rose-500"
                      : kpis.frozen_all
                      ? "bg-amber-500"
                      : "bg-emerald-500"
                  }`}
                />
                {!backendOnline
                  ? "Backend Offline"
                  : kpis.frozen_all
                  ? "Frozen"
                  : "Live (RAM-Only)"}
              </span>
            </div>
            <p className={`mt-1 text-sm ${mutedCls}`}>
              Pre-commit CRM &amp; Lead proxy control room · Updated:{" "}
              {lastUpdated}
            </p>
          </div>

          <div className="flex items-center gap-2.5">
            <button
              type="button"
              onClick={handleToggleFreeze}
              disabled={!backendOnline || busyFreeze}
              className={`cursor-pointer rounded-xl px-5 py-2.5 text-sm font-semibold tracking-wide shadow-sm transition disabled:cursor-not-allowed disabled:opacity-50 ${
                kpis.frozen_all
                  ? "border border-emerald-600 bg-emerald-600 text-white hover:bg-emerald-500"
                  : "border border-rose-600 bg-rose-600 text-white hover:bg-rose-500"
              }`}
            >
              {busyFreeze
                ? "Updating..."
                : kpis.frozen_all
                ? "RESUME ALL AGENTS"
                : "FREEZE ALL"}
            </button>

            {/* Compact Corner Light / Dark Toggle */}
            <button
              type="button"
              onClick={toggleTheme}
              title={isDark ? "Switch to Light mode" : "Switch to Dark mode"}
              aria-label={isDark ? "Switch to Light mode" : "Switch to Dark mode"}
              className={`inline-flex cursor-pointer items-center gap-1.5 rounded-xl border px-3 py-2.5 text-xs font-medium shadow-sm transition ${
                isDark
                  ? "border-slate-700 bg-slate-900 text-slate-200 hover:bg-slate-800"
                  : "border-slate-200 bg-white text-slate-700 hover:bg-slate-100"
              }`}
            >
              {isDark ? (
                <>
                  <svg
                    className="h-4 w-4 text-amber-400"
                    viewBox="0 0 24 24"
                    fill="none"
                    stroke="currentColor"
                    strokeWidth={2}
                    strokeLinecap="round"
                    strokeLinejoin="round"
                  >
                    <circle cx="12" cy="12" r="4" />
                    <path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41" />
                  </svg>
                  <span>Light</span>
                </>
              ) : (
                <>
                  <svg
                    className="h-4 w-4 text-slate-600"
                    viewBox="0 0 24 24"
                    fill="none"
                    stroke="currentColor"
                    strokeWidth={2}
                    strokeLinecap="round"
                    strokeLinejoin="round"
                  >
                    <path d="M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z" />
                  </svg>
                  <span>Dark</span>
                </>
              )}
            </button>
          </div>
        </header>

        {/* Backend Offline Banner */}
        {!backendOnline && (
          <div
            className={`mt-5 rounded-xl border px-4 py-3 text-sm ${
              isDark
                ? "border-rose-500/40 bg-rose-500/10 text-rose-200"
                : "border-rose-200 bg-rose-50 text-rose-800"
            }`}
          >
            Backend <span className="font-mono font-semibold">{API_BASE}</span>{" "}
            could not be reached. In another Command Prompt window, run{" "}
            <span
              className={`rounded px-1.5 py-0.5 font-mono text-xs ${
                isDark
                  ? "bg-slate-900 text-white"
                  : "bg-white text-slate-900 border border-rose-200"
              }`}
            >
              uvicorn app.main:app --reload
            </span>{" "}
            and wait 2 seconds.
          </div>
        )}

        {/* Toast Notification */}
        {toastMsg && (
          <div
            className={`mt-4 rounded-lg border px-4 py-2 text-sm font-medium ${
              isDark
                ? "border-sky-500/40 bg-sky-500/10 text-sky-200"
                : "border-sky-200 bg-sky-50 text-sky-800"
            }`}
          >
            {toastMsg}
          </div>
        )}

        {/* KPI Strip */}
        <section className="mt-6 grid grid-cols-2 gap-4 lg:grid-cols-5">
          <div className={`${cardCls} p-4`}>
            <p
              className={`text-xs font-medium uppercase tracking-wider ${mutedCls}`}
            >
              Total Actions
            </p>
            <p className={`mt-2 text-3xl font-semibold ${titleCls}`}>
              {kpis.total_actions}
            </p>
          </div>
          <div className={`${cardCls} p-4`}>
            <p
              className={`text-xs font-medium uppercase tracking-wider ${mutedCls}`}
            >
              Clean Pass
            </p>
            <p
              className={`mt-2 text-3xl font-semibold ${
                isDark ? "text-emerald-400" : "text-emerald-600"
              }`}
            >
              {kpis.clean_pass}
            </p>
          </div>
          <div className={`${cardCls} p-4`}>
            <p
              className={`text-xs font-medium uppercase tracking-wider ${mutedCls}`}
            >
              Caught &amp; Fixed
            </p>
            <p
              className={`mt-2 text-3xl font-semibold ${
                isDark ? "text-amber-400" : "text-amber-600"
              }`}
            >
              {kpis.caught_and_fixed}
            </p>
          </div>
          <div className={`${cardCls} p-4`}>
            <p
              className={`text-xs font-medium uppercase tracking-wider ${mutedCls}`}
            >
              Avg Latency
            </p>
            <p
              className={`mt-2 font-mono text-2xl font-semibold ${
                isDark ? "text-sky-400" : "text-sky-600"
              }`}
            >
              {kpis.avg_latency_ms} ms
            </p>
          </div>
          <div className={`col-span-2 ${cardCls} p-4 lg:col-span-1`}>
            <p
              className={`text-xs font-medium uppercase tracking-wider ${mutedCls}`}
            >
              Disk Storage
            </p>
            <p className={`mt-2 font-mono text-2xl font-semibold ${titleCls}`}>
              {kpis.disk_storage_bytes} B
            </p>
          </div>
        </section>

        {/* Quick Live Simulator */}
        <section className={`mt-6 ${cardCls} p-4`}>
          <div className="flex flex-col gap-3">
            <div>
              <h2 className={`text-sm font-semibold ${titleCls}`}>
                Quick Test Simulator
              </h2>
              <p className={`text-xs ${mutedCls}`}>
                Test core rules, source-grounding, and timeout/idempotency
                states right here
              </p>
            </div>

            {/* Day 4 Source Grounding Tests */}
            <div className="flex flex-wrap items-center gap-2">
              <span
                className={`text-[11px] font-semibold uppercase tracking-wider ${mutedCls}`}
              >
                Source Gate:
              </span>

              <button
                type="button"
                disabled={!backendOnline || busySim !== null}
                onClick={() => {
                  const tag = randomTag();
                  const email = `rohan@acmelabs-${tag}.in`;
                  runSimulation(
                    "src_pass",
                    {
                      full_name: "Rohan Sharma",
                      email,
                      company: "Acme Labs",
                      phone: "98260 48129",
                      budget_inr: 20000,
                    },
                    `Hi, I am Rohan Sharma from Acme Labs Pvt Ltd. Call +91 98260-48129 or email ${email}. Budget is 20k.`
                  );
                }}
                className={`cursor-pointer rounded-lg border px-3 py-1.5 text-xs font-medium transition disabled:opacity-50 ${
                  isDark
                    ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-300 hover:bg-emerald-500/20"
                    : "border-emerald-200 bg-emerald-50 text-emerald-700 hover:bg-emerald-100"
                }`}
              >
                {busySim === "src_pass" ? "Sending..." : "Shorthand 20k Match"}
              </button>

              <button
                type="button"
                disabled={!backendOnline || busySim !== null}
                onClick={() => {
                  const tag = randomTag();
                  const email = `vikram@betaops-${tag}.in`;
                  runSimulation(
                    "src_mismatch",
                    {
                      full_name: "Rahul Verma",
                      email,
                      company: "BetaOps",
                      phone: "97550 38291",
                      budget_inr: 80000,
                    },
                    `Hi, I am Vikram Patel from BetaOps. Email: ${email}, phone: 97550 38291, budget: 50k INR.`
                  );
                }}
                className={`cursor-pointer rounded-lg border px-3 py-1.5 text-xs font-medium transition disabled:opacity-50 ${
                  isDark
                    ? "border-rose-500/40 bg-rose-500/10 text-rose-300 hover:bg-rose-500/20"
                    : "border-rose-200 bg-rose-50 text-rose-700 hover:bg-rose-100"
                }`}
              >
                {busySim === "src_mismatch"
                  ? "Sending..."
                  : "Source Mismatch (422)"}
              </button>

              <button
                type="button"
                disabled={!backendOnline || busySim !== null}
                onClick={() => {
                  const tag = randomTag();
                  const email = `neha@gammait-${tag}.in`;
                  runSimulation(
                    "src_review",
                    {
                      full_name: "Neha Joshi",
                      email,
                      company: "GammaIT",
                      phone: "9981274620",
                      budget_inr: 50000,
                    },
                    `Hi amit@gammait-${tag}.in, I am Neha Joshi from GammaIT (${email}, 9981274620). The old quote was 20k; the revised budget is 50k.`,
                    `row_${kpis.total_actions + 1}`
                  );
                }}
                className={`cursor-pointer rounded-lg border px-3 py-1.5 text-xs font-medium transition disabled:opacity-50 ${
                  isDark
                    ? "border-amber-500/40 bg-amber-500/10 text-amber-300 hover:bg-amber-500/20"
                    : "border-amber-200 bg-amber-50 text-amber-700 hover:bg-amber-100"
                }`}
              >
                {busySim === "src_review"
                  ? "Sending..."
                  : "Ambiguous (NEEDS_REVIEW)"}
              </button>

              <button
                type="button"
                disabled={!backendOnline || busySim !== null}
                onClick={() => {
                  const tag = randomTag();
                  runSimulation(
                    "src_skip",
                    {
                      full_name: "Priya Nair",
                      email: `priya@brightops-${tag}.in`,
                      company: "BrightOps",
                      phone: "98104 62739",
                    },
                    ""
                  );
                }}
                className={`cursor-pointer rounded-lg border px-3 py-1.5 text-xs font-medium transition disabled:opacity-50 ${
                  isDark
                    ? "border-slate-600 bg-slate-800/80 text-slate-200 hover:bg-slate-700"
                    : "border-slate-200 bg-slate-100 text-slate-700 hover:bg-slate-200"
                }`}
              >
                {busySim === "src_skip"
                  ? "Sending..."
                  : "Scanned PDF (SKIPPED)"}
              </button>
            </div>

            {/* Existing Core Rules Tests */}
            <div
              className={`flex flex-wrap items-center gap-2 border-t pt-3 ${borderCls}`}
            >
              <span
                className={`text-[11px] font-semibold uppercase tracking-wider ${mutedCls}`}
              >
                Core Rules:
              </span>

              <button
                type="button"
                disabled={!backendOnline || busySim !== null}
                onClick={() => {
                  const tag = randomTag();
                  runSimulation(
                    "clean4",
                    {
                      full_name: "Amit Patel",
                      email: `amit@vertex-${tag}.in`,
                      company: "Vertex Systems",
                      phone: "+919826044718",
                    },
                    undefined,
                    `row_${kpis.total_actions + 1}`
                  );
                }}
                className={`cursor-pointer rounded-lg border px-3 py-1.5 text-xs font-medium transition disabled:opacity-50 ${
                  isDark
                    ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-300 hover:bg-emerald-500/20"
                    : "border-emerald-200 bg-emerald-50 text-emerald-700 hover:bg-emerald-100"
                }`}
              >
                {busySim === "clean4" ? "Sending..." : "Clean 4-Col Lead"}
              </button>

              <button
                type="button"
                disabled={!backendOnline || busySim !== null}
                onClick={() => {
                  const tag = randomTag();
                  runSimulation("fix6", {
                    full_name: "priya verma",
                    email: `priya@nova-${tag}.in`,
                    company: "NovaTech Solutions",
                    phone: "98260 54321",
                    city: "  Indore  ",
                    linkedin_url: "linkedin.com/in/priya/",
                  });
                }}
                className={`cursor-pointer rounded-lg border px-3 py-1.5 text-xs font-medium transition disabled:opacity-50 ${
                  isDark
                    ? "border-sky-500/40 bg-sky-500/10 text-sky-300 hover:bg-sky-500/20"
                    : "border-sky-200 bg-sky-50 text-sky-700 hover:bg-sky-100"
                }`}
              >
                {busySim === "fix6" ? "Sending..." : "Auto-Fix 6-Col (Extra)"}
              </button>

              <button
                type="button"
                disabled={!backendOnline || busySim !== null}
                onClick={() => {
                  const tag = randomTag();
                  runSimulation("err404", {
                    full_name: "Vikram Jain",
                    email: `vikram@err-${tag}.in`,
                    company: "404 Not Found",
                    phone: "98260 12345",
                  });
                }}
                className={`cursor-pointer rounded-lg border px-3 py-1.5 text-xs font-medium transition disabled:opacity-50 ${
                  isDark
                    ? "border-yellow-500/40 bg-yellow-500/10 text-yellow-300 hover:bg-yellow-500/20"
                    : "border-yellow-200 bg-yellow-50 text-yellow-800 hover:bg-yellow-100"
                }`}
              >
                {busySim === "err404" ? "Sending..." : "404 Error Lead"}
              </button>

              <button
                type="button"
                disabled={!backendOnline || busySim !== null}
                onClick={() => {
                  const tag = randomTag();
                  runSimulation("html", {
                    full_name: "Neha Singh",
                    email: `neha@cf-${tag}.in`,
                    company: "CloudGuard Labs",
                    notes: "<div>Cloudflare</div>",
                  });
                }}
                className={`cursor-pointer rounded-lg border px-3 py-1.5 text-xs font-medium transition disabled:opacity-50 ${
                  isDark
                    ? "border-orange-500/40 bg-orange-500/10 text-orange-300 hover:bg-orange-500/20"
                    : "border-orange-200 bg-orange-50 text-orange-700 hover:bg-orange-100"
                }`}
              >
                {busySim === "html" ? "Sending..." : "HTML Garbage Test"}
              </button>

              <button
                type="button"
                disabled={!backendOnline || busySim !== null}
                onClick={() =>
                  runSimulation("loop", {
                    full_name: "Rohan Sharma",
                    email: "rohan@looptest.in",
                    company: "Acme Labs",
                    phone: "98260 48129",
                  })
                }
                className={`cursor-pointer rounded-lg border px-3 py-1.5 text-xs font-medium transition disabled:opacity-50 ${
                  isDark
                    ? "border-purple-500/40 bg-purple-500/10 text-purple-300 hover:bg-purple-500/20"
                    : "border-purple-200 bg-purple-50 text-purple-700 hover:bg-purple-100"
                }`}
              >
                {busySim === "loop" ? "Sending..." : "Repeat Lead (Loop x4)"}
              </button>

              <button
                type="button"
                disabled={!backendOnline || busySim !== null}
                onClick={() => {
                  const tag = randomTag();
                  runSimulation(
                    "ambig_date",
                    {
                      full_name: "Arjun Mehta",
                      email: `arjun@docflow-${tag}.in`,
                      company: "DocFlow Systems",
                      phone: "+919826055123",
                      expiry_date: "03/04/25",
                      renewal_date: "25/04/25",
                    },
                    undefined,
                    `row_${kpis.total_actions + 1}`
                  );
                }}
                className={`cursor-pointer rounded-lg border px-3 py-1.5 text-xs font-medium transition disabled:opacity-50 ${
                  isDark
                    ? "border-amber-500/40 bg-amber-500/10 text-amber-300 hover:bg-amber-500/20"
                    : "border-amber-200 bg-amber-50 text-amber-800 hover:bg-amber-100"
                }`}
              >
                {busySim === "ambig_date"
                  ? "Sending..."
                  : "Ambiguous Date (03/04/25)"}
              </button>
            </div>

            {/* Timeout & Idempotency Tests */}
            <div
              className={`flex flex-col gap-2.5 border-t pt-3 ${borderCls}`}
            >
              <div className="flex flex-wrap items-center gap-2">
                <span
                  className={`text-[11px] font-semibold uppercase tracking-wider ${mutedCls}`}
                >
                  Timeout &amp; Retry:
                </span>

                <button
                  type="button"
                  disabled={!backendOnline || busySim !== null}
                  onClick={() => {
                    const tag = randomTag();
                    const ref = `fail_${tag}`;
                    const payload = {
                      full_name: "Karan Rao",
                      email: `karan@connect-${tag}.in`,
                      company: "Kiran Logistics",
                      phone: "+919820123456",
                    };
                    runSimulation(
                      "dest_fail",
                      payload,
                      undefined,
                      ref,
                      "https://nonexistent.invalid/webhook"
                    );
                  }}
                  className={`cursor-pointer rounded-lg border px-3 py-1.5 text-xs font-medium transition disabled:opacity-50 ${
                    isDark
                      ? "border-rose-500/40 bg-rose-500/10 text-rose-300 hover:bg-rose-500/20"
                      : "border-rose-200 bg-rose-50 text-rose-700 hover:bg-rose-100"
                  }`}
                >
                  {busySim === "dest_fail"
                    ? "Sending..."
                    : "Connect Fail (502)"}
                </button>

                <button
                  type="button"
                  disabled={!backendOnline || busySim !== null}
                  onClick={() => {
                    const dest = simDestUrl.trim();
                    if (!dest) {
                      showToast(
                        "Paste a 504 / slow destination webhook URL in the box below first."
                      );
                      return;
                    }
                    const tag = randomTag();
                    const ref = `timeout_${tag}`;
                    const payload = {
                      full_name: "Asha Verma",
                      email: `asha@mehta-${tag}.in`,
                      company: "Mehta Traders",
                      phone: "+919820654321",
                    };
                    setLastTimeoutTest({ payload, recordRef: ref, destUrl: dest });
                    runSimulation(
                      "sim_timeout",
                      payload,
                      undefined,
                      ref,
                      dest,
                      simLookupUrl.trim() || undefined
                    );
                  }}
                  className={`cursor-pointer rounded-lg border px-3 py-1.5 text-xs font-medium transition disabled:opacity-50 ${
                    isDark
                      ? "border-amber-500/50 bg-amber-500/15 text-amber-200 hover:bg-amber-500/25"
                      : "border-amber-300 bg-amber-100 text-amber-900 hover:bg-amber-200/70"
                  }`}
                >
                  {busySim === "sim_timeout"
                    ? "Waiting..."
                    : "Simulate Timeout"}
                </button>

                <button
                  type="button"
                  disabled={
                    !backendOnline || busySim !== null || !lastTimeoutTest
                  }
                  onClick={() => {
                    if (!lastTimeoutTest) return;
                    runSimulation(
                      "retry_same",
                      lastTimeoutTest.payload,
                      undefined,
                      lastTimeoutTest.recordRef,
                      lastTimeoutTest.destUrl,
                      simLookupUrl.trim() || undefined
                    );
                  }}
                  className={`cursor-pointer rounded-lg border px-3 py-1.5 text-xs font-medium transition disabled:cursor-not-allowed disabled:opacity-50 ${
                    isDark
                      ? "border-teal-500/40 bg-teal-500/10 text-teal-300 hover:bg-teal-500/20"
                      : "border-teal-200 bg-teal-50 text-teal-700 hover:bg-teal-100"
                  }`}
                >
                  {busySim === "retry_same"
                    ? "Retrying..."
                    : lastTimeoutTest
                    ? `Retry Same Ref (${lastTimeoutTest.recordRef})`
                    : "Retry Same Ref"}
                </button>
              </div>

              <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                <input
                  type="url"
                  value={simDestUrl}
                  onChange={(e) => setSimDestUrl(e.target.value)}
                  placeholder="Destination webhook URL (e.g. mock 504 or slow endpoint)"
                  aria-label="Destination webhook URL for timeout test"
                  className={inputCls}
                />
                <input
                  type="url"
                  value={simLookupUrl}
                  onChange={(e) => setSimLookupUrl(e.target.value)}
                  placeholder="Optional lookup_webhook GET URL (returns found: true)"
                  aria-label="Optional lookup webhook URL"
                  className={inputCls}
                />
              </div>
            </div>
          </div>
        </section>

        {/* Main Grid: Live Feed + Inspector (Left) | Rules Panel (Right) */}
        <div className="mt-6 grid grid-cols-1 gap-6 lg:grid-cols-12">
          {/* Left: Live Execution Feed + Inspector */}
          <div className="space-y-6 lg:col-span-8">
            <section className={cardCls}>
              <div
                className={`flex items-center justify-between border-b px-4 py-3 ${borderCls}`}
              >
                <h2 className={`text-sm font-semibold ${titleCls}`}>
                  Live Execution Feed
                </h2>
                <span className={`text-xs ${mutedCls}`}>
                  Showing {events.length} recent events
                </span>
              </div>

              {events.length === 0 ? (
                <div className={`px-4 py-12 text-center text-sm ${mutedCls}`}>
                  No events have arrived yet. Click any of the{" "}
                  <span className={`font-medium ${titleCls}`}>
                    Quick Test Simulator
                  </span>{" "}
                  buttons above to get started.
                </div>
              ) : (
                <div
                  className={`max-h-96 divide-y overflow-y-auto ${
                    isDark ? "divide-slate-800" : "divide-slate-200"
                  }`}
                >
                  {events.map((ev) => {
                    const isSelected = selectedEvent?.id === ev.id;
                    const isTimeoutReview =
                      ev.status === "TIMEOUT_UNKNOWN" &&
                      ev.can_resolve !== false;
                    const needsHumanAction =
                      (ev.status === "NEEDS_REVIEW" &&
                        ev.can_resolve !== false) ||
                      (ev.status === "DESTINATION_FAILED" &&
                        ev.can_resolve === true);
                    const hasExtra =
                      Array.isArray(ev.extra_columns) &&
                      ev.extra_columns.length > 0;
                    const colCount =
                      ev.detected_columns?.length ??
                      Object.keys(ev.raw_payload || {}).length;
                    const companyText = formatCellValue(
                      ev.raw_payload?.company
                    );
                    const emailText = formatCellValue(ev.raw_payload?.email);

                    return (
                      <div
                        key={ev.id}
                        role="button"
                        tabIndex={0}
                        onClick={() => setSelectedEventId(ev.id)}
                        onKeyDown={(e) => {
                          if (e.key === "Enter" || e.key === " ") {
                            e.preventDefault();
                            setSelectedEventId(ev.id);
                          }
                        }}
                        className={`w-full cursor-pointer px-4 py-3 text-left transition ${
                          isSelected
                            ? isDark
                              ? "bg-slate-800/80"
                              : "bg-sky-50/70"
                            : isDark
                            ? "hover:bg-slate-800/40"
                            : "hover:bg-slate-50"
                        }`}
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className={`font-mono text-xs ${mutedCls}`}>
                              #{ev.id} ·{" "}
                              {ev.timestamp.includes("T") &&
                              !Number.isNaN(Date.parse(ev.timestamp))
                                ? new Date(ev.timestamp).toLocaleTimeString()
                                : ev.timestamp}
                            </span>
                            {ev.record_ref && (
                              <span
                                className={`rounded px-1.5 py-0.5 font-mono text-[10px] font-medium ${
                                  isDark
                                    ? "bg-sky-500/15 text-sky-300"
                                    : "bg-sky-50 text-sky-700"
                                }`}
                              >
                                {ev.record_ref}
                              </span>
                            )}
                            <span
                              className={`rounded-full border px-2 py-0.5 text-[11px] font-semibold ${getStatusBadgeClass(
                                ev.status,
                                isDark
                              )}`}
                            >
                              {ev.status}
                            </span>
                            {typeof ev.trust_score === "number" && (
                              <span
                                className={`rounded-full border px-2 py-0.5 font-mono text-[11px] font-medium ${getTrustBadgeClass(
                                  ev.trust_score,
                                  isDark
                                )}`}
                              >
                                Trust {ev.trust_score}
                              </span>
                            )}
                            {ev.source_check && (
                              <span
                                className={`rounded border px-1.5 py-0.5 font-mono text-[10px] font-medium ${getSourceCheckClass(
                                  ev.source_check,
                                  isDark
                                )}`}
                              >
                                SRC: {ev.source_check}
                              </span>
                            )}
                            <span
                              className={`rounded px-1.5 py-0.5 font-mono text-[11px] ${
                                isDark
                                  ? "bg-slate-800 text-slate-300"
                                  : "bg-slate-100 text-slate-600"
                              }`}
                            >
                              {colCount} cols
                            </span>
                            {hasExtra && (
                              <span
                                className={`rounded px-1.5 py-0.5 font-mono text-[11px] ${
                                  isDark
                                    ? "bg-indigo-500/20 text-indigo-300"
                                    : "bg-indigo-50 text-indigo-700"
                                }`}
                              >
                                +{ev.extra_columns!.length} extra
                              </span>
                            )}
                          </div>

                          <div className="flex flex-wrap items-center gap-1.5">
                            <span
                              className={`mr-0.5 font-mono text-xs ${
                                isDark ? "text-sky-400" : "text-sky-600"
                              }`}
                            >
                              {ev.latency_ms} ms
                            </span>

                            {isTimeoutReview && (
                              <>
                                <button
                                  type="button"
                                  disabled={!backendOnline || busyResolve}
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    handleResolveReview(
                                      ev.id,
                                      "confirm_committed"
                                    );
                                  }}
                                  className="cursor-pointer rounded-md border border-emerald-600 bg-emerald-600 px-2 py-0.5 text-[11px] font-medium text-white transition hover:bg-emerald-500 disabled:opacity-50"
                                >
                                  Already Saved (Close)
                                </button>
                                <button
                                  type="button"
                                  disabled={!backendOnline || busyResolve}
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    handleResolveReview(ev.id, "allow_retry");
                                  }}
                                  className={`cursor-pointer rounded-md border px-2 py-0.5 text-[11px] font-medium transition disabled:opacity-50 ${
                                    isDark
                                      ? "border-rose-500/50 bg-rose-500/15 text-rose-200 hover:bg-rose-500/25"
                                      : "border-rose-300 bg-rose-50 text-rose-700 hover:bg-rose-100"
                                  }`}
                                >
                                  Not Saved (Allow Retry)
                                </button>
                              </>
                            )}

                            <button
                              type="button"
                              onClick={(e) => {
                                e.stopPropagation();
                                setSelectedEventId(ev.id);
                                setModalEvent(ev);
                              }}
                              className={`cursor-pointer rounded-md border px-2 py-0.5 text-[11px] font-medium transition ${
                                needsHumanAction
                                  ? "border-amber-500 bg-amber-500 text-white hover:bg-amber-600"
                                  : isDark
                                  ? "border-slate-700 bg-slate-900 text-slate-200 hover:border-sky-500/60 hover:text-sky-300"
                                  : "border-slate-200 bg-white text-slate-700 hover:border-sky-400 hover:text-sky-700"
                              }`}
                            >
                              {needsHumanAction ? "Review / Fix" : "Diff Modal"}
                            </button>
                          </div>
                        </div>

                        <div
                          className={`mt-1.5 flex flex-wrap items-center justify-between gap-2 text-xs ${
                            isDark ? "text-slate-300" : "text-slate-600"
                          }`}
                        >
                          <span className="truncate">
                            <span className={`font-medium ${titleCls}`}>
                              {companyText}
                            </span>{" "}
                            · {emailText}
                          </span>
                          <span
                            className={`font-mono text-[11px] ${
                              isDark ? "text-slate-500" : "text-slate-400"
                            }`}
                          >
                            {ev.agent_id}
                          </span>
                        </div>

                        {ev.error_caught && (
                          <p
                            className={`mt-1 truncate text-xs ${
                              isDark ? "text-amber-300/90" : "text-rose-600"
                            }`}
                          >
                            Caught: {ev.error_caught}
                          </p>
                        )}
                      </div>
                    );
                  })}
                </div>
              )}
            </section>

            {/* Selected Event Dynamic Inspector (Before vs After) */}
            {selectedEvent && (
              <section className={`${cardCls} p-4`}>
                <div
                  className={`flex flex-wrap items-center justify-between gap-3 border-b pb-3 ${borderCls}`}
                >
                  <div>
                    <div className="flex flex-wrap items-center gap-2">
                      <h3 className={`text-sm font-semibold ${titleCls}`}>
                        Event #{selectedEvent.id} — Before vs After Details
                      </h3>
                      {selectedEvent.record_ref && (
                        <span
                          className={`rounded px-1.5 py-0.5 font-mono text-[11px] font-medium ${
                            isDark
                              ? "bg-sky-500/15 text-sky-300"
                              : "bg-sky-50 text-sky-700"
                          }`}
                        >
                          {selectedEvent.record_ref}
                        </span>
                      )}
                      {typeof selectedEvent.trust_score === "number" && (
                        <span
                          className={`rounded-full border px-2 py-0.5 font-mono text-[11px] font-medium ${getTrustBadgeClass(
                            selectedEvent.trust_score,
                            isDark
                          )}`}
                        >
                          Trust: {selectedEvent.trust_score}/100
                        </span>
                      )}
                      {selectedEvent.source_check && (
                        <span
                          className={`rounded border px-1.5 py-0.5 font-mono text-[10px] font-medium ${getSourceCheckClass(
                            selectedEvent.source_check,
                            isDark
                          )}`}
                        >
                          Source: {selectedEvent.source_check}
                        </span>
                      )}
                    </div>
                    <p className={`mt-1 text-xs ${mutedCls}`}>
                      Drift mode:{" "}
                      <span
                        className={`font-mono ${
                          isDark ? "text-slate-200" : "text-slate-800"
                        }`}
                      >
                        {selectedEvent.drift_mode || "rule_gate"}
                      </span>{" "}
                      · Forwarded:{" "}
                      <span
                        className={
                          selectedEvent.forwarded
                            ? isDark
                              ? "text-emerald-400"
                              : "text-emerald-700 font-medium"
                            : isDark
                            ? "text-slate-300"
                            : "text-slate-700"
                        }
                      >
                        {selectedEvent.forwarded
                          ? `Yes (${selectedEvent.forward_status_code ?? 200})`
                          : "No"}
                      </span>
                    </p>
                  </div>

                  <div className="flex flex-wrap items-center gap-2">
                    {selectedIsTimeoutReview && (
                      <>
                        <button
                          type="button"
                          disabled={!backendOnline || busyResolve}
                          onClick={() =>
                            handleResolveReview(
                              selectedEvent.id,
                              "confirm_committed"
                            )
                          }
                          className="cursor-pointer rounded-lg border border-emerald-600 bg-emerald-600 px-3 py-1.5 text-xs font-medium text-white transition hover:bg-emerald-500 disabled:opacity-50"
                        >
                          {busyResolve
                            ? "Saving..."
                            : "Already Saved (Close)"}
                        </button>
                        <button
                          type="button"
                          disabled={!backendOnline || busyResolve}
                          onClick={() =>
                            handleResolveReview(selectedEvent.id, "allow_retry")
                          }
                          className={`cursor-pointer rounded-lg border px-3 py-1.5 text-xs font-medium transition disabled:opacity-50 ${
                            isDark
                              ? "border-rose-500/50 bg-rose-500/15 text-rose-200 hover:bg-rose-500/25"
                              : "border-rose-300 bg-rose-50 text-rose-700 hover:bg-rose-100"
                          }`}
                        >
                          {busyResolve
                            ? "Clearing..."
                            : "Not Saved (Allow Retry)"}
                        </button>
                      </>
                    )}

                    <button
                      type="button"
                      onClick={() => setModalEvent(selectedEvent)}
                      className={`cursor-pointer rounded-lg border px-3 py-1.5 text-xs font-medium transition ${
                        selectedNeedsHumanAction
                          ? "border-amber-500 bg-amber-500 text-white hover:bg-amber-600"
                          : isDark
                          ? "border-sky-500/40 bg-sky-500/10 text-sky-300 hover:bg-sky-500/20"
                          : "border-sky-200 bg-sky-50 text-sky-700 hover:bg-sky-100"
                      }`}
                    >
                      {selectedNeedsHumanAction
                        ? "Review & Approve / Cancel"
                        : "Open Red/Green Diff Modal"}
                    </button>
                  </div>
                </div>

                {selectedEvent.recovery_steps &&
                  selectedEvent.recovery_steps.length > 0 && (
                    <div className="mt-3 flex flex-wrap items-center gap-1.5">
                      {selectedEvent.recovery_steps.map((step, idx) => (
                        <span
                          key={`${step}-${idx}`}
                          className={`rounded px-2 py-0.5 font-mono text-[10px] ${
                            isDark
                              ? "bg-slate-800 text-slate-200"
                              : "bg-slate-100 text-slate-700 border border-slate-200"
                          }`}
                        >
                          {step}
                        </span>
                      ))}
                    </div>
                  )}

                {(selectedEvent.error_caught ||
                  selectedEvent.re_anchor_instruction ||
                  selectedEvent.forward_detail) && (
                  <div
                    className={`mt-3 rounded-lg border p-3 text-xs ${
                      isDark
                        ? "border-amber-500/30 bg-amber-500/10"
                        : "border-amber-200 bg-amber-50"
                    }`}
                  >
                    {selectedEvent.error_caught && (
                      <p
                        className={
                          isDark ? "text-amber-200" : "text-amber-900"
                        }
                      >
                        <span className="font-semibold">Error Caught:</span>{" "}
                        {selectedEvent.error_caught}
                      </p>
                    )}
                    {selectedEvent.re_anchor_instruction && (
                      <p
                        className={`mt-1 ${
                          isDark ? "text-slate-200" : "text-slate-800"
                        }`}
                      >
                        <span
                          className={`font-semibold ${
                            isDark ? "text-sky-300" : "text-sky-700"
                          }`}
                        >
                          Re-Anchor Instruction:
                        </span>{" "}
                        {selectedEvent.re_anchor_instruction}
                      </p>
                    )}
                    {selectedEvent.forward_detail && (
                      <p
                        className={`mt-1 ${
                          isDark ? "text-slate-300" : "text-slate-700"
                        }`}
                      >
                        <span className="font-semibold">Outcome Detail:</span>{" "}
                        {selectedEvent.forward_detail}
                      </p>
                    )}
                  </div>
                )}

                {(selectedEvent.ambiguity_flags?.length ?? 0) > 0 && (
                  <div
                    className={`mt-3 rounded-lg border px-3 py-2 text-xs ${
                      isDark
                        ? "border-amber-500/30 bg-amber-500/10 text-amber-200"
                        : "border-amber-200 bg-amber-50 text-amber-800"
                    }`}
                  >
                    <span className="font-semibold">Needs Review Flags:</span>{" "}
                    <span className="font-mono">
                      {selectedEvent.ambiguity_flags!.join(", ")}
                    </span>
                  </div>
                )}

                <div className="mt-4 overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead>
                      <tr className={`border-b ${borderCls} ${mutedCls}`}>
                        <th className="py-2 pr-4 font-medium">Column</th>
                        <th className="py-2 pr-4 font-medium">Before (Raw)</th>
                        <th className="py-2 font-medium">After (Cleaned)</th>
                      </tr>
                    </thead>
                    <tbody
                      className={`divide-y ${
                        isDark ? "divide-slate-800/70" : "divide-slate-100"
                      }`}
                    >
                      {selectedColumns.map((col) => {
                        const rawVal = selectedEvent.raw_payload?.[col];
                        const cleanVal = selectedEvent.cleaned_payload?.[col];
                        const isExtra =
                          Array.isArray(selectedEvent.extra_columns) &&
                          selectedEvent.extra_columns.includes(col);
                        const isMismatched = selectedMismatchSet.has(col);
                        const changed =
                          selectedEvent.cleaned_payload !== null &&
                          JSON.stringify(rawVal) !== JSON.stringify(cleanVal);

                        return (
                          <tr
                            key={col}
                            className={
                              isMismatched
                                ? isDark
                                  ? "bg-rose-500/10"
                                  : "bg-rose-50/70"
                                : ""
                            }
                          >
                            <td
                              className={`py-2 pr-4 font-mono ${
                                isDark ? "text-slate-200" : "text-slate-800"
                              }`}
                            >
                              <span>{col}</span>
                              {isExtra && (
                                <span
                                  className={`ml-2 rounded px-1.5 py-0.5 text-[10px] ${
                                    isDark
                                      ? "bg-indigo-500/20 text-indigo-300"
                                      : "bg-indigo-50 text-indigo-700"
                                  }`}
                                >
                                  extra
                                </span>
                              )}
                              {isMismatched && (
                                <span
                                  className={`ml-2 rounded px-1.5 py-0.5 text-[10px] ${
                                    isDark
                                      ? "bg-rose-500/20 text-rose-300"
                                      : "bg-rose-100 text-rose-700"
                                  }`}
                                >
                                  mismatch
                                </span>
                              )}
                            </td>
                            <td
                              className={`py-2 pr-4 font-mono ${
                                isMismatched
                                  ? isDark
                                    ? "text-rose-300"
                                    : "text-rose-700"
                                  : isDark
                                  ? "text-slate-400"
                                  : "text-slate-500"
                              }`}
                            >
                              {formatCellValue(rawVal)}
                            </td>
                            <td
                              className={`py-2 font-mono ${
                                isMismatched
                                  ? isDark
                                    ? "text-rose-300"
                                    : "text-rose-700"
                                  : changed
                                  ? isDark
                                    ? "text-emerald-300"
                                    : "text-emerald-700 font-medium"
                                  : isDark
                                  ? "text-slate-300"
                                  : "text-slate-700"
                              }`}
                            >
                              {selectedEvent.cleaned_payload
                                ? formatCellValue(cleanVal)
                                : "— (blocked)"}
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              </section>
            )}
          </div>

          {/* Right: Rule Toggles Panel */}
          <aside className="lg:col-span-4">
            <section className={`${cardCls} p-4`}>
              <div className={`border-b pb-3 ${borderCls}`}>
                <h2 className={`text-sm font-semibold ${titleCls}`}>
                  Rule Engine Toggles
                </h2>
                <p className={`mt-0.5 text-xs ${mutedCls}`}>
                  Real-time switches (RAM state — takes effect immediately)
                </p>
              </div>

              <div className="mt-3 space-y-2.5">
                {Object.entries(rules).length === 0 ? (
                  <p className={`py-4 text-center text-xs ${mutedCls}`}>
                    Loading rules...
                  </p>
                ) : (
                  Object.entries(rules).map(([key, enabled]) => {
                    const meta = getRuleDisplay(key);
                    const isBusy = busyRule === key;
                    return (
                      <div
                        key={key}
                        className={`flex items-start justify-between gap-3 p-3 ${subCardCls}`}
                      >
                        <div className="min-w-0">
                          <p className={`text-xs font-medium ${titleCls}`}>
                            {meta.label}
                          </p>
                          <p className={`mt-0.5 text-[11px] ${mutedCls}`}>
                            {meta.desc}
                          </p>
                        </div>
                        <button
                          type="button"
                          disabled={isBusy || !backendOnline}
                          onClick={() => handleToggleRule(key, enabled)}
                          aria-pressed={enabled}
                          className={`relative mt-0.5 inline-flex h-5 w-10 shrink-0 cursor-pointer items-center rounded-full transition disabled:opacity-50 ${
                            enabled
                              ? "bg-emerald-500"
                              : isDark
                              ? "bg-slate-700"
                              : "bg-slate-300"
                          }`}
                        >
                          <span
                            className={`inline-block h-3.5 w-3.5 transform rounded-full bg-white shadow-sm transition ${
                              enabled ? "translate-x-5" : "translate-x-1"
                            }`}
                          />
                        </button>
                      </div>
                    );
                  })
                )}
              </div>
            </section>
          </aside>
        </div>
      </div>

      {/* Side-by-Side Red/Green Diff Modal with Human Review Controls */}
      <DiffModal
        event={modalEvent}
        onClose={() => setModalEvent(null)}
        isDark={isDark}
        onResolve={handleResolveReview}
        resolving={busyResolve}
      />
    </div>
  );
}