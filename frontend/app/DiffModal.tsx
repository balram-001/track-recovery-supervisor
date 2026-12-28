"use client";

import React, { useEffect } from "react";

export interface SupervisorEvent {
  id?: number;
  timestamp?: string;
  agent_id?: string;
  status: string;
  detected_columns?: string[];
  extra_columns?: string[];
  raw_payload?: Record<string, unknown>;
  cleaned_payload?: Record<string, unknown> | null;
  error_caught?: string | null;
  re_anchor_instruction?: string | null;
  recovery_steps?: string[];
  drift_mode?: string | null;
  forwarded?: boolean;
  forward_status_code?: number | null;
  trust_score?: number | null;
  review_flag?: "CLEAN" | "NEEDS_REVIEW" | "BLOCKED" | string | null;
  source_check?: "PASSED" | "MISMATCH" | "NEEDS_REVIEW" | "SKIPPED" | string | null;
  mismatched_fields?: { field: string; reason: string }[];
  ambiguity_flags?: string[];
  latency_ms?: number;
}

interface DiffModalProps {
  event: SupervisorEvent | null;
  onClose: () => void;
  isDark?: boolean;
}

function formatValue(obj: Record<string, unknown>, key: string): string {
  if (!(key in obj) || obj[key] === undefined) return "—";
  return JSON.stringify(obj[key]);
}

export default function DiffModal({
  event,
  onClose,
  isDark = false,
}: DiffModalProps) {
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    if (event) window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [event, onClose]);

  if (!event) return null;

  const before = event.raw_payload ?? {};
  const after = event.cleaned_payload ?? null;
  const allKeys = Array.from(
    new Set([...Object.keys(before), ...(after ? Object.keys(after) : [])])
  );
  const mismatchedSet = new Set(
    (event.mismatched_fields ?? []).map((m) => m.field)
  );

  const hasScore = typeof event.trust_score === "number";
  const score = hasScore ? event.trust_score! : null;

  const scoreBadgeClass =
    score === null
      ? isDark
        ? "border-slate-700 bg-slate-900 text-slate-300"
        : "border-slate-200 bg-slate-100 text-slate-600"
      : score >= 80
      ? isDark
        ? "border-emerald-500/30 bg-emerald-500/15 text-emerald-300"
        : "border-emerald-200 bg-emerald-50 text-emerald-700"
      : score >= 55
      ? isDark
        ? "border-amber-500/30 bg-amber-500/15 text-amber-300"
        : "border-amber-200 bg-amber-50 text-amber-700"
      : isDark
      ? "border-rose-500/30 bg-rose-500/15 text-rose-300"
      : "border-rose-200 bg-rose-50 text-rose-700";

  const sourceCheck = event.source_check ?? "SKIPPED";
  const sourceBadgeClass =
    sourceCheck === "PASSED"
      ? isDark
        ? "border-emerald-500/30 bg-emerald-500/15 text-emerald-300"
        : "border-emerald-200 bg-emerald-50 text-emerald-700"
      : sourceCheck === "MISMATCH"
      ? isDark
        ? "border-rose-500/30 bg-rose-500/15 text-rose-300"
        : "border-rose-200 bg-rose-50 text-rose-700"
      : sourceCheck === "NEEDS_REVIEW"
      ? isDark
        ? "border-amber-500/30 bg-amber-500/15 text-amber-300"
        : "border-amber-200 bg-amber-50 text-amber-700"
      : isDark
      ? "border-slate-700 bg-slate-900 text-slate-300"
      : "border-slate-200 bg-slate-100 text-slate-600";

  return (
    <div
      className={`fixed inset-0 z-50 flex items-center justify-center p-4 backdrop-blur-sm ${
        isDark ? "bg-black/75" : "bg-slate-900/40"
      }`}
      onClick={onClose}
    >
      <div
        className={`max-h-[90vh] w-full max-w-4xl overflow-y-auto rounded-2xl border shadow-2xl ${
          isDark
            ? "border-slate-800 bg-slate-950 text-slate-100"
            : "border-slate-200 bg-white text-slate-900"
        }`}
        onClick={(e) => e.stopPropagation()}
      >
        {/* Header */}
        <div
          className={`flex items-start justify-between gap-4 border-b px-5 py-4 ${
            isDark ? "border-slate-800" : "border-slate-200"
          }`}
        >
          <div className="flex flex-wrap items-center gap-2.5">
            <h2
              className={`text-base font-semibold ${
                isDark ? "text-white" : "text-slate-900"
              }`}
            >
              Before vs. After Diff Inspector
            </h2>
            <span
              className={`rounded-full border px-2.5 py-0.5 text-xs font-medium ${scoreBadgeClass}`}
            >
              Trust Score: {score !== null ? `${score}/100` : "—"}
            </span>
            <span
              className={`rounded-full border px-2.5 py-0.5 text-xs font-medium ${sourceBadgeClass}`}
            >
              Source: {sourceCheck}
            </span>
            {event.review_flag && (
              <span
                className={`rounded-full border px-2.5 py-0.5 text-xs font-medium ${
                  isDark
                    ? "border-slate-700 bg-slate-900 text-slate-300"
                    : "border-slate-200 bg-slate-100 text-slate-700"
                }`}
              >
                {event.review_flag}
              </span>
            )}
          </div>
          <button
            type="button"
            onClick={onClose}
            className={`cursor-pointer rounded-lg p-1.5 transition ${
              isDark
                ? "text-slate-400 hover:bg-slate-800 hover:text-white"
                : "text-slate-500 hover:bg-slate-100 hover:text-slate-900"
            }`}
            aria-label="Close diff modal"
          >
            <svg
              className="h-5 w-5"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth={2}
              strokeLinecap="round"
              strokeLinejoin="round"
            >
              <line x1="18" y1="6" x2="6" y2="18" />
              <line x1="6" y1="6" x2="18" y2="18" />
            </svg>
          </button>
        </div>

        {/* Metadata Strip */}
        <div
          className={`flex flex-wrap items-center gap-x-5 gap-y-1.5 border-b px-5 py-2.5 text-xs ${
            isDark
              ? "border-slate-800/80 bg-slate-900/50 text-slate-400"
              : "border-slate-200 bg-slate-50 text-slate-600"
          }`}
        >
          <span>
            Status:{" "}
            <strong className={isDark ? "text-slate-100" : "text-slate-900"}>
              {event.status}
            </strong>
          </span>
          {event.agent_id && (
            <span>
              Agent:{" "}
              <strong className={isDark ? "text-slate-200" : "text-slate-800"}>
                {event.agent_id}
              </strong>
            </span>
          )}
          {event.timestamp && <span>Time: {event.timestamp}</span>}
          {typeof event.latency_ms === "number" && (
            <span>Latency: {event.latency_ms} ms</span>
          )}
          <span>
            Forward:{" "}
            <strong className={isDark ? "text-slate-200" : "text-slate-800"}>
              {event.forwarded ? "Sent" : "Not forwarded"}
            </strong>
          </span>
          <span
            className={`ml-auto ${isDark ? "text-slate-500" : "text-slate-400"}`}
          >
            RAM-only check — raw source_text not stored
          </span>
        </div>

        {/* Side-by-Side JSON */}
        <div className="grid grid-cols-1 gap-4 p-5 md:grid-cols-2">
          {/* BEFORE (Red) */}
          <div
            className={`rounded-xl border ${
              isDark
                ? "border-rose-500/30 bg-rose-950/20"
                : "border-rose-200 bg-rose-50/40"
            }`}
          >
            <div
              className={`border-b px-3 py-2 text-xs font-semibold ${
                isDark
                  ? "border-rose-500/20 text-rose-300"
                  : "border-rose-200 bg-rose-50 text-rose-700"
              }`}
            >
              BEFORE — Raw Agent Payload
            </div>
            <div className="max-h-72 overflow-auto p-3 font-mono text-xs leading-relaxed">
              {allKeys.length === 0 ? (
                <p className="text-slate-500">No payload fields recorded.</p>
              ) : (
                allKeys.map((key) => {
                  const changed =
                    after !== null &&
                    JSON.stringify(before[key]) !== JSON.stringify(after[key]);
                  const flagged = mismatchedSet.has(key);
                  return (
                    <div
                      key={`b-${key}`}
                      className={`rounded px-2 py-0.5 break-all ${
                        changed || flagged
                          ? isDark
                            ? "bg-rose-500/20 text-rose-200"
                            : "bg-rose-100 text-rose-900"
                          : isDark
                          ? "text-slate-300"
                          : "text-slate-700"
                      }`}
                    >
                      <span
                        className={isDark ? "text-slate-400" : "text-slate-500"}
                      >
                        &quot;{key}&quot;
                      </span>
                      : {formatValue(before, key)}
                    </div>
                  );
                })
              )}
            </div>
          </div>

          {/* AFTER (Green) */}
          <div
            className={`rounded-xl border ${
              isDark
                ? "border-emerald-500/30 bg-emerald-950/20"
                : "border-emerald-200 bg-emerald-50/40"
            }`}
          >
            <div
              className={`border-b px-3 py-2 text-xs font-semibold ${
                isDark
                  ? "border-emerald-500/20 text-emerald-300"
                  : "border-emerald-200 bg-emerald-50 text-emerald-700"
              }`}
            >
              AFTER — Supervisor Output
            </div>
            <div className="max-h-72 overflow-auto p-3 font-mono text-xs leading-relaxed">
              {after === null ? (
                <p
                  className={
                    isDark ? "text-rose-300/90" : "text-rose-700 font-medium"
                  }
                >
                  Blocked before commit — no cleaned output emitted.
                </p>
              ) : (
                allKeys.map((key) => {
                  const changed =
                    JSON.stringify(before[key]) !== JSON.stringify(after[key]);
                  const flagged = mismatchedSet.has(key);
                  return (
                    <div
                      key={`a-${key}`}
                      className={`rounded px-2 py-0.5 break-all ${
                        flagged
                          ? isDark
                            ? "bg-rose-500/20 text-rose-200"
                            : "bg-rose-100 text-rose-900"
                          : changed
                          ? isDark
                            ? "bg-emerald-500/20 text-emerald-200"
                            : "bg-emerald-100 text-emerald-900"
                          : isDark
                          ? "text-slate-300"
                          : "text-slate-700"
                      }`}
                    >
                      <span
                        className={isDark ? "text-slate-400" : "text-slate-500"}
                      >
                        &quot;{key}&quot;
                      </span>
                      : {formatValue(after, key)}
                    </div>
                  );
                })
              )}
            </div>
          </div>
        </div>

        {/* Diagnostics */}
        <div
          className={`space-y-3 border-t px-5 py-4 text-xs ${
            isDark ? "border-slate-800" : "border-slate-200"
          }`}
        >
          {event.error_caught && (
            <div
              className={`rounded-lg border p-3 ${
                isDark
                  ? "border-rose-500/30 bg-rose-950/30 text-rose-200"
                  : "border-rose-200 bg-rose-50 text-rose-800"
              }`}
            >
              <p className="mb-1 font-semibold">Error Caught:</p>
              <p>{event.error_caught}</p>
            </div>
          )}

          {(event.mismatched_fields?.length ?? 0) > 0 && (
            <div
              className={`rounded-lg border p-3 ${
                isDark
                  ? "border-rose-500/30 bg-rose-950/30 text-rose-200"
                  : "border-rose-200 bg-rose-50 text-rose-800"
              }`}
            >
              <p className="mb-1 font-semibold">Source Mismatches:</p>
              <ul className="list-inside list-disc space-y-0.5">
                {event.mismatched_fields!.map((m) => (
                  <li key={m.field}>
                    <span className="font-mono font-semibold">{m.field}</span>:{" "}
                    {m.reason}
                  </li>
                ))}
              </ul>
            </div>
          )}

          {(event.ambiguity_flags?.length ?? 0) > 0 && (
            <div
              className={`rounded-lg border p-3 ${
                isDark
                  ? "border-amber-500/30 bg-amber-950/30 text-amber-200"
                  : "border-amber-200 bg-amber-50 text-amber-800"
              }`}
            >
              <p className="mb-1 font-semibold">Needs Review Flags:</p>
              <p className="font-mono">{event.ambiguity_flags!.join(", ")}</p>
            </div>
          )}

          {event.re_anchor_instruction && (
            <div
              className={`rounded-lg border p-3 ${
                isDark
                  ? "border-sky-500/30 bg-sky-950/30 text-sky-200"
                  : "border-sky-200 bg-sky-50 text-sky-900"
              }`}
            >
              <p className="mb-1 font-semibold">
                Re-Anchor Instruction Sent to Agent (422):
              </p>
              <p>{event.re_anchor_instruction}</p>
            </div>
          )}

          {(event.recovery_steps?.length ?? 0) > 0 && (
            <div className="flex flex-wrap items-center gap-1.5 pt-1">
              <span
                className={`mr-1 ${
                  isDark ? "text-slate-400" : "text-slate-500"
                }`}
              >
                Pipeline:
              </span>
              {event.recovery_steps!.map((step, i) => (
                <span
                  key={`${step}-${i}`}
                  className={`rounded border px-2 py-0.5 font-mono text-[11px] ${
                    isDark
                      ? "border-slate-700 bg-slate-900 text-slate-300"
                      : "border-slate-200 bg-slate-100 text-slate-700"
                  }`}
                >
                  {step}
                </span>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}