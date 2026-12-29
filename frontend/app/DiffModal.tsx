"use client";

import React, { useEffect, useState } from "react";

export interface SupervisorEvent {
  id?: number;
  record_ref?: string | null;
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
  forward_detail?: string | null;
  review_forwarded?: boolean;
  can_resolve?: boolean;
  trust_score?: number | null;
  review_flag?: "CLEAN" | "NEEDS_REVIEW" | "BLOCKED" | "REJECTED" | string | null;
  source_check?: "PASSED" | "MISMATCH" | "NEEDS_REVIEW" | "SKIPPED" | string | null;
  mismatched_fields?: { field: string; reason: string }[];
  ambiguity_flags?: string[];
  latency_ms?: number;
}

interface DiffModalProps {
  event: SupervisorEvent | null;
  onClose: () => void;
  isDark?: boolean;
  onResolve?: (
    eventId: number,
    action: "approve" | "reject",
    updatedPayload?: Record<string, unknown>
  ) => Promise<void>;
  resolving?: boolean;
}

const MONTH_NAMES = [
  "",
  "Jan",
  "Feb",
  "Mar",
  "Apr",
  "May",
  "Jun",
  "Jul",
  "Aug",
  "Sep",
  "Oct",
  "Nov",
  "Dec",
];

function formatValue(obj: Record<string, unknown>, key: string): string {
  if (!(key in obj) || obj[key] === undefined) return "—";
  return JSON.stringify(obj[key]);
}

function getAmbiguousDateOptions(
  rawValue: unknown
): { label: string; iso: string }[] {
  if (typeof rawValue !== "string") return [];
  const match = rawValue
    .trim()
    .match(/^(\d{1,2})([/\-.])(\d{1,2})\2(\d{2}|\d{4})$/);
  if (!match) return [];
  const p1 = Number(match[1]);
  const p2 = Number(match[3]);
  const yearStr = match[4];
  const year = yearStr.length === 2 ? 2000 + Number(yearStr) : Number(yearStr);
  if (p1 < 1 || p1 > 12 || p2 < 1 || p2 > 12 || p1 === p2) return [];
  const pad = (n: number) => String(n).padStart(2, "0");
  const mdyIso = `${year}-${pad(p1)}-${pad(p2)}`;
  const dmyIso = `${year}-${pad(p2)}-${pad(p1)}`;
  return [
    { label: `Use ${MONTH_NAMES[p1]} ${p2} (${mdyIso})`, iso: mdyIso },
    { label: `Use ${MONTH_NAMES[p2]} ${p1} (${dmyIso})`, iso: dmyIso },
  ];
}

export default function DiffModal({
  event,
  onClose,
  isDark = false,
  onResolve,
  resolving = false,
}: DiffModalProps) {
  const [draftPayload, setDraftPayload] = useState<Record<string, unknown>>({});

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    if (event) window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [event, onClose]);

  useEffect(() => {
    if (event) {
      setDraftPayload({ ...(event.cleaned_payload ?? event.raw_payload ?? {}) });
    } else {
      setDraftPayload({});
    }
  }, [event]);

  if (!event) return null;

  const before = event.raw_payload ?? {};
  const after = event.cleaned_payload ?? null;
  const allKeys = Array.from(
    new Set([...Object.keys(before), ...(after ? Object.keys(after) : [])])
  );
  const mismatchedSet = new Set(
    (event.mismatched_fields ?? []).map((m) => m.field)
  );

  const canHumanResolve = Boolean(
    event.status === "NEEDS_REVIEW" &&
      event.can_resolve !== false &&
      typeof event.id === "number" &&
      onResolve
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

  const handleFieldChange = (key: string, nextStr: string) => {
    const orig = (after ?? before)[key];
    setDraftPayload((prev) => ({
      ...prev,
      [key]:
        typeof orig === "number" && nextStr.trim() !== "" && !Number.isNaN(Number(nextStr))
          ? Number(nextStr)
          : nextStr,
    }));
  };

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
          {event.record_ref && (
            <span>
              Slot Ref:{" "}
              <strong
                className={`font-mono ${
                  isDark ? "text-sky-300" : "text-sky-700"
                }`}
              >
                {event.record_ref}
              </strong>
            </span>
          )}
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

        {/* Human Review Action Panel (only for active NEEDS_REVIEW events) */}
        {canHumanResolve && (
          <div
            className={`border-b px-5 py-4 ${
              isDark
                ? "border-amber-500/30 bg-amber-950/20"
                : "border-amber-200 bg-amber-50/70"
            }`}
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h3
                  className={`text-xs font-semibold uppercase tracking-wider ${
                    isDark ? "text-amber-300" : "text-amber-900"
                  }`}
                >
                  Human Review Required — Fix &amp; Resume or Cancel
                </h3>
                <p
                  className={`mt-0.5 text-xs ${
                    isDark ? "text-amber-200/80" : "text-amber-800"
                  }`}
                >
                  Other leads keep running non-stop. Confirm the right value to
                  resume this exact slot, or cancel it.
                </p>
              </div>
            </div>

            <div className="mt-3 grid grid-cols-1 gap-2.5 sm:grid-cols-2">
              {Object.keys(draftPayload).map((key) => {
                const rawVal = before[key];
                const currentVal = draftPayload[key];
                const dateOpts = getAmbiguousDateOptions(rawVal);
                const isAmbiguousField = (event.ambiguity_flags ?? []).some((f) =>
                  f.includes(key)
                );

                return (
                  <div
                    key={`edit-${key}`}
                    className={`rounded-lg border p-2.5 ${
                      isAmbiguousField
                        ? isDark
                          ? "border-amber-500/50 bg-slate-900/90"
                          : "border-amber-300 bg-white"
                        : isDark
                        ? "border-slate-800 bg-slate-900/60"
                        : "border-slate-200 bg-white"
                    }`}
                  >
                    <label
                      className={`block font-mono text-[11px] font-medium ${
                        isAmbiguousField
                          ? isDark
                            ? "text-amber-300"
                            : "text-amber-800"
                          : isDark
                          ? "text-slate-400"
                          : "text-slate-600"
                      }`}
                    >
                      {key}
                      {isAmbiguousField ? " (needs confirmation)" : ""}
                    </label>
                    <input
                      type="text"
                      value={currentVal === null || currentVal === undefined ? "" : String(currentVal)}
                      onChange={(e) => handleFieldChange(key, e.target.value)}
                      className={`mt-1 w-full rounded-md border px-2 py-1 font-mono text-xs outline-none ${
                        isDark
                          ? "border-slate-700 bg-slate-950 text-slate-100 focus:border-sky-500"
                          : "border-slate-200 bg-slate-50 text-slate-900 focus:border-sky-500"
                      }`}
                    />
                    {dateOpts.length > 0 && (
                      <div className="mt-1.5 flex flex-wrap gap-1.5">
                        {dateOpts.map((opt) => (
                          <button
                            key={opt.iso}
                            type="button"
                            onClick={() => handleFieldChange(key, opt.iso)}
                            className={`cursor-pointer rounded border px-2 py-0.5 text-[11px] font-medium transition ${
                              String(currentVal) === opt.iso
                                ? "border-emerald-600 bg-emerald-600 text-white"
                                : isDark
                                ? "border-amber-500/40 bg-amber-500/15 text-amber-200 hover:bg-amber-500/25"
                                : "border-amber-300 bg-amber-50 text-amber-900 hover:bg-amber-100"
                            }`}
                          >
                            {opt.label}
                          </button>
                        ))}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>

            <div className="mt-3.5 flex flex-wrap items-center gap-2.5">
              <button
                type="button"
                disabled={resolving}
                onClick={() => onResolve!(event.id!, "approve", draftPayload)}
                className="cursor-pointer rounded-lg border border-emerald-600 bg-emerald-600 px-4 py-1.5 text-xs font-semibold text-white shadow-sm transition hover:bg-emerald-500 disabled:opacity-50"
              >
                {resolving ? "Processing..." : "Approve & Resume"}
              </button>
              <button
                type="button"
                disabled={resolving}
                onClick={() => onResolve!(event.id!, "reject")}
                className={`cursor-pointer rounded-lg border px-4 py-1.5 text-xs font-semibold transition disabled:opacity-50 ${
                  isDark
                    ? "border-rose-500/50 bg-rose-500/15 text-rose-300 hover:bg-rose-500/25"
                    : "border-rose-300 bg-white text-rose-700 hover:bg-rose-50"
                }`}
              >
                Cancel / Reject
              </button>
            </div>
          </div>
        )}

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
          {event.forward_detail && (
            <div
              className={`rounded-lg border p-3 ${
                isDark
                  ? "border-slate-700 bg-slate-900/70 text-slate-300"
                  : "border-slate-200 bg-slate-50 text-slate-700"
              }`}
            >
              <span className="font-semibold">Routing Status:</span>{" "}
              {event.forward_detail}
            </div>
          )}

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