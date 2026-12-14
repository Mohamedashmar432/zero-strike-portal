"use client";

import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { queryKeys } from "@/lib/api/query-keys";
import {
  getWorkspaceSettings,
  type RiskAcceptanceWindows,
} from "@/lib/api/workspace-settings";
import { MIN_RISK_COMMENT_CHARS, checkRiskComment } from "@/lib/risk-comment";

/** Used until the workspace setting loads (the server defaults); the server's 422 stays the authority. */
export const FALLBACK_WINDOWS: RiskAcceptanceWindows = { critical: 15, high: 30, medium: 90, low: 180 };
const FALLBACK_MAX_DAYS = 180;

export const SEVERITY_WINDOW_LABELS: Record<keyof RiskAcceptanceWindows, string> = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low",
};

export const dayLabel = (days: number) => `${days} ${days === 1 ? "day" : "days"}`;

/**
 * Pure: the remediation window for a severity. Info and unknown severities use the low window, and the
 * result never exceeds the workspace maximum (mirrors workspace_settings_service.risk_window_days).
 */
export function windowDaysFor(
  severity: string | null | undefined,
  windows: RiskAcceptanceWindows,
  maxDays: number
): number {
  const key = (severity ?? "").toLowerCase();
  const days = key === "critical" || key === "high" || key === "medium" ? windows[key] : windows.low;
  return Math.min(days, maxDays);
}

/** Windows by severity and the longest risk acceptance, from GET /workspace-settings (any signed-in user). */
export function useRiskPolicy(): { windows: RiskAcceptanceWindows; maxDays: number } {
  const { data } = useQuery({ queryKey: queryKeys.settings.workspace(), queryFn: getWorkspaceSettings });
  return {
    windows: data?.risk_acceptance_windows ?? FALLBACK_WINDOWS,
    maxDays: data?.risk_acceptance_max_days ?? FALLBACK_MAX_DAYS,
  };
}

/**
 * Pure: the most extra days a requester may ask for at request time. The end date is `now + window`, so the room
 * under the workspace cap is `maxDays - window` (never negative). The server holds the real check.
 */
export function requestHeadroom(
  severity: string | null | undefined,
  windows: RiskAcceptanceWindows,
  maxDays: number
): number {
  return Math.max(0, maxDays - windowDaysFor(severity, windows, maxDays));
}

/** Bulk form cap: the largest room any severity can have (the server refuses per row). */
export function bulkHeadroom(windows: RiskAcceptanceWindows, maxDays: number): number {
  return Math.max(0, maxDays - Math.min(windows.critical, windows.high, windows.medium, windows.low, maxDays));
}

/**
 * Pure: the room for a selection of findings, the most restrictive (smallest) of their severities. An empty
 * selection falls back to the largest room any severity can have.
 */
export function selectionHeadroom(
  severities: (string | null | undefined)[],
  windows: RiskAcceptanceWindows,
  maxDays: number
): number {
  if (severities.length === 0) return bulkHeadroom(windows, maxDays);
  return Math.min(...severities.map((s) => requestHeadroom(s, windows, maxDays)));
}

/** Headroom for a bulk selection, from the severities of the selected findings. */
export function useSelectionHeadroom(severities: (string | null | undefined)[]): number {
  const { windows, maxDays } = useRiskPolicy();
  return selectionHeadroom(severities, windows, maxDays);
}

/**
 * The headroom for the "Request more time" part of a request: one severity, or (severity omitted) a bulk
 * selection. Pass `null` for a single finding whose severity is unknown.
 */
export function useExtensionHeadroom(severity?: string | null): number {
  const { windows, maxDays } = useRiskPolicy();
  return severity === undefined ? bulkHeadroom(windows, maxDays) : requestHeadroom(severity, windows, maxDays);
}

/** The optional "Request more time" part of an accepted-risk request. Owned by the parent dialog. */
export type ExtensionDraft = { open: boolean; days: string; justification: string };
export const EMPTY_EXTENSION: ExtensionDraft = { open: false, days: "", justification: "" };

/** Pure: whole extra days within 1..max (max = the headroom), or null. */
export function parseExtensionDays(days: string, maxDays: number): number | null {
  const n = Number(days);
  return days.trim() !== "" && Number.isInteger(n) && n >= 1 && n <= maxDays ? n : null;
}

/** Why the extension part blocks submit, or null (also null while the section is closed or unavailable). */
export function extensionBlockReason(draft: ExtensionDraft, headroom: number): string | null {
  if (!draft.open || headroom < 1) return null;
  if (parseExtensionDays(draft.days, headroom) === null) return `Extra days: 1 to ${headroom}.`;
  const check = checkRiskComment(draft.justification);
  if (check.ok) return null;
  return draft.justification.trim() === ""
    ? "Justification is required."
    : `Justification: ${check.chars} of ${MIN_RISK_COMMENT_CHARS} characters.`;
}

/** True once the user has typed into the open extension section (so a reason is shown, not nagged on open). */
export function extensionTouched(draft: ExtensionDraft): boolean {
  return draft.open && (draft.days.trim() !== "" || draft.justification.trim() !== "");
}

/** The two wire fields, sent together or not at all. */
export function extensionPayload(
  draft: ExtensionDraft,
  headroom: number
): { extension_days: number; extension_justification: string } | Record<string, never> {
  const days = parseExtensionDays(draft.days, headroom);
  if (!draft.open || days === null) return {};
  return { extension_days: days, extension_justification: draft.justification.trim() };
}

/**
 * "Remediation due date": read-only. The date is fixed by the finding's severity and the workspace window, so
 * the requester no longer picks a duration. A checkbox reveals "Request more time" (extra days and why).
 * Pass `severity` for one finding; omit it (bulk) to list every window.
 */
export function RiskDueDateField({
  severity,
  draft,
  onDraft,
  idPrefix = "risk-due",
  headroom: headroomProp,
}: {
  severity?: string | null;
  /** Bulk only: the room for the selection (overrides the all-severity fallback). */
  headroom?: number;
  draft: ExtensionDraft;
  onDraft: (d: ExtensionDraft) => void;
  idPrefix?: string;
}) {
  const { windows, maxDays } = useRiskPolicy();
  const [mountedAt] = useState(() => Date.now());
  const single = severity !== undefined;
  const days = single ? windowDaysFor(severity, windows, maxDays) : null;
  const due = days ? new Date(mountedAt + days * 86_400_000).toLocaleDateString() : null;
  const sevLabel = (() => {
    const k = (severity ?? "").toLowerCase();
    return k === "critical" || k === "high" || k === "medium" ? SEVERITY_WINDOW_LABELS[k] : "Low";
  })();
  const ownHeadroom = useExtensionHeadroom(severity);
  const headroom = headroomProp ?? ownHeadroom;
  const justification = checkRiskComment(draft.justification);

  return (
    <div className="space-y-3">
      <div className="space-y-1">
        <Label>Remediation due date</Label>
        {single ? (
          <p className="text-sm text-foreground">
            {due} <span className="text-muted-foreground">({dayLabel(days!)}, {sevLabel} severity)</span>
          </p>
        ) : (
          <p className="text-sm text-muted-foreground">
            Critical {windows.critical}, High {windows.high}, Medium {windows.medium}, Low {windows.low} days.
          </p>
        )}
      </div>

      {headroom < 1 ? (
        <p className="text-xs text-muted-foreground">
          {single
            ? `No extra time is available: ${sevLabel} findings already use the ${maxDays}-day limit.`
            : `No extra time is available: a selected finding already uses the ${maxDays}-day limit.`}
        </p>
      ) : (
        <>
          <label className="flex items-center gap-2 text-sm text-foreground">
            <input
              type="checkbox"
              checked={draft.open}
              onChange={(e) => onDraft({ ...draft, open: e.target.checked })}
              className="size-4 accent-signal"
            />
            Request more time
          </label>

          {draft.open && (
            <div className="space-y-4 rounded-sm border-l-2 border-border bg-muted/40 px-3 py-3">
              <div className="space-y-1.5">
                <Label htmlFor={`${idPrefix}-days`}>Extra days</Label>
                <Input
                  id={`${idPrefix}-days`}
                  type="number"
                  inputMode="numeric"
                  min={1}
                  max={headroom}
                  step={1}
                  value={draft.days}
                  onChange={(e) => onDraft({ ...draft, days: e.target.value })}
                  aria-invalid={draft.days !== "" && parseExtensionDays(draft.days, headroom) === null}
                  className="w-full sm:w-40 no-spinner"
                />
                <p className="text-xs text-muted-foreground">Up to {headroom} days.</p>
              </div>
              <div className="space-y-1.5">
                <Label htmlFor={`${idPrefix}-why`}>Why more time is needed</Label>
                <Textarea
                  id={`${idPrefix}-why`}
                  value={draft.justification}
                  onChange={(e) => onDraft({ ...draft, justification: e.target.value })}
                  placeholder="What blocks the fix, and when will it land?"
                  className="min-h-20 w-full"
                />
                <p
                  aria-live="polite"
                  className={`font-mono text-[11px] ${justification.ok ? "text-status-success" : "text-muted-foreground"}`}
                >
                  {justification.chars}/{MIN_RISK_COMMENT_CHARS} characters
                </p>
              </div>
            </div>
          )}
        </>
      )}
    </div>
  );
}
