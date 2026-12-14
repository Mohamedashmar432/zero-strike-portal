import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, test } from "vitest";
import type { RiskExtension } from "@/lib/api/vulnerabilities";
import {
  REVIEW_STATUSES,
  extensionHistoryLine,
  extensionPendingLine,
  reviewHeadline,
} from "./review-labels";

const BANNED = /\bETA\b|Ignore in CI|Ignored (in CI )?until|ignores this finding|No expiry/;

const ext = (over: Partial<RiskExtension>): RiskExtension => ({
  id: "e1",
  requested_days: 20,
  justification: "x",
  requested_by_user_id: "u1",
  requested_at: "2027-01-01T00:00:00Z",
  status: "pending",
  granted_days: null,
  decided_by_user_id: null,
  decided_at: null,
  decision_comment: null,
  ...over,
});

describe("review copy", () => {
  test("no status headline uses the old ETA / ignore wording", () => {
    for (const status of REVIEW_STATUSES) {
      for (const exempt of [true, false]) {
        expect(reviewHeadline({ status, exempt, expires_at: "2027-03-01T00:00:00Z" })).not.toMatch(BANNED);
      }
    }
  });

  test("pending extension and history lines", () => {
    const line = extensionPendingLine({
      exempt: true,
      expires_at: "2027-03-01T00:00:00Z",
      requested_expires_at: null,
      extension: ext({}),
    });
    expect(line).toMatch(/^Extra time requested: 20 days, waiting for a portal admin\./);
    expect(line).not.toMatch(BANNED);
    expect(
      extensionPendingLine({ exempt: true, expires_at: null, requested_expires_at: null, extension: ext({ status: "approved" }) })
    ).toBeNull();
    expect(extensionHistoryLine(ext({ status: "approved", granted_days: 10 }))).toMatch(/^Extended by 10 of 20 days/);
  });

  test("user-facing source of the risk surfaces has no ETA / ignore wording", () => {
    // Strip comments first: they may still name the wire fields or the old term.
    const files = [
      "components/vulnerabilities/risk-eta-field.tsx",
      "components/vulnerabilities/review-panel.tsx",
      "components/vulnerabilities/review-decision-dialog.tsx",
      "components/vulnerabilities/risk-accepted-panel.tsx",
      "components/vulnerabilities/extension-request-dialog.tsx",
      "components/vulnerabilities/bulk-extend-dialog.tsx",
      "app/(dashboard)/admin/finding-reviews/page.tsx",
      "app/(dashboard)/settings/general/page.tsx",
      "lib/review-labels.ts",
    ];
    for (const f of files) {
      const src = readFileSync(join(process.cwd(), f), "utf8")
        .replace(/\/\*[\s\S]*?\*\//g, "")
        .replace(/^\s*\/\/.*$/gm, "");
      expect({ f, hit: src.match(BANNED)?.[0] ?? null }).toEqual({ f, hit: null });
    }
  });
});
