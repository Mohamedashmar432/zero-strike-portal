import { describe, expect, test } from "vitest";
import {
  EMPTY_EXTENSION,
  FALLBACK_WINDOWS,
  extensionBlockReason,
  extensionPayload,
  parseExtensionDays,
  requestHeadroom,
  selectionHeadroom,
  windowDaysFor,
} from "./risk-eta-field";

describe("windowDaysFor (due date from severity)", () => {
  test("uses the window of the severity, info and unknown count as low", () => {
    expect(windowDaysFor("critical", FALLBACK_WINDOWS, 180)).toBe(15);
    expect(windowDaysFor("HIGH", FALLBACK_WINDOWS, 180)).toBe(30);
    expect(windowDaysFor("medium", FALLBACK_WINDOWS, 180)).toBe(90);
    expect(windowDaysFor("low", FALLBACK_WINDOWS, 180)).toBe(180);
    expect(windowDaysFor("info", FALLBACK_WINDOWS, 180)).toBe(180);
    expect(windowDaysFor(null, FALLBACK_WINDOWS, 180)).toBe(180);
  });

  test("never exceeds the workspace maximum", () => {
    expect(windowDaysFor("low", FALLBACK_WINDOWS, 90)).toBe(90);
    expect(windowDaysFor("critical", FALLBACK_WINDOWS, 10)).toBe(10);
  });
});

describe("extension draft", () => {
  const why = "The vendor patch ships next sprint and the gateway rule blocks the path until then.";

  test("sends both fields or neither", () => {
    expect(extensionPayload(EMPTY_EXTENSION, 180)).toEqual({});
    expect(extensionPayload({ open: true, days: "", justification: why }, 180)).toEqual({});
    expect(extensionPayload({ open: true, days: "20", justification: why }, 180)).toEqual({
      extension_days: 20,
      extension_justification: why,
    });
  });

  test("never carries a client-chosen duration (risk_expiry_days)", () => {
    const body = extensionPayload({ open: true, days: "20", justification: why }, 180);
    expect(body).not.toHaveProperty("risk_expiry_days");
  });

  test("blocks submit only while the section is open and incomplete", () => {
    expect(extensionBlockReason(EMPTY_EXTENSION, 180)).toBeNull();
    expect(extensionBlockReason({ open: true, days: "0", justification: why }, 180)).toMatch(/1 to 180/);
    expect(extensionBlockReason({ open: true, days: "181", justification: why }, 180)).toMatch(/1 to 180/);
    expect(extensionBlockReason({ open: true, days: "5", justification: "too short" }, 180)).not.toBeNull();
    expect(extensionBlockReason({ open: true, days: "5", justification: why }, 180)).toBeNull();
  });

  test("parseExtensionDays accepts whole days in range only", () => {
    expect(parseExtensionDays("7", 90)).toBe(7);
    expect(parseExtensionDays("7.5", 90)).toBeNull();
    expect(parseExtensionDays("", 90)).toBeNull();
    expect(parseExtensionDays("91", 90)).toBeNull();
  });
});

describe("selectionHeadroom (bulk: strictest severity wins)", () => {
  test("a Low finding at the cap leaves no room for the whole selection", () => {
    expect(selectionHeadroom(["low"], FALLBACK_WINDOWS, 90)).toBe(0);
    expect(selectionHeadroom(["critical", "low"], FALLBACK_WINDOWS, 90)).toBe(0);
    expect(selectionHeadroom(["critical", "high"], FALLBACK_WINDOWS, 90)).toBe(60);
    expect(selectionHeadroom([], FALLBACK_WINDOWS, 180)).toBe(165);
  });
});

describe("requestHeadroom (room under the workspace cap)", () => {
  test("is the cap minus the severity window, never negative", () => {
    expect(requestHeadroom("low", FALLBACK_WINDOWS, 180)).toBe(0);
    expect(requestHeadroom("high", FALLBACK_WINDOWS, 180)).toBe(150);
    expect(requestHeadroom("critical", FALLBACK_WINDOWS, 180)).toBe(165);
    expect(requestHeadroom("low", FALLBACK_WINDOWS, 90)).toBe(0);
  });

  test("the block reason names the headroom and the justification progress", () => {
    const why = "The vendor patch ships next sprint and the gateway rule blocks the path until then.";
    expect(extensionBlockReason({ open: true, days: "151", justification: why }, 150)).toMatch(/1 to 150/);
    expect(extensionBlockReason({ open: true, days: "5", justification: "too short" }, 150)).toMatch(/of 40 characters/);
    expect(extensionBlockReason({ open: true, days: "5", justification: why }, 150)).toBeNull();
  });
});
