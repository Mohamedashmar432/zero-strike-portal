import { describe, expect, it } from "vitest";
import { periodBounds, thisMonth, todayDay } from "./scan-history-period";

describe("periodBounds", () => {
  it("month 2026-02 spans Feb 1 to Mar 1 local", () => {
    expect(periodBounds("month", { month: "2026-02" })).toEqual({
      since: new Date(2026, 1, 1).toISOString(),
      until: new Date(2026, 2, 1).toISOString(),
    });
  });
  it("December rolls into January next year", () => {
    expect(periodBounds("month", { month: "2026-12" }).until).toBe(new Date(2027, 0, 1).toISOString());
  });
  it("day ends at the next local midnight", () => {
    expect(periodBounds("day", { day: "2026-03-29" })).toEqual({
      since: new Date(2026, 2, 29).toISOString(),
      until: new Date(2026, 2, 30).toISOString(),
    });
  });
  it("range includes the whole to-day and tolerates one open end", () => {
    expect(periodBounds("range", { from: "2026-05-01", to: "2026-05-02" })).toEqual({
      since: new Date(2026, 4, 1).toISOString(),
      until: new Date(2026, 4, 3).toISOString(),
    });
    expect(periodBounds("range", { from: "2026-05-01" }).until).toBeUndefined();
  });
  it("all and malformed month give no bounds", () => {
    expect(periodBounds("all", {})).toEqual({});
    expect(periodBounds("month", { month: "26-2" })).toEqual({});
  });
  it("today helpers format", () => {
    const d = new Date(2026, 10, 5);
    expect(todayDay(d)).toBe("2026-11-05");
    expect(thisMonth(d)).toBe("2026-11");
  });
});
