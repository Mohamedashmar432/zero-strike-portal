export type PeriodMode = "all" | "day" | "month" | "range";

// A date-input value (YYYY-MM-DD) as the ISO instant of local midnight, plus `addDays`.
export function localMidnightIso(day: string, addDays = 0) {
  const [y, m, d] = day.split("-").map(Number);
  return new Date(y, m - 1, d + addDays).toISOString();
}

export const MONTH_RE = /^\d{4}-\d{2}$/;

export type PeriodBounds = { since?: string; until?: string };

// since inclusive, until exclusive; local-time boundaries (next local midnight, not +24h, so DST days hold).
export function periodBounds(
  mode: PeriodMode,
  v: { day?: string; month?: string; from?: string; to?: string }
): PeriodBounds {
  if (mode === "day" && v.day) {
    return { since: localMidnightIso(v.day), until: localMidnightIso(v.day, 1) };
  }
  if (mode === "month" && v.month && MONTH_RE.test(v.month)) {
    const [y, m] = v.month.split("-").map(Number);
    return { since: new Date(y, m - 1, 1).toISOString(), until: new Date(y, m, 1).toISOString() };
  }
  if (mode === "range") {
    return {
      since: v.from ? localMidnightIso(v.from) : undefined,
      until: v.to ? localMidnightIso(v.to, 1) : undefined,
    };
  }
  return {};
}

export function todayDay(now = new Date()) {
  return `${now.getFullYear()}-${String(now.getMonth() + 1).padStart(2, "0")}-${String(now.getDate()).padStart(2, "0")}`;
}
export function thisMonth(now = new Date()) {
  return todayDay(now).slice(0, 7);
}
