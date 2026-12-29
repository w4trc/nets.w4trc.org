// src/dates.ts
//
// Net dates are plain YYYY-MM-DD days on the club's calendar. Workers run on UTC, where the
// Sunday 8:30 PM net is already Monday, so "today" always comes from here.

const CLUB_TIME_ZONE = "America/New_York";

/** True for a real calendar day written YYYY-MM-DD (not 2026-02-31 or 2026-99-99). */
export function isNetDate(v: unknown): v is string {
  if (typeof v !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(v)) return false;
  const t = Date.parse(`${v}T00:00:00Z`);
  return Number.isFinite(t) && new Date(t).toISOString().slice(0, 10) === v;
}

/** The day it is in Kingsport right now, as YYYY-MM-DD. */
export function clubToday(now = new Date()): string {
  // en-CA writes dates as YYYY-MM-DD
  return new Intl.DateTimeFormat("en-CA", { timeZone: CLUB_TIME_ZONE, year: "numeric", month: "2-digit", day: "2-digit" }).format(now);
}

/** An ISO day some number of days before (negative) or after another. */
export function addDays(isoDate: string, days: number): string {
  return new Date(Date.parse(`${isoDate}T00:00:00Z`) + days * 24 * 3600 * 1000).toISOString().slice(0, 10);
}
