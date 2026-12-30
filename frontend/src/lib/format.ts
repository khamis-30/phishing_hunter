import type { CaseStatus, Json, TimelineEvent } from "./types";

export const defang = (name: string) => name.replaceAll(".", "[.]");

export const plural = (n: number, one: string, many = `${one}s`) =>
  `${n.toLocaleString("en")} ${n === 1 ? one : many}`;

export function date(value: string | null | undefined) {
  if (!value) return "Unknown";
  const d = new Date(value);
  return Number.isNaN(d.getTime())
    ? "Unknown"
    : d.toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric" });
}
export function dateTime(value: string | null | undefined) {
  if (!value) return "Unknown";
  const d = new Date(value);
  return Number.isNaN(d.getTime())
    ? "Unknown"
    : d.toLocaleString("en-GB", {
        day: "numeric",
        month: "short",
        year: "numeric",
        hour: "2-digit",
        minute: "2-digit",
      });
}
export function ago(value: string | null | undefined, now = Date.now()) {
  if (!value) return "Unknown";
  const seconds = (now - new Date(value).getTime()) / 1000;
  if (seconds < -60) return `in ${span(-seconds)}`;
  if (seconds < 60) return "just now";
  return `${span(seconds)} ago`;
}
export function span(seconds: number) {
  if (seconds < 60) return plural(Math.max(1, Math.round(seconds)), "second");
  if (seconds < 3600) return plural(Math.round(seconds / 60), "minute");
  if (seconds < 86400 * 2) return plural(Math.round(seconds / 3600), "hour");
  if (seconds < 86400 * 60) return plural(Math.round(seconds / 86400), "day");
  if (seconds < 86400 * 730) return plural(Math.round(seconds / 2629800), "month");
  return plural(Math.floor(seconds / 31557600), "year");
}

export const CASE_LABELS: Record<CaseStatus, string> = {
  new: "New",
  investigating: "Investigating",
  monitoring: "Monitoring",
  confirmed: "Confirmed threat",
  dismissed: "Dismissed",
  resolved: "Resolved",
};
export const SOURCE_LABELS: Record<string, string> = {
  generated: "Generated name",
  "certificate log": "Certificate log",
  "earlier scan": "Earlier scan",
};
export const DNS_LABELS: Record<string, string> = {
  resolves: "Resolves",
  "no-address": "Mail only",
  inactive: "Not resolving",
};
export const sentence = (text: string) => text.charAt(0).toUpperCase() + text.slice(1);

const get = (j: Json, key: string) => (j ? j[key] : undefined);
const list = (v: unknown) => (Array.isArray(v) && v.length ? v.join(", ") : "none");

/** One plain sentence for a timeline entry or a scan difference. */
export function describe(e: Pick<TimelineEvent, "kind" | "before" | "after">): string {
  const { before, after } = e;
  switch (e.kind) {
    case "new":
      return `First seen, scoring ${get(after, "score")}`;
    case "reactivated":
      return "Active again after being offline";
    case "inactive":
      return "Stopped resolving";
    case "score": {
      const up = Number(get(after, "score")) > Number(get(before, "score"));
      return `Risk score ${up ? "rose" : "fell"} from ${get(before, "score")} to ${get(after, "score")}`;
    }
    case "dns":
      return Object.keys(after ?? {})
        .map((k) => `${k} records changed from ${list(get(before, k))} to ${list(get(after, k))}`)
        .join(". ");
    case "certificate":
      return `New certificate from ${get(after, "issuer") || "an unknown issuer"}`;
    case "website": {
      if (!before) return `A page appeared: “${get(after, "title") || "untitled"}”`;
      if (!after) return "The page went offline";
      const parts = [];
      if (get(before, "title") !== get(after, "title"))
        parts.push(`title changed to “${get(after, "title") || "none"}”`);
      if (get(before, "asks_for_password") !== get(after, "asks_for_password"))
        parts.push(
          get(after, "asks_for_password") ? "now asks for a password" : "no longer asks for a password",
        );
      if (get(before, "final_url") !== get(after, "final_url"))
        parts.push(`now ends at ${defang(String(get(after, "final_url")))}`);
      if (get(before, "parked") !== get(after, "parked"))
        parts.push(get(after, "parked") ? "now looks parked" : "no longer parked");
      return `Website: ${parts.join(", ") || "content changed"}`;
    }
    case "registration":
      return "Registration date changed, so the name was registered again";
    case "status":
      return `Status set to ${CASE_LABELS[get(after, "status") as CaseStatus]?.toLowerCase()}${
        get(after, "reason") ? ` (${get(after, "reason")})` : ""
      }`;
    case "reopened":
      return "Reopened because the risk level rose";
    case "assignee":
      return get(after, "name") ? `Assigned to ${get(after, "name")}` : "Unassigned";
    case "note":
      return "Added a note";
    default:
      return sentence(e.kind);
  }
}

export interface NamePart {
  text: string;
  changed: boolean;
  /** Letters of the real name that are missing at this point. */
  missing?: string;
}

/** Marks where a lookalike differs from the real name (longest common subsequence). */
export function diffName(name: string, official: string): NamePart[] {
  const a = [...name];
  const b = [...official];
  const table = Array.from({ length: a.length + 1 }, () => new Array<number>(b.length + 1).fill(0));
  for (let i = a.length - 1; i >= 0; i--)
    for (let j = b.length - 1; j >= 0; j--)
      table[i]![j] =
        a[i] === b[j] ? table[i + 1]![j + 1]! + 1 : Math.max(table[i + 1]![j]!, table[i]![j + 1]!);
  const out: NamePart[] = [];
  const push = (ch: string, changed: boolean) => {
    // A letter that was replaced is one difference, not a missing letter and an added one.
    if (changed && out.at(-1)?.missing) out.pop();
    const last = out.at(-1);
    if (last && !last.missing && last.changed === changed) last.text += ch;
    else out.push({ text: ch, changed });
  };
  let i = 0;
  let j = 0;
  while (i < a.length || j < b.length) {
    if (i < a.length && j < b.length && a[i] === b[j]) {
      push(a[i]!, false);
      i++;
      j++;
    } else if (j < b.length && (i >= a.length || table[i]![j + 1]! >= table[i + 1]![j]!)) {
      const last = out.at(-1);
      if (last?.missing) last.missing += b[j];
      else if (!last?.changed) out.push({ text: "", changed: true, missing: b[j] });
      j++;
    } else {
      push(a[i]!, true);
      i++;
    }
  }
  return out;
}
