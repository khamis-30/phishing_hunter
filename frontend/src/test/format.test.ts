import { describe as group, expect, it } from "vitest";
import { ago, date, defang, describe, diffName } from "@/lib/format";

const marked = (name: string, official: string) =>
  diffName(name, official)
    .map((p) => (p.missing ? `{${p.missing}}` : p.changed ? `[${p.text}]` : p.text))
    .join("");

group("diffName", () => {
  it.each([
    ["n0rthbank.com", "n[0]rthbank.com"],
    ["northbank-login.com", "northbank[-login].com"],
    ["nortbank.com", "nort{h}bank.com"],
    ["northbank.com", "northbank.com"],
    ["northbаnk.com", "northb[а]nk.com"],
  ])("%s", (name, expected) => expect(marked(name, "northbank.com")).toBe(expected));
  it("never loses a character", () => {
    for (const name of ["zzz.top", "bankofthenorth.com", ""])
      expect(
        diffName(name, "northbank.com")
          .map((p) => p.text)
          .join(""),
      ).toBe(name);
  });
});

it("formats dates and gaps", () => {
  expect(date(null)).toBe("Unknown");
  expect(date("nonsense")).toBe("Unknown");
  const now = Date.parse("2026-06-10T12:00:00Z");
  expect(ago("2026-06-10T11:59:30Z", now)).toBe("just now");
  expect(ago("2026-06-10T11:00:00Z", now)).toBe("60 minutes ago".replace("60 minutes", "1 hour"));
  expect(ago("2026-06-05T12:00:00Z", now)).toBe("5 days ago");
  expect(ago("2026-06-10T15:00:00Z", now)).toBe("in 3 hours");
  expect(defang("a.b.com")).toBe("a[.]b[.]com");
});

it("describes changes in plain words", () => {
  expect(describe({ kind: "score", before: { score: 30 }, after: { score: 85 } })).toBe(
    "Risk score rose from 30 to 85",
  );
  expect(describe({ kind: "dns", before: { A: ["1.1.1.1"] }, after: { A: [] } })).toBe(
    "A records changed from 1.1.1.1 to none",
  );
  expect(describe({ kind: "website", before: null, after: { title: "Hi" } })).toContain("A page appeared");
});
