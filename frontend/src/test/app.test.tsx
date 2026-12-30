import { QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "@/app";
import { client } from "@/lib/api";
import type { Brand, DomainRow, Me, Role, Scan } from "@/lib/types";

const person = (role: Role = "admin", demo = false): Me => {
  const organization = { id: "o1", name: "Corp", is_demo: demo, role };
  return {
    user: { id: "u1", email: "ana@corp.com", name: "Ana" },
    organization,
    organizations: [organization],
    csrf_token: "csrf-1",
  };
};
const brand = (extra: Partial<Brand> = {}): Brand => ({
  id: "b1",
  name: "Paywell",
  primary_domain: "paywell.com",
  description: "",
  keywords: [],
  domains: [],
  monitoring: false,
  interval_hours: 24,
  use_ct: true,
  fetch_pages: true,
  techniques: null,
  tlds: null,
  next_scan_at: null,
  created_at: "2026-01-01T00:00:00Z",
  stats: { high: 1, medium: 0, low: 2, open_cases: 1, active_scan: null, last_scan: null },
  ...extra,
});
const row = (extra: Partial<DomainRow> = {}): DomainRow => ({
  id: "d1",
  domain: "paywe11.com",
  unicode: "paywe11.com",
  brand: { id: "b1", name: "Paywell" },
  official_domain: "paywell.com",
  score: 85,
  level: "high",
  confidence: "high",
  technique: "lookalike characters",
  source: "generated",
  registered_at: "2026-01-01T00:00:00Z",
  certificate_at: null,
  active: true,
  dns_status: "resolves",
  first_seen: "2026-01-02T00:00:00Z",
  last_seen: "2026-01-02T00:00:00Z",
  status: "new",
  assignee: null,
  ...extra,
});
const scan: Scan = {
  id: "s1",
  brand: { id: "b1", name: "Paywell", primary_domain: "paywell.com" },
  status: "running",
  trigger: "manual",
  requested_by: "Ana",
  retry_of: null,
  options: {},
  stage: "dns",
  stages: [
    {
      key: "generation",
      label: "Domain generation",
      done: 1,
      total: 1,
      started_at: "2026-01-01T00:00:00Z",
      finished_at: "2026-01-01T00:00:01Z",
    },
    {
      key: "dns",
      label: "DNS resolution",
      done: 50,
      total: 200,
      started_at: "2026-01-01T00:00:01Z",
      finished_at: null,
    },
    { key: "scoring", label: "Risk scoring", done: 0, total: null, started_at: null, finished_at: null },
    { key: "report", label: "Report generation", done: 0, total: null, started_at: null, finished_at: null },
  ],
  attempts: 1,
  queued_at: "2026-01-01T00:00:00Z",
  started_at: "2026-01-01T00:00:00Z",
  finished_at: null,
  error: "",
  warnings: [],
  sources: [],
  counts: {},
};

type Answer = unknown | ((init: RequestInit) => [number, unknown]);
let server: Record<string, Answer>;
let calls: { key: string; init: RequestInit }[];
beforeEach(() => {
  calls = [];
  server = {
    "GET /auth/me": person(),
    "GET /auth/config": { allow_registration: true },
    "GET /overview": {
      totals: { needs_investigation: 1, active_scans: 0 },
      activity: [],
      techniques: [],
      suspicious: [],
      scans: [],
      events: [],
    },
    "GET /brands": [brand()],
    "GET /members": [],
    "GET /meta": {
      tlds: ["com"],
      scoring: { techniques: { tld: { family: "different ending", description: "x" } } },
    },
  };
  vi.stubGlobal("fetch", async (url: string, init: RequestInit = {}) => {
    const key = `${init.method ?? "GET"} ${url.replace("/api", "").split("?")[0]}`;
    calls.push({ key, init });
    if (!(key in server))
      return new Response(JSON.stringify({ error: { message: `No answer for ${key}` } }), { status: 404 });
    const answer = server[key];
    const [status, body] =
      typeof answer === "function" ? (answer as (i: RequestInit) => [number, unknown])(init) : [200, answer];
    return new Response(status === 204 ? null : JSON.stringify(body), { status });
  });
});
const open = (path: string) => {
  render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={[path]}>
        <App />
      </MemoryRouter>
    </QueryClientProvider>,
  );
  return userEvent.setup();
};
const page = (items: unknown[]) => ({ total: items.length, page: 1, size: 25, items });

describe("signing in", () => {
  it("sends visitors to sign in, shows a refusal, then returns them to where they were going", async () => {
    server["GET /auth/me"] = () => [401, { error: { message: "Please sign in." } }];
    server["POST /auth/login"] = () => [401, { error: { message: "The email or password is not correct." } }];
    server["GET /domains"] = page([row()]);
    const user = open("/threats");
    await user.type(await screen.findByLabelText("Email"), "ana@corp.com");
    await user.type(screen.getByLabelText("Password"), "wrong");
    await user.click(screen.getByRole("button", { name: "Sign in" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("not correct");
    server["POST /auth/login"] = person();
    await user.click(screen.getByRole("button", { name: "Sign in" }));
    expect(await screen.findByRole("heading", { name: "Threats" })).toBeVisible();
  });
});

describe("threats", () => {
  it("lists domains and marks what differs from the real name", async () => {
    server["GET /domains"] = page([row()]);
    open("/threats");
    const link = await screen.findByRole("link", { name: "paywe11.com" });
    expect(link).toHaveAttribute("href", "/threats/d1");
    expect(link.querySelector("mark")).toHaveTextContent("11");
  });

  it("explains a failure and can try again", async () => {
    server["GET /domains"] = () => [422, { error: { message: "That filter is not valid." } }];
    const user = open("/threats");
    expect(await screen.findByRole("alert")).toHaveTextContent("That filter is not valid.");
    server["GET /domains"] = page([row()]);
    await user.click(screen.getByRole("button", { name: "Try again" }));
    expect(await screen.findByRole("link", { name: "paywe11.com" })).toBeVisible();
  });

  it("tells an empty filter apart from no results at all", async () => {
    server["GET /domains"] = page([]);
    const user = open("/threats");
    expect(await screen.findByText("No lookalikes found yet")).toBeVisible();
    await user.selectOptions(screen.getByLabelText("Risk level"), "high");
    expect(await screen.findByText("No domains match these filters")).toBeVisible();
  });
});

describe("brands", () => {
  it("shows the server's problem beside the right field and sends the CSRF token", async () => {
    server["POST /brands"] = () => [
      422,
      { error: { message: "Some fields need attention.", fields: { primary_domain: "not a valid domain" } } },
    ];
    const user = open("/brands?new=1");
    const dialog = await screen.findByRole("dialog");
    await user.type(within(dialog).getByLabelText("Brand name"), "Paywell");
    await user.type(within(dialog).getByLabelText("Main domain"), "nonsense");
    await user.click(within(dialog).getByRole("button", { name: "Add brand" }));
    expect(await within(dialog).findByText("not a valid domain")).toBeVisible();
    expect(within(dialog).getByLabelText("Main domain")).toHaveAttribute("aria-invalid", "true");
    const sent = calls.find((c) => c.key === "POST /brands")!;
    expect((sent.init.headers as Record<string, string>)["X-CSRF-Token"]).toBe("csrf-1");
    expect(JSON.parse(String(sent.init.body)).primary_domain).toBe("nonsense");
  });

  it("asks before removing a brand", async () => {
    server["GET /brands/b1"] = brand();
    server["GET /domains"] = page([]);
    server["GET /scans"] = page([]);
    server["DELETE /brands/b1"] = () => [204, null];
    const user = open("/brands/b1");
    await user.click(await screen.findByRole("button", { name: "Remove" }));
    expect(await screen.findByRole("alertdialog")).toHaveTextContent("cannot be undone");
    expect(calls.some((c) => c.key.startsWith("DELETE"))).toBe(false);
    await user.click(screen.getByRole("button", { name: "Remove brand" }));
    await waitFor(() => expect(calls.some((c) => c.key === "DELETE /brands/b1")).toBe(true));
  });

  it("gives viewers no buttons that change things", async () => {
    server["GET /auth/me"] = person("viewer");
    open("/brands");
    expect(await screen.findByRole("link", { name: "Paywell" })).toBeVisible();
    expect(screen.queryByRole("button", { name: /scan/i })).toBeNull();
    expect(screen.queryByRole("button", { name: /add a brand/i })).toBeNull();
  });
});

describe("scans", () => {
  it("shows progress from finished work", async () => {
    server["GET /scans/s1"] = scan;
    open("/scans/s1");
    expect(await screen.findByText("50 of 200")).toBeVisible();
    // One of four stages is finished and the second is a quarter done.
    expect(screen.getByRole("progressbar", { name: "Scan progress" })).toHaveAttribute("aria-valuenow", "31");
  });

  it("offers a retry when a scan failed", async () => {
    server["GET /scans/s1"] = { ...scan, status: "failed", error: "the scan passed its limit" };
    server["POST /scans/s1/retry"] = () => [
      409,
      { error: { message: "A scan of this brand is already waiting or running." } },
    ];
    const user = open("/scans/s1");
    expect(await screen.findByRole("alert")).toHaveTextContent("The scan passed its limit");
    await user.click(screen.getByRole("button", { name: "Run again" }));
    expect(await screen.findByText(/already waiting or running/)).toBeVisible();
  });
});

it("labels the demo workspace on every page", async () => {
  server["GET /auth/me"] = person("admin", true);
  open("/brands");
  expect(await screen.findByRole("note")).toHaveTextContent("Demonstration data");
});
