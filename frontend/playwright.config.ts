import { defineConfig } from "@playwright/test";

/** Runs against a started stack: docker compose up. Set E2E_URL if it is not on port 8080. */
export default defineConfig({
  testDir: "e2e",
  timeout: 60_000,
  workers: 1,
  use: {
    baseURL: process.env.E2E_URL ?? "http://localhost:8080",
    trace: "retain-on-failure",
    viewport: { width: 1440, height: 900 },
  },
});
