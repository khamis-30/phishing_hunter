import { readFileSync } from "node:fs";
import { expect, test } from "@playwright/test";

test("a new analyst explores the demo, works a case and exports a report", async ({ page }) => {
  const problems: string[] = [];
  page.on("pageerror", (e) => problems.push(String(e)));

  await page.goto("/");
  await page.getByRole("link", { name: "Create an account" }).click();
  await page.getByLabel("Your name").fill("Ana Ortiz");
  await page.getByLabel("Email").fill(`ana${Date.now()}@corp.com`);
  await page.getByLabel("Password").fill("correct horse battery");
  await page.getByLabel("Organization").fill("Corp Security");
  await page.getByRole("button", { name: "Create account" }).click();
  await expect(page.getByText("Start by adding a brand")).toBeVisible();

  // The first scans run by themselves, in the background worker.
  await page.getByRole("button", { name: "Look around with demo data" }).click();
  await expect(page.getByRole("note")).toContainText("Demonstration data");
  await expect(page.getByRole("link", { name: "northbank-login.example" }).first()).toBeVisible({
    timeout: 30_000,
  });

  // A second scan sees that time has moved on.
  await page.getByRole("link", { name: "Brands", exact: true }).click();
  await page.getByRole("button", { name: "Scan Northbank now" }).click();
  await expect(page.getByText("Domains this scan found")).toBeVisible({ timeout: 30_000 });
  await page.getByRole("link", { name: "Compare with previous" }).click();
  await expect(page.getByRole("cell", { name: "Newly discovered" })).toBeVisible();
  await expect(page.getByRole("cell", { name: "No longer active" })).toBeVisible();

  // Investigate the site that turned from parked to a clone.
  await page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: "Threats" }).click();
  await page.getByLabel("Search domains").fill("northbank-online");
  await expect(page.getByText("1 to 1 of 1")).toBeVisible();
  await page.getByRole("link", { name: "northbank-online.example" }).click();
  await expect(page.getByRole("heading", { name: "Why this score" })).toBeVisible();
  await expect(page.getByText("Risk score rose from 20 to 100")).toBeVisible();
  await page.getByLabel("Status").selectOption("investigating");
  await expect(page.getByText("Status set to investigating")).toBeVisible();
  await page.getByLabel("Add a note").fill("Reported to the registrar.");
  await page.getByRole("button", { name: "Save note" }).click();
  await expect(page.getByText("Reported to the registrar.", { exact: true })).toBeVisible();

  await page.getByRole("link", { name: "Scans", exact: true }).click();
  await page.getByRole("link", { name: "Northbank" }).first().click();
  const download = page.waitForEvent("download");
  await page.getByRole("link", { name: "PDF" }).click();
  expect(
    readFileSync(await (await download).path())
      .subarray(0, 4)
      .toString(),
  ).toBe("%PDF");

  // The real organization is still empty: demo data never reaches it.
  await page.getByRole("button", { name: /Demo workspace/ }).click();
  await page.getByRole("menuitem", { name: "Corp Security" }).click();
  await expect(page.getByText("Start by adding a brand")).toBeVisible();

  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page.getByRole("heading", { name: "Sign in" })).toBeVisible();
  expect(problems).toEqual([]);
});
