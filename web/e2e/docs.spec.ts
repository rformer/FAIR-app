import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "@playwright/test";
import { existsSync, readdirSync } from "node:fs";
import { join, relative, resolve } from "node:path";
import { pathToFileURL } from "node:url";

// F-014 T-31 (AC-53; design §3.15): axe (WCAG 2.1 AA) over every page of
// the offline documentation site, in the light and the dark colour scheme,
// opened from files as a reader of the air-gap package opens it.
// scripts/ui-e2e.sh builds the site (releasegen docs) into web/.docs-site;
// FAIR_DOCS_SITE names another directory.

const site = resolve(process.env.FAIR_DOCS_SITE ?? ".docs-site");

function pages(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const p = join(dir, e.name);
    if (e.isDirectory()) return pages(p);
    return e.name.endsWith(".html") ? [p] : [];
  });
}

test("the documentation site meets WCAG 2.1 AA on every page (AC-53)", async ({ page }) => {
  test.setTimeout(600_000);
  expect(existsSync(join(site, "index.html")), `no documentation site in ${site} (releasegen docs -out ${site})`).toBe(true);
  const all = pages(site);
  expect(all.length).toBeGreaterThan(20);
  const failures: string[] = [];
  page.on("request", (r) => {
    if (!r.url().startsWith("file:")) failures.push(`${r.url()}: a request outside the site`);
  });
  for (const scheme of ["light", "dark"] as const) {
    await page.emulateMedia({ colorScheme: scheme });
    for (const file of all) {
      await page.goto(pathToFileURL(file).href);
      await expect(page.locator("main#main h1")).toHaveCount(1);
      const axe = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"]).analyze();
      for (const v of axe.violations) failures.push(`${relative(site, file)} (${scheme}): ${v.id}: ${v.nodes.length} nodes`);
    }
  }
  // The skip link is the first stop and moves focus to the content.
  await page.goto(pathToFileURL(join(site, "install", "installing.html")).href);
  await page.keyboard.press("Tab");
  await expect(page.getByRole("link", { name: "Skip to content" })).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(page.locator("main#main")).toBeFocused();
  expect(failures).toEqual([]);
});
