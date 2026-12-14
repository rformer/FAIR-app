import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";
import { readFileSync } from "node:fs";

// F-014 T-32 (AC-13, AC-55; design §3.16): the Posture page's Installation,
// Licence, Backups and Preflight sections against the real Posture API and
// the installation db/tests/ui_harness_install_test.go seeds (as fairctl
// install records it). Keyboard only; WCAG 2.1 AA checked with axe.

let problems: string[] = [];
test.beforeEach(({ page }) => {
  problems = [];
  page.on("console", (m) => {
    if (m.type() === "error" && /Content Security Policy/.test(m.text())) problems.push(`CSP violation: ${m.text()}`);
  });
  page.on("pageerror", (e) => problems.push(`script error: ${e.message}`));
});
test.afterEach(() => {
  expect(problems, "CSP violations and script errors").toEqual([]);
});

async function as(page: Page, user: string) {
  await page.goto(`/dev/as/${user}`);
  await page.getByRole("button", { name: "Acknowledge and continue" }).focus();
  await page.keyboard.press("Enter");
  await expect(page.getByRole("heading", { level: 1, name: "Security posture" })).toBeVisible();
}

async function expectAccessible(page: Page, what: string) {
  const results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"]).analyze();
  expect(results.violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.target.join(" ")).join(", ")}`), what).toEqual([]);
}

function section(page: Page, name: string) {
  return page.getByRole("region", { name, exact: true });
}

/** Follows a link of the page's table of contents by keyboard. */
async function goTo(page: Page, name: string) {
  await page.getByRole("navigation", { name: "Posture sections" }).getByRole("link", { name, exact: true }).focus();
  await page.keyboard.press("Enter");
}

test("an auditor reads the installation, licence, backups and preflight by keyboard (AC-13, AC-55), accessibly", async ({ page }) => {
  await as(page, "auditor");

  await goTo(page, "Installation");
  await expect(page).toHaveURL(/#installation$/);
  const inst = section(page, "Installation");
  await expect(inst.getByRole("row", { name: /Installation identifier/ })).toContainText("8f1d2c3b-4a5e-4f60-9a7b-0c1d2e3f4a5b");
  await expect(inst.getByRole("row", { name: /State/ })).toContainText("Open");
  await expect(inst.getByRole("list", { name: "Attested facts" })).toContainText("attestations.node_fips Attested, not verified");
  await expect(inst.getByRole("list", { name: "Attested facts" })).toContainText("nodes run RHEL 9 in FIPS mode");
  await expect(inst.getByRole("row", { name: /^1\.2\.3/ })).toContainText("succeeded");
  const report = inst.getByRole("region", { name: "Install report of 1.2.3" });
  await expect(report).toContainText("Installed by Ops Olga");
  await expect(report).toContainText("pod_hardening on workload/fair-platform/Deployment/iam (high), overridden");
  // The report as text, opened and downloaded by keyboard.
  await report.getByText("The report as text", { exact: true }).focus();
  await page.keyboard.press("Enter");
  await expect(report.getByLabel("Install report of 1.2.3 as text")).toContainText("install report (fair.install-report.v1)");
  await report.getByRole("button", { name: "Download the report as text" }).focus();
  const [download] = await Promise.all([page.waitForEvent("download"), page.keyboard.press("Enter")]);
  expect(download.suggestedFilename()).toBe("fair-install-report-1.2.3.txt");
  expect(readFileSync(await download.path(), "utf8")).toContain("attestation attestations.node_fips: nodes run RHEL 9 in FIPS mode (attested, not verified)");

  await goTo(page, "Licence");
  const lic = section(page, "Licence");
  await expect(lic).toContainText("Valid");
  await expect(lic.getByRole("row", { name: /^Licence/ })).toContainText("lic-ui");
  await expect(lic.getByRole("row", { name: /Customer/ })).toContainText("Acme Test Customer");
  await expect(lic).not.toContainText("signature");

  await goTo(page, "Backups");
  const bk = section(page, "Backups");
  await expect(bk).toContainText("Fresh");
  await expect(bk).toContainText("the limit is 24 hours");
  await expect(bk.getByRole("alert")).toContainText("The last scheduled backup");
  await expect(bk.getByRole("alert")).toContainText("the backup bucket refused the write");
  const sets = bk.getByRole("table", { name: "Backup sets, newest first" });
  await expect(sets.getByRole("row")).toHaveCount(5);
  await expect(sets.getByRole("row", { name: /^22222222/ })).toContainText("Key store snapshot");
  await expect(sets.getByRole("row", { name: /^33333333/ })).toContainText("Failed");

  await goTo(page, "Preflight");
  const pf = section(page, "Preflight");
  await expect(pf.getByRole("table", { name: "Preflight runs, newest first" }).getByRole("row", { name: /^6f2c1d3e/ })).toContainText(
    "Passed with overrides",
  );
  const exc = pf.getByRole("row", { name: /pod_hardening/ });
  await expect(exc).toContainText("vendor fix scheduled for Q1");
  await expect(exc).toContainText("active");
  await expect(exc.getByRole("link", { name: "Audit history of this deployment exception" })).toHaveAttribute(
    "href",
    /^\/audit\?target=deployment_exception%3A/,
  );

  await expectAccessible(page, "the installation sections");
});

test("a Platform Admin installs a renewed licence by keyboard (AC-55, F-014 AC-27), accessibly", async ({ page }) => {
  await as(page, "admin");
  await goTo(page, "Licence");
  const lic = section(page, "Licence");
  const trigger = lic.getByRole("button", { name: "Install a renewed licence" });
  await trigger.focus();
  await page.keyboard.press("Enter");
  const dialog = page.getByRole("dialog", { name: "Install a renewed licence" });
  await expect(dialog).toBeVisible();
  await expectAccessible(page, "the licence dialog");

  // Without a file nothing is sent.
  await dialog.getByLabel("Reason").focus();
  await page.keyboard.type("Renewal for the next two years (order PO-2027-11)");
  await dialog.getByRole("button", { name: "Install the licence" }).focus();
  await page.keyboard.press("Enter");
  await expect(dialog.getByRole("alert")).toContainText("Choose the licence file");

  // The file chooser opened from the keyboard.
  await dialog.getByLabel("Licence file (fair.license-file.v1)").focus();
  const [chooser] = await Promise.all([page.waitForEvent("filechooser"), page.keyboard.press("Space")]);
  await chooser.setFiles({ name: "renewal.json", mimeType: "application/json", buffer: readFileSync(".harness-license.json") });
  await dialog.getByRole("button", { name: "Install the licence" }).focus();
  await page.keyboard.press("Enter");
  await expect(dialog).toBeHidden();
  await expect(lic.getByRole("status")).toContainText("Licence lic-renewal installed; it applies at once.");
  await expect(lic.getByRole("row", { name: /^Licence/ }).first()).toContainText("lic-renewal");
  const history = lic.getByRole("table", { name: "Licences installed" });
  await expect(history.getByRole("row", { name: /lic-ui/ })).not.toContainText("Current");
  await expect(history.getByRole("row", { name: /lic-renewal/ })).toContainText("Current");
  await expectAccessible(page, "the licence after a renewal");
});

test("installing a licence without license.manage is refused", async ({ page }) => {
  await as(page, "auditor");
  await goTo(page, "Licence");
  const lic = section(page, "Licence");
  await lic.getByRole("button", { name: "Install a renewed licence" }).focus();
  await page.keyboard.press("Enter");
  const dialog = page.getByRole("dialog", { name: "Install a renewed licence" });
  await dialog.getByLabel("Licence file (fair.license-file.v1)").focus();
  const [chooser] = await Promise.all([page.waitForEvent("filechooser"), page.keyboard.press("Space")]);
  await chooser.setFiles({ name: "renewal.json", mimeType: "application/json", buffer: readFileSync(".harness-license.json") });
  await dialog.getByLabel("Reason").focus();
  await page.keyboard.type("not mine to install");
  await dialog.getByRole("button", { name: "Install the licence" }).focus();
  await page.keyboard.press("Enter");
  await expect(dialog.getByRole("alert")).toContainText("Installing a licence needs the license.manage permission.");
  await expectAccessible(page, "the refused licence dialog");
});
