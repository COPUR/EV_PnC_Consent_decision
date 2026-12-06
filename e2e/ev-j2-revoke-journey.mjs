import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const defaultPlaywright = path.join(
  os.homedir(),
  "grok-handover/deploy/daily-ev-news-agent/nodejs/node_modules/playwright/index.mjs"
);
const playwrightMod =
  process.env.PLAYWRIGHT_MODULE || (fs.existsSync(defaultPlaywright) ? defaultPlaywright : "playwright");
const { chromium } = await import(playwrightMod);

const BASE_URL = (process.env.BASE_URL || "http://localhost:18100").replace(/\/$/, "");
const defaultCredFile = path.join(os.homedir(), "grok-handover/deploy/con-deliverable/operator.credentials");
const AUTH_USER_FILE = process.env.AUTH_USER_FILE || defaultCredFile;
if (!fs.existsSync(AUTH_USER_FILE)) {
  throw new Error(`AUTH_USER_FILE not found: ${AUTH_USER_FILE}`);
}
const creds = JSON.parse(fs.readFileSync(AUTH_USER_FILE, "utf8"));
const ARTIFACTS_DIR =
  process.env.ARTIFACTS_DIR || path.join(os.homedir(), "grok-handover/deploy/con-deliverable/artifacts");
fs.mkdirSync(ARTIFACTS_DIR, { recursive: true });

const results = [];
function check(name, pass, detail = "") {
  const rec = { step: name, pass: Boolean(pass), detail: String(detail).slice(0, 300) };
  results.push(rec);
  console.log(JSON.stringify(rec));
  if (!pass) {
    throw new Error(`Step failed [${name}]: ${detail}`);
  }
}

async function run() {
  // 1. Negative auth guards on operator revocation & propagation routes
  const unauthRevoke = await fetch(
    `${BASE_URL}/v1/operator/grants/00000000-0000-0000-0000-000000000001/revoke`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Tenant-Id": creds.tenantId },
      body: JSON.stringify({ reasonCode: "USER_WITHDREW_CONSENT" })
    }
  );
  const wwwAuthRevoke = unauthRevoke.headers.get("www-authenticate") || "";
  check(
    "unauth-operator-revoke-401",
    unauthRevoke.status === 401 && wwwAuthRevoke.toLowerCase().includes("bearer"),
    `status=${unauthRevoke.status} www-authenticate=${wwwAuthRevoke}`
  );

  const unauthDispatch = await fetch(`${BASE_URL}/v1/operator/propagation/dispatch`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Tenant-Id": creds.tenantId },
    body: "{}"
  });
  const wwwAuthDispatch = unauthDispatch.headers.get("www-authenticate") || "";
  check(
    "unauth-operator-dispatch-401",
    unauthDispatch.status === 401 && wwwAuthDispatch.toLowerCase().includes("bearer"),
    `status=${unauthDispatch.status} www-authenticate=${wwwAuthDispatch}`
  );

  // 2. Real Chromium browser user journey through Operator Console UI
  const browser = await chromium.launch({
    headless: true,
    channel: "chrome",
    args: ["--no-sandbox"]
  });
  const pageErrors = [];
  try {
    const context = await browser.newContext({ viewport: { width: 1280, height: 800 } });
    const page = await context.newPage();
    page.on("pageerror", (err) => pageErrors.push(err.message));

    await page.goto(`${BASE_URL}/`, { waitUntil: "networkidle" });
    check(
      "browser-operator-url",
      page.url().startsWith(`${BASE_URL}/operator`),
      `url=${page.url()}`
    );

    await page.getByLabel(/username/i).fill(creds.username);
    await page.getByLabel(/password/i).fill(creds.password);
    await page.getByLabel(/tenant/i).fill(creds.tenantId);
    await page.getByRole("button", { name: /sign in/i }).click();
    await page.getByText(/authenticated|bearer jwt active/i).waitFor({ timeout: 10000 });
    check("browser-operator-signin", true, "Bearer JWT active");

    // 3. Grant consent across hubject & gireve and verify pre-revoke ALLOW
    const driverRef = `drv_evj2_${Date.now()}`;
    const driverInput = page.getByTestId("evj2-driver-ref");
    await driverInput.waitFor({ state: "visible", timeout: 5000 });
    await driverInput.fill(driverRef);

    await page.getByTestId("evj2-grant-btn").click();
    await page.getByTestId("evj2-pre-hubject").waitFor({ state: "visible", timeout: 15000 });
    await page.getByTestId("evj2-pre-gireve").waitFor({ state: "visible", timeout: 15000 });

    const grantIdsText = (await page.getByTestId("evj2-grant-ids").textContent()) || "";
    const preHubject = (await page.getByTestId("evj2-pre-hubject").textContent()) || "";
    const preGireve = (await page.getByTestId("evj2-pre-gireve").textContent()) || "";
    check(
      "pre-revoke-allow-all-partners",
      grantIdsText.includes("hubject") &&
        grantIdsText.includes("gireve") &&
        preHubject.includes("ALLOW") &&
        preGireve.includes("ALLOW"),
      `grants=${grantIdsText} preHubject=${preHubject} preGireve=${preGireve}`
    );

    // 4. Revoke consent in UI and assert immediate DENY / GRANT_REVOKED for all partners within SLA
    await page.getByTestId("evj2-revoke-btn").click();
    await page.getByTestId("evj2-post-hubject").waitFor({ state: "visible", timeout: 15000 });
    await page.getByTestId("evj2-post-gireve").waitFor({ state: "visible", timeout: 15000 });
    await page.getByTestId("evj2-revoke-sla-ms").waitFor({ state: "visible", timeout: 15000 });

    const postHubject = (await page.getByTestId("evj2-post-hubject").textContent()) || "";
    const postGireve = (await page.getByTestId("evj2-post-gireve").textContent()) || "";
    const slaText = (await page.getByTestId("evj2-revoke-sla-ms").textContent()) || "";
    const slaMatch = slaText.match(/(\d+)\s*ms/i);
    const slaMs = slaMatch ? Number(slaMatch[1]) : -1;
    check(
      "post-revoke-deny-within-sla",
      postHubject.includes("DENY") &&
        postHubject.includes("GRANT_REVOKED") &&
        postGireve.includes("DENY") &&
        postGireve.includes("GRANT_REVOKED") &&
        slaMs >= 0 &&
        slaMs <= 60000,
      `postHubject=${postHubject} postGireve=${postGireve} sla=${slaText}`
    );

    // 5. Retry propagation past SLA and verify healthy partner DELIVERED + missed partner ESCALATED & retried
    await page.waitForTimeout(2500);
    await page.getByTestId("evj2-retry-btn").click();
    await page.waitForFunction(
      () => {
        const h = document.querySelector('[data-testid="evj2-prop-hubject"]')?.textContent || "";
        const g = document.querySelector('[data-testid="evj2-prop-gireve"]')?.textContent || "";
        return h.includes("DELIVERED") && g.includes("ESCALATED");
      },
      { timeout: 15000 }
    );

    const propHubject = (await page.getByTestId("evj2-prop-hubject").textContent()) || "";
    const propGireve = (await page.getByTestId("evj2-prop-gireve").textContent()) || "";
    const gireveAttemptsMatch = propGireve.match(/attempts\s*=\s*(\d+)/i);
    const gireveAttempts = gireveAttemptsMatch ? Number(gireveAttemptsMatch[1]) : 0;

    await page.screenshot({ path: path.join(ARTIFACTS_DIR, "con-ev-j2-revoke.png"), fullPage: true });

    check(
      "partner-propagation-delivered-and-escalated",
      propHubject.includes("DELIVERED") &&
        propGireve.includes("ESCALATED") &&
        !propGireve.includes("DELIVERED") &&
        gireveAttempts >= 2,
      `hubject=${propHubject} gireve=${propGireve}`
    );

    check("no-uncaught-page-errors", pageErrors.length === 0, `pageErrors=${JSON.stringify(pageErrors)}`);
  } finally {
    await browser.close();
  }

  console.log(JSON.stringify({ summary: "PASS", passed: results.length, total: results.length }));
}

run().catch((err) => {
  console.error(err);
  process.exit(1);
});
