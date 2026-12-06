import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const defaultPlaywright = path.join(
  os.homedir(),
  "grok-handover/deploy/daily-ev-news-agent/nodejs/node_modules/playwright/index.mjs"
);
const playwrightMod = process.env.PLAYWRIGHT_MODULE || (fs.existsSync(defaultPlaywright) ? defaultPlaywright : "playwright");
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
  results.push({ step: name, pass: Boolean(pass), detail: String(detail).slice(0, 300) });
  console.log(JSON.stringify({ step: name, pass: Boolean(pass), detail: String(detail).slice(0, 300) }));
  if (!pass) {
    throw new Error(`Step failed [${name}]: ${detail}`);
  }
}

async function run() {
  // 1. Unauthenticated root redirect must stay on same origin
  const rootRes = await fetch(`${BASE_URL}/`, { redirect: "manual" });
  const loc = rootRes.headers.get("location") || "";
  check(
    "same-origin-root-redirect",
    rootRes.status === 302 && loc.startsWith("/") && !loc.startsWith("//"),
    `status=${rootRes.status} location=${loc}`
  );

  // 2. Local OIDC issuer discovery + JWKS
  const discRes = await fetch(`${BASE_URL}/.well-known/openid-configuration`);
  const discBody = discRes.ok ? await discRes.json() : {};
  const jwksRes = await fetch(`${BASE_URL}/jwks.json`);
  const jwksBody = jwksRes.ok ? await jwksRes.json() : {};
  check(
    "local-oidc-discovery-jwks",
    discRes.status === 200 && Boolean(discBody.issuer) && Array.isArray(jwksBody.keys) && jwksBody.keys.length > 0,
    `disc=${discRes.status} jwks=${jwksRes.status} keys=${(jwksBody.keys || []).length}`
  );

  // 3. Negative check: unauthenticated /v1/decisions/evaluate -> 401 + WWW-Authenticate: Bearer
  const unauthRes = await fetch(`${BASE_URL}/v1/decisions/evaluate`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Tenant-Id": creds.tenantId },
    body: JSON.stringify({
      driverRef: "drv_p0_e2e",
      hubId: "hubject",
      purposeCode: "CHARGING_AUTHORISATION",
      requestedDataCategories: ["EMAID_CONTRACT_REF"]
    })
  });
  const wwwAuth = unauthRes.headers.get("www-authenticate") || "";
  check(
    "unauthenticated-401-bearer",
    unauthRes.status === 401 && wwwAuth.toLowerCase().includes("bearer"),
    `status=${unauthRes.status} www-authenticate=${wwwAuth}`
  );

  // 4. Negative check: wrong password -> 401
  const badLoginRes = await fetch(`${BASE_URL}/oauth/token`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username: creds.username, password: "wrong-password-check" })
  });
  check("wrong-password-401", badLoginRes.status === 401, `status=${badLoginRes.status}`);

  // 5. Real browser journey through Operator UI
  const browser = await chromium.launch({
    headless: true,
    channel: "chrome",
    args: ["--no-sandbox"]
  });
  try {
    const context = await browser.newContext({ viewport: { width: 1280, height: 800 } });
    const page = await context.newPage();

    await page.goto(`${BASE_URL}/`, { waitUntil: "networkidle" });
    const currentUrl = page.url();
    check(
      "browser-same-origin-operator-url",
      currentUrl.startsWith(`${BASE_URL}/operator`),
      `url=${currentUrl}`
    );

    await page.getByLabel(/username/i).fill(creds.username);
    await page.getByLabel(/password/i).fill(creds.password);
    await page.getByLabel(/tenant/i).fill(creds.tenantId);
    await page.getByRole("button", { name: /sign in/i }).click();

    await page.getByText(/authenticated|bearer jwt active/i).waitFor({ timeout: 10000 });
    check("browser-operator-signin", true, "Bearer JWT active in operator console");

    await page.getByRole("button", { name: /run p0 consented session/i }).click();
    try {
      await page.getByTestId("p0-journey-status").waitFor({ state: "visible", timeout: 15000 });
    } catch (err) {
      const outText = (await page.locator("#p0Output").textContent()) || "";
      const authText = (await page.locator("#authState").textContent()) || "";
      throw new Error(`${err.message} (authState=${authText} p0Output=${outText.slice(0, 400)})`);
    }
    const statusText = await page.getByTestId("p0-journey-status").textContent();
    const receiptText = await page.getByTestId("p0-receipt-badge").textContent();
    const evalText = await page.getByTestId("p0-evaluate-status").textContent();
    const aliasText = await page.getByTestId("p0-alias-status").textContent();

    await page.screenshot({ path: path.join(ARTIFACTS_DIR, "con-p0-operator.png"), fullPage: true });

    check(
      "browser-p0-journey-green",
      Boolean(statusText?.includes("CAPTURED")) &&
        Boolean(receiptText?.includes("ES256")) &&
        Boolean(evalText?.includes("ALLOW")) &&
        Boolean(aliasText?.includes("ALLOW")),
      `status=${statusText} receipt=${receiptText} eval=${evalText} alias=${aliasText}`
    );

    // 6. Negative check: forged Bearer JWT (alg=none) -> 401
    const forgedStatus = await page.evaluate(async (tenantId) => {
      const b64u = (obj) => btoa(JSON.stringify(obj)).replace(/=+$/, "").replace(/\+/g, "-").replace(/\//g, "_");
      const fakeJwt = `${b64u({ alg: "none", typ: "JWT" })}.${b64u({ sub: "untrusted" })}.`;
      const r = await fetch("/v1/decisions/evaluate", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Authorization": `Bearer ${fakeJwt}`,
          "X-Tenant-Id": tenantId
        },
        body: JSON.stringify({
          driverRef: "drv_p0_e2e",
          hubId: "hubject",
          purposeCode: "CHARGING_AUTHORISATION",
          requestedDataCategories: ["EMAID_CONTRACT_REF"]
        })
      });
      return r.status;
    }, creds.tenantId);
    check("forged-alg-none-jwt-401", forgedStatus === 401, `status=${forgedStatus}`);
  } finally {
    await browser.close();
  }

  console.log(JSON.stringify({ summary: "PASS", passed: results.length, total: results.length }));
}

run().catch((err) => {
  console.error(err);
  process.exit(1);
});
