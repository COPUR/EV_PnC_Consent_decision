import { execFileSync } from "node:child_process";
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
const KAFKA_CONTAINER = process.env.CON_KAFKA_CONTAINER || "con-mvp-kafka-1";
const TOPIC_PAYMENT_STATE =
  process.env.CON_KAFKA_TOPIC_PAYMENT_STATE_CHANGED || "ev.payment.payment-state-changed.v1";
const TOPIC_INVOICE_STATE =
  process.env.CON_KAFKA_TOPIC_INVOICE_STATE_CHANGED || "ev.invoice.invoice-state-changed.v1";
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
  const rec = { step: name, pass: Boolean(pass), detail: String(detail).slice(0, 350) };
  results.push(rec);
  console.log(JSON.stringify(rec));
  if (!pass) {
    throw new Error(`Step failed [${name}]: ${detail}`);
  }
}

function docker(args, timeout = 10000) {
  return execFileSync("docker", args, {
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
    timeout
  }).trim();
}

function topicHighWatermark(topic) {
  const out = docker([
    "exec",
    KAFKA_CONTAINER,
    "rpk",
    "topic",
    "describe",
    topic,
    "-p",
    "-X",
    "brokers=127.0.0.1:9092"
  ]);
  const rows = out
    .split(/\r?\n/)
    .map((line) => line.trim().split(/\s+/))
    .filter((cols) => cols.length > 0 && /^\d+$/.test(cols[0]));
  return rows.reduce((sum, cols) => sum + Number(cols[cols.length - 1]), 0);
}

function consumeTopicFromOffset(topic, startOffset) {
  const hwm = topicHighWatermark(topic);
  if (hwm <= startOffset) {
    return [];
  }
  const raw = docker(
    [
      "exec",
      KAFKA_CONTAINER,
      "rpk",
      "topic",
      "consume",
      topic,
      "-X",
      "brokers=127.0.0.1:9092",
      "-o",
      `${startOffset}:end`,
      "-f",
      "json",
      "--pretty-print=false",
      "--fetch-max-wait",
      "500ms"
    ],
    15000
  );
  return raw
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean)
    .map((line) => {
      const rec = JSON.parse(line);
      return {
        ...rec,
        parsedValue: typeof rec.value === "string" ? JSON.parse(rec.value) : rec.value
      };
    });
}

async function waitForOutput(page, predicateFn, timeoutMs = 20000) {
  const deadline = Date.now() + timeoutMs;
  let lastRaw = "";
  while (Date.now() < deadline) {
    const raw = ((await page.getByTestId("evj4-output").textContent()) || "").trim();
    if (raw) {
      lastRaw = raw;
      if (!raw.startsWith("ERROR:")) {
        try {
          const parsed = JSON.parse(raw);
          if (predicateFn(parsed)) {
            return parsed;
          }
        } catch {
          // keep polling until valid JSON matches
        }
      }
    }
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error(`Timed out waiting for evj4-output match; last=${lastRaw.slice(0, 400)}`);
}

async function waitForOutboxDrained(page) {
  await page.getByTestId("evj4-flush-outbox-btn").click();
  await page.waitForFunction(
    () => Number((document.querySelector('[data-testid="evj4-outbox-unpublished-count"]')?.textContent || "-1").trim()) === 0,
    { timeout: 25000 }
  );
}

async function stageConsentAndAuthorize(page, driverRef, emaid, cdrId, kwh, amountTry) {
  await page.getByTestId("evj4-driver-ref").fill(driverRef);
  await page.getByTestId("evj4-emaid").fill(emaid);
  await page.getByTestId("evj4-cdr-id").fill(cdrId);
  await page.getByTestId("evj4-kwh").fill(kwh);
  await page.getByTestId("evj4-amount-try").fill(amountTry);
  await page.getByTestId("evj4-stage-consent-btn").click();
  await waitForOutput(page, (o) => o.lastAction === "stage-consent" && o.driverRef === driverRef);
  await page.getByTestId("evj4-authorize-btn").click();
  return waitForOutput(
    page,
    (o) => o.lastAction === "authorize" && o.driverRef === driverRef && o.payment?.state === "AUTHORIZED"
  );
}

async function run() {
  // 1. Unauthenticated commerce proxy guards must enforce Bearer JWT + 401
  for (const [label, method, endpoint] of [
    ["unauth-operator-payments-401", "GET", "/v1/operator/payments"],
    ["unauth-operator-payments-authorize-401", "POST", "/v1/operator/payments/authorize"],
    ["unauth-operator-invoices-401", "GET", "/v1/operator/invoices"]
  ]) {
    const res = await fetch(`${BASE_URL}${endpoint}`, {
      method,
      headers: { "Content-Type": "application/json", "X-Tenant-Id": creds.tenantId },
      body: method === "POST" ? "{}" : undefined
    });
    const wwwAuth = res.headers.get("www-authenticate") || "";
    check(
      label,
      res.status === 401 && wwwAuth.toLowerCase().includes("bearer"),
      `status=${res.status} www-authenticate=${wwwAuth}`
    );
  }

  // 2. Real Chromium Operator Console sign-in & EV-J4-CAPTURE UI controls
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
    check("browser-operator-url", page.url().startsWith(`${BASE_URL}/operator`), `url=${page.url()}`);

    await page.getByLabel(/username/i).fill(creds.username);
    await page.getByLabel(/password/i).fill(creds.password);
    await page.getByLabel(/tenant/i).fill(creds.tenantId);
    await page.getByRole("button", { name: /sign in/i }).click();
    await page.getByText(/authenticated|bearer jwt active/i).waitFor({ timeout: 10000 });
    check("browser-operator-signin", true, "Bearer JWT active");

    await page.getByTestId("evj4-driver-ref").waitFor({ state: "visible", timeout: 5000 });
    await page.getByTestId("evj4-capture-btn").waitFor({ state: "visible", timeout: 5000 });
    check("browser-evj4-section-visible", true, "Section 5 controls ready");

    const runTag = Date.now();
    const s1PayBase = topicHighWatermark(TOPIC_PAYMENT_STATE);
    const s1InvBase = topicHighWatermark(TOPIC_INVOICE_STATE);

    // Scenario 1: Authorised session is captured and invoiced once (CDR-1, 32.5 kWh, 390.00 TRY)
    const driver1 = `d-1-${runTag}`;
    const cdr1 = `CDR-1-${runTag}`;
    await stageConsentAndAuthorize(page, driver1, "TR*EMS*C0001*1", cdr1, "32.5", "390.00");
    await page.getByTestId("evj4-fault-mode").selectOption("NORMAL");
    await page.getByTestId("evj4-capture-btn").click();
    const s1Out = await waitForOutput(
      page,
      (o) => o.lastAction === "capture" && o.cdrId === cdr1 && o.payment?.state === "CAPTURED"
    );
    await waitForOutboxDrained(page);

    const s1Row = page.getByTestId(`evj4-row-${cdr1}`);
    await s1Row.waitFor({ state: "visible", timeout: 10000 });
    const s1RowPayState = ((await s1Row.getByTestId("evj4-row-payment-state").textContent()) || "").trim();
    const s1RowInvState = ((await s1Row.getByTestId("evj4-row-invoice-state").textContent()) || "").trim();
    const s1Spend = ((await page.getByTestId("evj4-daily-spend").textContent()) || "").trim();
    const s1AuthBadge = ((await page.getByTestId("evj4-auth-badge").textContent()) || "").trim();
    const s1PayEvents = consumeTopicFromOffset(TOPIC_PAYMENT_STATE, s1PayBase).filter(
      (rec) => rec.parsedValue?.cdrId === cdr1 && rec.parsedValue?.state === "CAPTURED"
    );
    const s1InvEvents = consumeTopicFromOffset(TOPIC_INVOICE_STATE, s1InvBase).filter(
      (rec) => rec.parsedValue?.cdrId === cdr1 && rec.parsedValue?.state === "ISSUED"
    );
    check(
      "scenario1-captured-and-invoiced-once",
      s1AuthBadge.includes("ACCEPTED") &&
        s1RowPayState === "CAPTURED" &&
        s1RowInvState === "ISSUED" &&
        s1Spend === "390.00 TRY" &&
        s1PayEvents.length === 1 &&
        s1InvEvents.length === 1 &&
        Number(s1PayEvents[0].parsedValue?.amountMinor) === 39000,
      `auth=${s1AuthBadge} rowPay=${s1RowPayState} rowInv=${s1RowInvState} spend=${s1Spend} payEv=${s1PayEvents.length} invEv=${s1InvEvents.length}`
    );

    // Scenario 2: Failed capture releases the pre-authorisation, 0 invoice, spend stays 0.00 TRY
    const s2PayBase = topicHighWatermark(TOPIC_PAYMENT_STATE);
    const s2InvBase = topicHighWatermark(TOPIC_INVOICE_STATE);
    const driver2 = `d-1-decl-${runTag}`;
    const cdr2 = `CDR-2-${runTag}`;
    await stageConsentAndAuthorize(page, driver2, "TR*EMS*C0001*1", cdr2, "10.0", "120.00");
    await page.getByTestId("evj4-fault-mode").selectOption("DECLINE");
    await page.getByTestId("evj4-capture-btn").click();
    await waitForOutput(
      page,
      (o) => o.lastAction === "capture" && o.cdrId === cdr2 && o.payment?.state === "RELEASED"
    );
    await waitForOutboxDrained(page);

    const s2Row = page.getByTestId(`evj4-row-${cdr2}`);
    await s2Row.waitFor({ state: "visible", timeout: 10000 });
    const s2RowPayState = ((await s2Row.getByTestId("evj4-row-payment-state").textContent()) || "").trim();
    const s2RowInvState = ((await s2Row.getByTestId("evj4-row-invoice-state").textContent()) || "").trim();
    const s2Spend = ((await page.getByTestId("evj4-daily-spend").textContent()) || "").trim();
    const s2PayEvents = consumeTopicFromOffset(TOPIC_PAYMENT_STATE, s2PayBase).filter(
      (rec) => rec.parsedValue?.cdrId === cdr2 && rec.parsedValue?.state === "RELEASED"
    );
    const s2InvEvents = consumeTopicFromOffset(TOPIC_INVOICE_STATE, s2InvBase).filter(
      (rec) => rec.parsedValue?.cdrId === cdr2
    );
    check(
      "scenario2-declined-released-no-invoice-zero-spend",
      s2RowPayState === "RELEASED" &&
        (s2RowInvState === "NONE" || s2RowInvState === "—") &&
        s2Spend === "0.00 TRY" &&
        s2PayEvents.length === 1 &&
        s2InvEvents.length === 0,
      `rowPay=${s2RowPayState} rowInv=${s2RowInvState} spend=${s2Spend} payEv=${s2PayEvents.length} invEv=${s2InvEvents.length}`
    );

    // Scenario 3: Provider timeout on 1st attempt followed by recovery captures & invoices exactly once
    const s3PayBase = topicHighWatermark(TOPIC_PAYMENT_STATE);
    const s3InvBase = topicHighWatermark(TOPIC_INVOICE_STATE);
    const driver3 = `d-1-to-${runTag}`;
    const cdr3 = `CDR-3-${runTag}`;
    await stageConsentAndAuthorize(page, driver3, "TR*EMS*C0001*1", cdr3, "10.0", "120.00");
    await page.getByTestId("evj4-fault-mode").selectOption("TIMEOUT_ONCE");
    await page.getByTestId("evj4-capture-btn").click();
    await waitForOutput(
      page,
      (o) => o.lastAction === "capture" && o.cdrId === cdr3 && o.payment?.state === "CAPTURED"
    );
    await waitForOutboxDrained(page);

    const s3Row = page.getByTestId(`evj4-row-${cdr3}`);
    await s3Row.waitFor({ state: "visible", timeout: 10000 });
    const s3Attempts = Number(((await s3Row.getByTestId("evj4-row-attempts").textContent()) || "0").trim());
    const s3PayEvents = consumeTopicFromOffset(TOPIC_PAYMENT_STATE, s3PayBase).filter(
      (rec) => rec.parsedValue?.cdrId === cdr3 && rec.parsedValue?.state === "CAPTURED"
    );
    const s3InvEvents = consumeTopicFromOffset(TOPIC_INVOICE_STATE, s3InvBase).filter(
      (rec) => rec.parsedValue?.cdrId === cdr3 && rec.parsedValue?.state === "ISSUED"
    );
    check(
      "scenario3-timeout-recovered-captured-invoiced-once",
      s3Attempts >= 2 && s3PayEvents.length === 1 && s3InvEvents.length === 1,
      `attempts=${s3Attempts} payEv=${s3PayEvents.length} invEv=${s3InvEvents.length}`
    );

    // Scenario 4: Duplicate CDR-1 is billed and captured only once
    await page.getByTestId("evj4-driver-ref").fill(driver1);
    await page.getByTestId("evj4-cdr-id").fill(cdr1);
    await page.getByTestId("evj4-kwh").fill("32.5");
    await page.getByTestId("evj4-amount-try").fill("390.00");
    await page.getByTestId("evj4-fault-mode").selectOption("NORMAL");
    await page.getByTestId("evj4-replay-cdr-btn").click();
    const s4Out = await waitForOutput(
      page,
      (o) => o.lastAction === "replay-cdr" && o.cdrId === cdr1 && o.payment?.idempotentReplay === true
    );
    await waitForOutboxDrained(page);

    const s4Spend = ((await page.getByTestId("evj4-daily-spend").textContent()) || "").trim();
    const totalS1PayCaptured = consumeTopicFromOffset(TOPIC_PAYMENT_STATE, s1PayBase).filter(
      (rec) => rec.parsedValue?.cdrId === cdr1 && rec.parsedValue?.state === "CAPTURED"
    );
    const totalS1InvIssued = consumeTopicFromOffset(TOPIC_INVOICE_STATE, s1InvBase).filter(
      (rec) => rec.parsedValue?.cdrId === cdr1
    );
    check(
      "scenario4-duplicate-cdr-billed-once",
      s4Out.payment?.paymentId === s1Out.payment?.paymentId &&
        s4Spend === "390.00 TRY" &&
        totalS1PayCaptured.length === 1 &&
        totalS1InvIssued.length === 1,
      `spend=${s4Spend} capturedEvents=${totalS1PayCaptured.length} invoiceEvents=${totalS1InvIssued.length}`
    );

    await page.screenshot({ path: path.join(ARTIFACTS_DIR, "mvp4-ev-j4-capture.png"), fullPage: true });
    check("no-uncaught-page-errors", pageErrors.length === 0, `pageErrors=${JSON.stringify(pageErrors)}`);
    console.log(JSON.stringify({ summary: "PASS", passed: results.length, total: results.length }));
  } finally {
    await browser.close();
  }
}

run().catch((err) => {
  console.error(err?.stack || err?.message || String(err));
  process.exit(1);
});
