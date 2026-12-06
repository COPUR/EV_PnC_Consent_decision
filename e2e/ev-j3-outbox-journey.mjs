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
const TOPIC_GRANT_CHANGED = process.env.CON_KAFKA_TOPIC_GRANT_CHANGED || "ev.consent.grant-changed.v1";
const TOPIC_DECISION_LOGGED = process.env.CON_KAFKA_TOPIC_DECISION_LOGGED || "ev.consent.decision-logged.v1";
const TOPIC_REV_PROP =
  process.env.CON_KAFKA_TOPIC_REVOCATION_PROPAGATION || "ev.consent.revocation-propagation.v1";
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

function ensureKafkaUnpaused() {
  try {
    const paused = docker(["inspect", "-f", "{{.State.Paused}}", KAFKA_CONTAINER]);
    if (paused === "true") {
      docker(["unpause", KAFKA_CONTAINER]);
    }
  } catch {
    // Container may not exist on baseline RED runs; ignore during cleanup.
  }
}

async function waitKafkaHealthy(timeoutMs = 15000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      docker(["exec", KAFKA_CONTAINER, "rpk", "cluster", "health", "--api-urls=localhost:9644"], 5000);
      return;
    } catch {
      await new Promise((r) => setTimeout(r, 250));
    }
  }
  throw new Error(`Timed out waiting for ${KAFKA_CONTAINER} health API`);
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

async function waitForDriverOutboxDrained(page) {
  await page.waitForFunction(
    () => {
      const reg = document.querySelector('[data-testid="evj3-registry-unpublished-count"]')?.textContent?.trim();
      const dec = document.querySelector('[data-testid="evj3-decision-unpublished-count"]')?.textContent?.trim();
      return reg === "0" && dec === "0";
    },
    { timeout: 30000 }
  );
}

async function run() {
  // 1. Unauthenticated outbox & relay guards
  for (const [label, method, endpoint] of [
    ["unauth-operator-outbox-status-401", "GET", "/v1/operator/outbox/status"],
    ["unauth-decision-outbox-status-401", "GET", "/v1/outbox/status"],
    ["unauth-operator-relay-restart-401", "POST", "/v1/operator/outbox/relay/restart"]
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

  // 2. Real Chromium Operator Console sign-in & EV-J3 UI section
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

    await page.getByTestId("evj3-driver-ref").waitFor({ state: "visible", timeout: 5000 });
    await page.getByTestId("evj3-stage-revoke-btn").waitFor({ state: "visible", timeout: 5000 });
    check("browser-evj3-section-visible", true, "Section 4 controls ready");

    await waitKafkaHealthy(15000);
    const s1GrantBase = topicHighWatermark(TOPIC_GRANT_CHANGED);
    const s1PropBase = topicHighWatermark(TOPIC_REV_PROP);

    // Scenario 1: Broker outage during revoke -> immediate DENY -> post-recovery single REVOKED + 60s dispatch
    const driver1 = `drv_evj3_s1_${Date.now()}`;
    await page.getByTestId("evj3-driver-ref").fill(driver1);
    docker(["pause", KAFKA_CONTAINER]);
    check(
      "scenario1-kafka-paused",
      docker(["inspect", "-f", "{{.State.Paused}}", KAFKA_CONTAINER]) === "true",
      `${KAFKA_CONTAINER} paused`
    );

    await page.getByTestId("evj3-stage-revoke-btn").click();
    await page.getByTestId("evj3-post-hubject").waitFor({ state: "visible", timeout: 15000 });
    await page.getByTestId("evj3-post-gireve").waitFor({ state: "visible", timeout: 15000 });

    const s1PostHubject = (await page.getByTestId("evj3-post-hubject").textContent()) || "";
    const s1PostGireve = (await page.getByTestId("evj3-post-gireve").textContent()) || "";
    const s1RevokeOutcome = (await page.getByTestId("evj3-revoke-outcome").textContent()) || "";
    const s1OutputRaw = (await page.getByTestId("evj3-outbox-output").textContent()) || "{}";
    const s1Output = JSON.parse(s1OutputRaw);
    const s1GrantIds = Array.isArray(s1Output.grantIds) ? s1Output.grantIds : [];
    const s1UnpubDuringOutage = Number(
      ((await page.getByTestId("evj3-registry-unpublished-count").textContent()) || "0").trim()
    );
    check(
      "scenario1-deny-and-buffered-during-outage",
      s1GrantIds.length >= 2 &&
        s1PostHubject.includes("DENY") &&
        s1PostHubject.includes("GRANT_REVOKED") &&
        s1PostGireve.includes("DENY") &&
        s1PostGireve.includes("GRANT_REVOKED") &&
        s1UnpubDuringOutage >= 1,
      `grants=${s1GrantIds.length} unpub=${s1UnpubDuringOutage} outcome=${s1RevokeOutcome}`
    );

    // Hold relays paused before unpausing broker to prove zero REVOKED event reached Kafka while down.
    await page.getByTestId("evj3-pause-relay-btn").click();
    await page.waitForFunction(
      () => document.querySelector('[data-testid="evj3-registry-relay-state"]')?.textContent?.includes("PAUSED"),
      { timeout: 10000 }
    );
    ensureKafkaUnpaused();
    await waitKafkaHealthy(15000);

    const beforeRecoveryEvents = consumeTopicFromOffset(TOPIC_GRANT_CHANGED, s1GrantBase).filter(
      (rec) => s1GrantIds.includes(rec.parsedValue?.grantId) && rec.parsedValue?.status === "REVOKED"
    );
    check(
      "scenario1-zero-published-before-recovery",
      beforeRecoveryEvents.length === 0,
      `prematureEvents=${beforeRecoveryEvents.length}`
    );

    await page.getByTestId("evj3-resume-relay-btn").click();
    await page.getByTestId("evj3-flush-relay-btn").click();
    await waitForDriverOutboxDrained(page);

    const s1AfterEvents = consumeTopicFromOffset(TOPIC_GRANT_CHANGED, s1GrantBase).filter(
      (rec) => s1GrantIds.includes(rec.parsedValue?.grantId) && rec.parsedValue?.status === "REVOKED"
    );
    const s1CountPerGrant = s1GrantIds.every(
      (gid) => s1AfterEvents.filter((rec) => rec.parsedValue?.grantId === gid).length === 1
    );
    const s1PropEvents = consumeTopicFromOffset(TOPIC_REV_PROP, s1PropBase).filter((rec) =>
      s1GrantIds.includes(rec.parsedValue?.grantId)
    );
    const s1PropHubs = new Set(s1PropEvents.map((rec) => String(rec.parsedValue?.hubId || "").toLowerCase()));
    check(
      "scenario1-recovered-exactly-once-and-partners-reached",
      s1CountPerGrant && s1PropHubs.has("hubject") && s1PropHubs.has("gireve"),
      `grantChangedCount=${s1AfterEvents.length} propHubs=${Array.from(s1PropHubs).join(",")}`
    );

    // Scenario 2: Relay restart mid-publish does not duplicate events and leaves 0 unpublished
    const s2GrantBase = topicHighWatermark(TOPIC_GRANT_CHANGED);
    await page.getByTestId("evj3-pause-relay-btn").click();
    await page.waitForFunction(
      () => document.querySelector('[data-testid="evj3-registry-relay-state"]')?.textContent?.includes("PAUSED"),
      { timeout: 10000 }
    );
    const driver2 = `drv_evj3_s2_${Date.now()}`;
    await page.getByTestId("evj3-driver-ref").fill(driver2);
    await page.getByTestId("evj3-stage-revoke-btn").click();
    await page.getByTestId("evj3-post-hubject").waitFor({ state: "visible", timeout: 15000 });
    const s2Output = JSON.parse(((await page.getByTestId("evj3-outbox-output").textContent()) || "{}"));
    const s2GrantIds = Array.isArray(s2Output.grantIds) ? s2Output.grantIds : [];

    await page.getByTestId("evj3-flush-one-btn").click();
    await page.getByTestId("evj3-restart-relay-btn").click();
    await page.getByTestId("evj3-refresh-outbox-btn").click();
    await waitForDriverOutboxDrained(page);

    const s2Events = consumeTopicFromOffset(TOPIC_GRANT_CHANGED, s2GrantBase).filter(
      (rec) => s2GrantIds.includes(rec.parsedValue?.grantId) && rec.parsedValue?.status === "REVOKED"
    );
    const s2ExactOnce = s2GrantIds.length >= 2 && s2GrantIds.every(
      (gid) => s2Events.filter((rec) => rec.parsedValue?.grantId === gid).length === 1
    );
    const s2Unpub = Number(((await page.getByTestId("evj3-unpublished-count").textContent()) || "-1").trim());
    check(
      "scenario2-relay-restart-exactly-once-zero-unpublished",
      s2ExactOnce && s2Unpub === 0,
      `grantChangedEvents=${s2Events.length} unpublished=${s2Unpub}`
    );

    // Scenario 3: Decision-logged events buffered during outage & delivered in original order
    const s3DecisionBase = topicHighWatermark(TOPIC_DECISION_LOGGED);
    const driver3 = `drv_evj3_s3_${Date.now()}`;
    await page.getByTestId("evj3-driver-ref").fill(driver3);
    docker(["pause", KAFKA_CONTAINER]);
    await page.getByTestId("evj3-eval-twice-btn").click();
    await page.waitForFunction(
      () => Number((document.querySelector('[data-testid="evj3-decision-unpublished-count"]')?.textContent || "0").trim()) >= 2,
      { timeout: 15000 }
    );
    const s3Buffered = Number(
      ((await page.getByTestId("evj3-decision-unpublished-count").textContent()) || "0").trim()
    );
    ensureKafkaUnpaused();
    await waitKafkaHealthy(15000);
    await page.getByTestId("evj3-flush-relay-btn").click();
    await page.getByTestId("evj3-refresh-outbox-btn").click();
    await waitForDriverOutboxDrained(page);

    const s3Events = consumeTopicFromOffset(TOPIC_DECISION_LOGGED, s3DecisionBase)
      .filter((rec) => rec.parsedValue?.driverRef === driver3)
      .sort((a, b) => Number(a.offset) - Number(b.offset));
    const ordered =
      s3Events.length === 2 &&
      Number(s3Events[0].offset) < Number(s3Events[1].offset) &&
      String(s3Events[0].parsedValue?.hubId || "").toLowerCase() === "hubject" &&
      String(s3Events[1].parsedValue?.hubId || "").toLowerCase() === "gireve";
    check(
      "scenario3-decision-logged-buffered-and-ordered",
      s3Buffered >= 2 && ordered,
      `buffered=${s3Buffered} delivered=${s3Events.length} hubs=${s3Events.map((e) => `${e.offset}:${e.parsedValue?.hubId}`).join(",")}`
    );

    await page.screenshot({ path: path.join(ARTIFACTS_DIR, "con-ev-j3-outbox.png"), fullPage: true });
    check("no-uncaught-page-errors", pageErrors.length === 0, `pageErrors=${JSON.stringify(pageErrors)}`);
  } finally {
    ensureKafkaUnpaused();
    await browser.close();
  }

  console.log(JSON.stringify({ summary: "PASS", passed: results.length, total: results.length }));
}

run().catch((err) => {
  ensureKafkaUnpaused();
  console.error(err);
  process.exit(1);
});
