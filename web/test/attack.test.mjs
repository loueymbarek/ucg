// Attacks on the pages of task 2.9, in a real browser with the server of the lab. TestBrowser of
// internal/lab runs this file after pages.test.mjs. Ten of them failed at first (docs/adr/0039-web-pages.md).
import assert from "node:assert/strict";
import { after, afterEach, before, test } from "node:test";
import { chromium } from "playwright-core";

const url = process.env.UCG_URL;
let browser;
before(async () => { browser = await chromium.launch({ executablePath: process.env.UCG_CHROME }); });
after(() => browser?.close());
afterEach(async () => { for (const c of browser.contexts()) await c.close(); });

const help = async (what, q = {}) => {
  const res = await fetch(`${process.env.UCG_HELP}/${what}`, { method: "POST", body: JSON.stringify(q) });
  assert.equal(res.status, 200);
  return (await res.json()).answer;
};
const enter = async (subject, { name = "" } = {}) => {
  await help("person", { subject, name });
  const context = await browser.newContext({ ignoreHTTPSErrors: true, reducedMotion: "reduce" });
  const page = await context.newPage();
  page.setDefaultTimeout(5_000);
  await page.goto(url);
  await page.getByLabel("Name of your organisation").fill("lab-org");
  await page.getByRole("button", { name: "Sign in" }).click();
  await page.getByRole("button", { name: "Sign out" }).waitFor();
  return page;
};
// waiting opens a release that waits for this person, with the box of the warnings ticked.
const waiting = async (subject = "approver") => {
  const { id } = await help("release", { environment: "trial" });
  const page = await enter(subject);
  await page.goto(`${url}/#/releases/${id}`);
  await page.getByRole("button", { name: "Approve release" }).waitFor();
  const box = page.getByLabel("I read the warnings above");
  if (await box.count()) await box.check();
  const sent = [];
  page.on("request", (r) => { if (r.method() === "POST" && r.url().includes("/approvals")) sent.push(r.postDataJSON()); });
  return { id, page, sent };
};
const settle = async (page) => { await page.waitForTimeout(300); await page.waitForLoadState("networkidle"); };
const focused = (page) => page.evaluate(() => document.activeElement?.tagName);

test("Enter in the reason field answers nothing", async () => {
  const { page, sent } = await waiting();
  const reason = page.getByLabel(/^Reason/);
  await reason.fill("NO, do not deploy this: wrong file");
  await reason.press("Enter");
  await settle(page);
  assert.deepEqual(sent, [], "Enter in a text field sent an answer that the person did not choose");
});

test("Enter on the box of the warnings answers nothing", async () => {
  const { page, sent } = await waiting();
  const box = page.getByLabel("I read the warnings above");
  assert.equal(await box.count(), 1);
  await box.press("Enter");
  await settle(page);
  assert.deepEqual(sent, []);
});

test("a double click sends one answer", async () => {
  const { page, sent } = await waiting();
  await page.route("**/approvals", async (route) => { await new Promise((ok) => setTimeout(ok, 500)); await route.continue(); });
  await page.getByRole("button", { name: "Approve release" }).dblclick();
  await page.getByText("Waits for the gateway").first().waitFor();
  assert.equal(sent.length, 1);
});

test("when the answer is lost and the network stays away, the page says that it may be done", async () => {
  const { page } = await waiting();
  let lost = false;
  await page.route("**/api/v1/release-requests/**", async (route) => {
    if (route.request().method() === "POST") { lost = true; await route.fetch(); return route.abort(); } // the server has it
    return lost ? route.abort() : route.continue();
  });
  await page.getByRole("button", { name: "Approve release" }).click();
  await page.getByRole("alert").first().waitFor();
  await settle(page);
  assert.match(await page.locator("main").innerText(), /may have done this/i);
});

test("after a sent approval, a strange answer does not make the page say that nothing was sent", async () => {
  const { page, sent } = await waiting();
  let done = false;
  await page.route("**/api/v1/release-requests/**", async (route) => {
    if (route.request().method() === "POST") { done = true; return route.continue(); }
    return done ? route.fulfill({ json: {} }) : route.continue();
  });
  await page.getByRole("button", { name: "Approve release" }).click();
  await page.getByRole("heading", { level: 1 }).filter({ hasText: /mistake|Release/ }).waitFor();
  await settle(page);
  assert.equal(sent.length, 1);
  assert.doesNotMatch(await page.locator("body").innerText(), /Nothing was sent/);
});

test("all invisible characters and other spaces are written out", async () => {
  // variation selector of the second block, Mongolian selector, no-break space, ideographic space
  await help("record", { text: "look[a\u{E0100}b\u180Bc\u00A0d\u3000e]" });
  const page = await enter("all-tenant-owner");
  await page.goto(url + "/#/audit");
  const cell = page.getByRole("cell", { name: /look\[/ }).first();
  await cell.waitFor();
  const unseen = [...(await cell.textContent())].filter((c) => /[\p{Default_Ignorable_Code_Point}\p{Zs}]/u.test(c) && c !== " ");
  assert.deepEqual(unseen.map((c) => "U+" + c.codePointAt(0).toString(16).toUpperCase()), []);
});

test("a computer with a wrong clock does not hide a release that waits", async () => {
  const page = await enter("approver");
  const one = (id, status) => ({
    id, pipeline_key_id: "k", assurance_level: 1, created: new Date().toISOString(), status,
    request: { project: "payments", environment: "trial", artifact: `file:${id}@sha256:${"a".repeat(64)}` },
    decision: { allow: true, policy_version: "1" },
  });
  let pages = 0;
  await page.route("**/api/v1/release-requests?**", (route) => {
    pages++;
    const older = route.request().url().includes("before=");
    return route.fulfill({ json: { releases: older ? [one("the-waiting-one", "waiting_approval")] : Array.from({ length: 100 }, (_, i) => one("new" + i, "denied")) } });
  });
  await page.clock.setFixedTime(Date.now() + 3 * 24 * 3600_000);
  await page.goto(url + "/#/approvals");
  await page.getByText(/No release waits|the-waiting-one/).first().waitFor();
  const text = await page.locator("main").innerText();
  assert.ok(text.includes("the-waiting-one") || /may be missing/.test(text), `${pages} page read, and the page says: ${text}`);
});

test("coming back to a window that stayed visible shows that somebody signed out", async () => {
  const page = await enter("approver");
  const other = await page.context().newPage();
  await other.goto(url);
  await other.getByRole("button", { name: "Sign out" }).click();
  await other.getByRole("heading", { name: "You are signed out of UCG" }).waitFor();
  // Two windows side by side: the first gets the focus again, and its visibility never changed.
  await page.bringToFront();
  await page.evaluate(() => dispatchEvent(new FocusEvent("focus")));
  await settle(page);
  assert.equal(await page.getByRole("button", { name: "Sign out" }).count(), 0);
});

test("the focus stays in the page after an answer", async () => {
  const { page } = await waiting();
  await page.getByRole("button", { name: "Reject release" }).press("Enter");
  await page.getByText("Rejected").first().waitFor();
  await settle(page);
  assert.notEqual(await focused(page), "BODY");
});

test("the focus stays in the page after Synchronise and after Keep it", async () => {
  const page = await enter("all-tenant-owner");
  await page.route("**/api/v1/integrations**", (route) => route.request().method() === "POST" ? route.fulfill({ json: {} }) : route.fulfill({ json: { integrations: [
    { id: "1", name: "mine", kind: "gitlab", ci_system: "gitlab", address: "https://git.test", status: "working", created: "2026-01-01T00:00:00Z", token_since: "2026-01-01T00:00:00Z" },
  ] } }));
  await page.goto(url + "/#/connections");
  const lost = [];
  await page.getByRole("button", { name: "Synchronise" }).press("Enter");
  await page.getByText("UCG copies from mine soon").waitFor();
  await settle(page);
  if (await focused(page) === "BODY") lost.push("Synchronise");
  await page.getByRole("button", { name: "Remove", exact: true }).press("Enter");
  await page.getByRole("button", { name: "Keep it" }).press("Enter");
  await settle(page);
  if (await focused(page) === "BODY") lost.push("Keep it");
  assert.deepEqual(lost, []);
});

test("a wrong name of an organisation is announced", async () => {
  const context = await browser.newContext({ ignoreHTTPSErrors: true });
  const page = await context.newPage();
  await page.goto(url);
  const field = page.getByLabel("Name of your organisation");
  await field.fill("not a name");
  await field.press("Enter"); // the focus is already in the field, so nothing reads it again
  await page.getByText("for example payments-team").waitFor();
  assert.ok(await page.locator("[role=alert], [role=status], [aria-live]").filter({ hasText: "payments-team" }).count() > 0);
});

test("what the browser remembered leads nowhere else", async () => {
  const context = await browser.newContext({ ignoreHTTPSErrors: true });
  const page = await context.newPage();
  const away = [];
  page.on("request", (r) => { if (!r.url().startsWith(url)) away.push(r.url()); });
  await page.goto(url);
  await page.evaluate(() => { localStorage.setItem("organisation", '"><img src=//evil.test/a>'); });
  await page.reload();
  await page.getByRole("button", { name: "Sign in" }).click();
  await page.getByText("for example payments-team").waitFor();
  assert.equal(await page.locator("img").count(), 0);
  assert.deepEqual(away, []);
  for (const wanted of ["javascript:alert(1)", "//evil.test/", "https://evil.test/#/", "#/../../auth/logout"]) {
    const p = await enter("approver");
    await p.evaluate((w) => sessionStorage.setItem("wanted", w), wanted);
    await p.goto(url + "/");
    await p.getByRole("navigation").waitFor();
    assert.ok(p.url().startsWith(url + "/"), p.url());
    await p.context().close();
  }
});

test("another website cannot frame the pages, take their program or change anything", async () => {
  const page = await enter("approver");
  const { id } = await help("release", { environment: "trial" });
  // The same site with another port: the browser sends the cookie along.
  const other = "https://127.0.0.1:1/";
  await page.route(other, (route) => route.fulfill({ contentType: "text/html", body:
    `<iframe name="f" src="${url}/"></iframe><form method="post" action="${url}/auth/logout"></form>
     <script src="${url}/assets/app.js" onload="window.got=1" onerror="window.got=0"></script>` }));
  await page.goto(other);
  await page.waitForFunction(() => window.got !== undefined);
  assert.equal(await page.evaluate(() => window.got), 0, "the program was loaded by another website");
  await settle(page);
  assert.equal(await page.frameLocator("iframe").locator("#app").count(), 0, "the pages are in a frame");
  await page.evaluate(([u, i]) => fetch(`${u}/api/v1/release-requests/${i}/approvals`,
    { method: "POST", mode: "no-cors", credentials: "include", body: '{"decision":"approve"}' }).catch(() => {}), [url, id]); // the answer is not for this website
  await Promise.all([page.waitForURL(url + "/auth/logout"), page.evaluate(() => document.forms[0].submit())]);
  await page.getByText("Another website sent this request").waitFor();
  const events = await help("events");
  assert.equal(events.filter((e) => e.action === "approved" && e.target.includes(id)).length, 0);
  for (const method of ["POST", "PUT", "DELETE", "OPTIONS", "PATCH"]) {
    const r = await page.request.fetch(url + "/assets/app.js", { method });
    assert.ok(r.status() >= 400 && !(await r.text()).includes("createRoot"), method + " " + r.status());
  }
});

test("a token does not come back with Back", async () => {
  const page = await enter("all-tenant-owner");
  await page.goto(url + "/#/connections");
  const add = page.getByRole("region", { name: "Add a connection" });
  await add.getByLabel(/^Token/).fill("typed-and-never-sent");
  await page.goto(url + "/auth/login/nobody");
  await page.goBack();
  await add.getByLabel(/^Token/).waitFor();
  assert.equal(await add.getByLabel(/^Token/).inputValue(), "");
  assert.ok(!page.url().includes("typed-and"));
});

// answer is a release as the API gives it.
const answer = (more = {}, decision = {}) => ({
  id: "rel_1", pipeline_key_id: "ci:main", assurance_level: 2, created: new Date().toISOString(), status: "waiting_approval",
  request: { project: "payments", environment: "trial", artifact: `registry.evil.example/x/payments.tar@sha256:${"a".repeat(64)}` },
  decision: { allow: true, policy_version: "1", mode: "enforce", min_level: 2, approvals: 2, approval_minutes: 60, obligations: ["HUMAN_APPROVAL"], ...decision },
  identity: { pipeline: "main", ci_system: "gitlab", issuer: "https://git.test", project: "7", branch: "refs/heads/main", pipeline_file: "x", run: "1", starter_claim: "user_login", starter: "Alice" }, ...more,
});
const shows = async (page, release) => {
  await page.unroute("**/api/v1/release-requests**");
  await page.unroute("**/api/v1/release-requests/**");
  await page.route("**/api/v1/release-requests**", (route) => route.fulfill({ json: { releases: [release] } }));
  await page.route("**/api/v1/release-requests/**", (route) => route.fulfill({ json: release }));
  await page.goto(url + "/#/me");
  await page.goto(url + "/#/releases/rel_1");
  await page.getByRole("heading", { name: "What was asked" }).waitFor();
};
const steps = async (page) => Object.fromEntries(await page.locator(".steps li").evaluateAll((l) => l.map((e) => [e.querySelector("b").textContent, e.className + ": " + e.querySelector("span").innerText])));
const count = (page, name) => page.getByRole("button", { name }).count();

test("who may not approve can still stop a release", async () => {
  const { id } = await help("release", { environment: "trial" });
  const page = await enter("starter");
  await page.goto(`${url}/#/releases/${id}`);
  await page.getByText("You started this run. Another person must approve it. You can still reject it.").waitFor();
  assert.equal(await count(page, "Approve release"), 0);
  await page.getByRole("button", { name: "Reject release" }).click();
  await page.getByText("Rejected").first().waitFor();
  const me = await page.evaluate(async () => (await fetch("/api/v1/me")).json());
  // Who approved already, in a release that needs another person.
  await shows(page, answer({ approvals: [{ event: 1, time: new Date().toISOString(), issuer: me.issuer, subject: me.subject }] }));
  assert.deepEqual([await count(page, "Approve release"), await count(page, "Reject release")], [0, 1]);
  await page.getByText("You approved this release.").waitFor();
  // The account is of another claim, or the same with other letters. The server refuses both.
  await shows(page, answer());
  for (const [account, text] of [["user_id:7", "UCG does not know your account"], ["user_login:ALICE", "You started this run"]]) {
    await page.route("**/api/v1/me", (route) => route.fulfill({ json: { ...me, accounts: { "https://git.test": account } } }));
    await page.reload();
    await page.getByText(text).waitFor();
    assert.deepEqual([await count(page, "Approve release"), await count(page, "Reject release")], [0, 1]);
  }
  // Another environment: nothing at all.
  await shows(page, answer({ request: { ...answer().request, environment: "sensitive" } }));
  assert.deepEqual([await count(page, "Approve release"), await count(page, "Reject release")], [0, 0]);
});

test("beside the button is exactly what a person approves", async () => {
  const page = await enter("approver");
  await shows(page, answer({ identity: undefined }));
  const form = await page.getByRole("form").innerText();
  assert.ok(form.includes("registry.evil.example/x/payments.tar@sha256:" + "a".repeat(64)), form);
});

test("a release is never shown better than it is", async () => {
  const page = await enter("approver");
  await shows(page, answer({ status: "succeeded", assurance_level: 1 }, { would_deny: true, mode: "observe", min_level: 3, reasons: ["the level is too low"], obligations: undefined }));
  let now = await steps(page);
  assert.match(now["Proof L1"], /^let/);
  assert.match(now.Policy, /^let: is against it; observe mode let it through/);
  await page.goto(url + "/#/releases");
  await page.getByRole("cell", { name: "Deployed against the policy (observe mode)" }).waitFor();
  // Two members with one account: the server waits for another person.
  const time = new Date().toISOString();
  const two = [1, 2].map((n) => ({ event: n, time, issuer: "i", subject: "p" + n }));
  await shows(page, answer({ approvals: two }));
  now = await steps(page);
  assert.match(now.Approval, /^wait: 2 people approved; 2 needed/);
  assert.match(now.Gateway, /^none: not reached/);
  await shows(page, answer({ approvals: two, status: "expired", reason: "not enough people approved this release in time; nothing was deployed" }));
  now = await steps(page);
  assert.doesNotMatch(now.Approval, /^done/);
  assert.match(now.Gateway, /^stop: Not deployed/);
  await shows(page, answer({ approvals: [two[0], { ...two[0], event: 3 }] })); // one person twice
  assert.match((await steps(page)).Approval, /1 person approved/);
  await shows(page, answer({ status: "denied", assurance_level: 1 }, { allow: false, obligations: undefined }));
  now = await steps(page);
  assert.match(now["Proof L1"] + now.Policy + now.Gateway, /^stop.*stop: refuses it.*none/s);
});

test("older events never mix with another beginning, and go when the right goes", async () => {
  const page = await enter("auditor");
  const event = (seq) => ({ seq, time: new Date().toISOString(), actor: "a", action: "x", target: "t", detail: "d" });
  const range = (a, b) => Array.from({ length: b - a + 1 }, (_, i) => event(a + i));
  let top = 200, slow, refuse = false;
  await page.route("**/api/v1/audit**", async (route) => {
    if (refuse) return route.fulfill({ status: 403, json: { error: { code: "NOT_ALLOWED", message: "your role does not allow this", correlation_id: "" } } });
    const before = Number(new URL(route.request().url()).searchParams.get("before") ?? 0);
    if (before && slow) await slow;
    const end = (before || top + 1) - 1;
    return route.fulfill({ json: { events: range(Math.max(1, end - 99), end), next_before: end > 100 ? end - 99 : 0 } });
  });
  const numbers = async () => (await page.locator("tbody td:first-child").allTextContents()).map(Number);
  await page.goto(url + "/#/audit");
  await page.getByText("There are older ones").waitFor();
  let go;
  slow = new Promise((ok) => { go = ok; });
  await page.getByRole("button", { name: "Load older events" }).click();
  top = 250; // new events came
  await page.getByRole("button", { name: "Refresh" }).click();
  await page.getByRole("cell", { name: "250", exact: true }).waitFor();
  slow = undefined;
  await page.getByRole("button", { name: "Load older events" }).click();
  await page.getByRole("cell", { name: "51", exact: true }).waitFor();
  go(); // the old answer comes after the new ones
  await settle(page);
  assert.equal((await numbers()).at(-1), 51);
  while (await count(page, "Load older events")) { await page.getByRole("button", { name: "Load older events" }).click(); await settle(page); }
  assert.deepEqual(await numbers(), Array.from({ length: 250 }, (_, i) => 250 - i));
  refuse = true;
  await page.getByRole("button", { name: "Refresh" }).click();
  await page.getByRole("alert").waitFor();
  assert.deepEqual(await numbers(), []);
});
