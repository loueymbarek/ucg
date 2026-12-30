// The pages in a real browser, with a real server of the lab. ./scripts/web-check.sh starts it, through
// TestBrowser of internal/lab, which also gives the addresses.
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { after, afterEach, before, beforeEach, test } from "node:test";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright-core";

const url = process.env.UCG_URL;
const axe = await readFile(fileURLToPath(import.meta.resolve("axe-core/axe.min.js")), "utf8");
let browser;
let bad; // what the browser complained about
before(async () => { browser = await chromium.launch({ executablePath: process.env.UCG_CHROME }); });
after(() => browser?.close());
beforeEach(() => { bad = []; });
afterEach(async (t) => {
  for (const page of browser.contexts().flatMap((c) => c.pages())) {
    if (process.env.UCG_SHOTS && t.passed === false) console.log("the page was:", page.url(), await page.locator("body").innerText().catch(() => ""));
    await page.close();
  }
});

const help = async (what, q = {}) => {
  const res = await fetch(`${process.env.UCG_HELP}/${what}`, { method: "POST", body: JSON.stringify(q) });
  assert.equal(res.status, 200);
  return (await res.json()).answer;
};

const open = async (size = { width: 1280, height: 900 }) => {
  const context = await browser.newContext({ ignoreHTTPSErrors: true, viewport: size, reducedMotion: "reduce" });
  const page = await context.newPage();
  page.setDefaultTimeout(15_000);
  page.on("pageerror", (e) => bad.push("error: " + e.message));
  page.on("console", (m) => { if (m.type() === "error" && !/status of (401|403|400|409)/.test(m.text())) bad.push(m.text()); });
  page.on("dialog", (d) => { bad.push("a dialog: " + d.message()); void d.dismiss(); });
  page.on("request", (r) => { if (!r.url().startsWith(url)) bad.push("asked " + r.url()); });
  return page;
};

// enter signs a person in the way a person does it. The provider of the lab asks no password.
const enter = async (subject, { name = "", at = "", size } = {}) => {
  await help("person", { subject, name });
  const page = await open(size);
  await page.goto(url + "/" + at);
  await page.getByLabel("Name of your organisation").fill("lab-org");
  const others = bad;
  bad = []; // the page of the provider is another website
  await page.getByRole("button", { name: "Sign in" }).click();
  await page.getByRole("button", { name: "Sign out" }).waitFor();
  bad = others;
  return page;
};
const heading = (page, name) => page.getByRole("heading", { level: 1, name }).waitFor();
const goTo = async (page, name) => { await page.getByRole("navigation").getByRole("link", { name }).click(); await heading(page, name); };
const release = async (page, id) => { await page.goto(`${url}/#/releases/${id}`); await page.getByText(id, { exact: true }).waitFor(); };

// accessible runs the automatic checks for WCAG 2.2 AA. They find only a part of all mistakes.
const accessible = async (page, where) => {
  await page.evaluate(axe);
  const found = await page.evaluate(() => globalThis.axe.run(document, { runOnly: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"] }));
  assert.deepEqual(found.violations.map((v) => `${where}: ${v.id}: ${v.nodes.map((n) => n.target).join(" ")}`), []);
  const wide = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  assert.ok(wide <= 0, `${where}: the page is ${wide} pixels too wide`);
};
const quiet = () => assert.deepEqual(bad, []);

test("sign in, look around, sign out", async () => {
  const page = await enter("developer");
  await heading(page, "Releases");
  assert.deepEqual(await page.getByRole("navigation").getByRole("link").allTextContents(), ["Releases"]);
  await page.getByRole("link", { name: /Amira/ }).click();
  await heading(page, "Your account");
  await page.getByText("developer", { exact: true }).first().waitFor();
  await page.getByRole("button", { name: "Sign out" }).click();
  await heading(page, "You are signed out of UCG");
  await page.goBack(); // the old page must not show anything any more
  await heading(page, "Sign in to UCG");
  assert.equal(await page.getByText("Amira").count(), 0);
  // Some browsers keep a whole page and show it again. Chromium does not keep these, so the event is made here.
  const kept = await enter("developer");
  await heading(kept, "Releases");
  const other = await kept.context().newPage();
  await other.goto(url);
  await other.getByRole("button", { name: "Sign out" }).click();
  await heading(other, "You are signed out of UCG");
  await kept.evaluate(() => dispatchEvent(new PageTransitionEvent("pageshow", { persisted: true })));
  await heading(kept, "Sign in to UCG");
  assert.equal(await kept.getByText("Amira").count(), 0);
  quiet();
});

test("each role sees its pages, and asks for nothing that is refused", async () => {
  await help("release", { environment: "trial" });
  const pages = { approver: ["Releases", "Approvals"], auditor: ["Releases", "Audit record"], billing: [], "all-tenant-owner": ["Releases", "Approvals", "Connections", "Audit record"],
    "all-security-admin": ["Releases", "Approvals", "Connections", "Audit record"], "all-security-analyst": ["Releases"], stranger: [] };
  const count = async () => (await help("events")).filter((e) => e.action === "refused" || e.action === "more refusals, not saved").length;
  const refused = await count();
  for (const [person, want] of Object.entries(pages)) {
    const page = await enter(person);
    assert.deepEqual(await page.getByRole("navigation").getByRole("link").allTextContents(), want, person);
    for (const name of want) await goTo(page, name);
    for (const at of ["releases", "approvals", "connections", "audit"]) {
      await page.goto(`${url}/#/${at}`);
      await page.getByRole("heading", { level: 1 }).waitFor();
      if (!want.some((w) => w.toLowerCase().startsWith(at))) await page.getByText("Your role does not allow this page").waitFor();
      await page.waitForLoadState("networkidle");
    }
    await page.context().close();
  }
  assert.equal(await count(), refused, "the pages asked for something that the role cannot do");
  quiet();
});

test("a person approves a release, after the warnings", async () => {
  await help("rules", { direct: "yes" });
  const { id } = await help("release", { environment: "trial" });
  const starter = await enter("starter", { at: "#/releases/" + id });
  await starter.getByText("You started this run. Another person must approve it.").waitFor();
  assert.equal(await starter.getByRole("button", { name: "Approve release" }).count(), 0);

  const page = await enter("approver");
  await goTo(page, "Approvals");
  await page.locator(`a[href="#/releases/${id}"]`).click();
  await page.getByText(/can push .*without/i).first().waitFor();
  await accessible(page, "a release that waits");
  await page.getByLabel(/^Reason/).fill("tested on <b>staging</b>");
  await page.getByRole("button", { name: "Approve release" }).click();
  await page.getByRole("alert").getByText("Read the warnings and tick the box").waitFor();
  await page.getByLabel("I read the warnings above").check();
  await page.getByRole("button", { name: "Approve release" }).click();
  await page.getByText("Waits for the gateway").first().waitFor();
  await page.getByText("tested on <b>staging</b>").waitFor();
  assert.equal(await page.getByRole("button", { name: "Approve release" }).count(), 0);
  await help("gateway");
  await page.getByRole("button", { name: "Refresh" }).click();
  await page.getByText("Deployed", { exact: true }).first().waitFor();
  await help("rules");
  quiet();
});

test("two people answer at once", async () => {
  const { id } = await help("release", { environment: "trial" });
  const [a, b] = [await enter("approver"), await enter("boss")];
  for (const p of [a, b]) { await release(p, id); await p.getByLabel("I read the warnings above").check(); }
  await a.getByRole("button", { name: "Reject release" }).click();
  await a.getByText("Rejected").first().waitFor();
  await b.getByRole("button", { name: "Approve release" }).click();
  await b.getByText("Rejected").first().waitFor(); // and nothing that looks like an approval
  assert.equal(await b.getByRole("button", { name: "Approve release" }).count(), 0);
  quiet();
});

test("nobody acts in the name of another person", async () => {
  const { id } = await help("release", { environment: "trial" });
  const page = await enter("approver");
  await release(page, id);
  await page.getByLabel("I read the warnings above").check();
  await help("person", { subject: "boss" });
  const other = await page.context().newPage();
  await other.goto(url + "/auth/login/lab-org");
  await other.getByRole("navigation").waitFor();
  await page.getByRole("button", { name: "Approve release" }).click();
  await page.getByText(/^boss|Amira/).first().waitFor();
  await page.waitForLoadState("networkidle");
  const events = await help("events");
  assert.equal(events.filter((e) => e.action === "approved" && e.target.includes(id)).length, 0);
  quiet();
});

test("text from outside is only text", async () => {
  const nasty = `<img src=x onerror=alert(1)><script>alert(2)</script>"'\`{{7*7}}\u202Egnp.exe\u200B`;
  await help("record", { text: nasty });
  const page = await enter("all-tenant-owner", { name: nasty });
  await goTo(page, "Audit record");
  await page.getByRole("cell").first().waitFor();
  const numbers = (await page.locator("tbody td:first-child").allTextContents()).map(Number);
  assert.deepEqual(numbers, numbers.toSorted((a, b) => b - a), "not the newest first");
  await page.getByLabel("Find words in the events below").fill("onerror=alert(1)");
  await page.getByRole("cell", { name: /<img src=x onerror=alert\(1\)><script>alert\(2\)<\/script>.*\[U\+202E\]gnp\.exe\[U\+200B\]/ }).waitFor();
  assert.equal(await page.locator("img, #app script, iframe").count(), 0);
  for (const at of ["#/releases/" + encodeURIComponent(nasty), "#/releases/..%2F..%2Fme", "#/audit?find=" + encodeURIComponent(nasty), "#/" + nasty, "#/releases/%", "#/__proto__", "#javascript:alert(1)"]) {
    await page.goto(url + "/" + at);
    await page.getByRole("heading", { level: 1 }).waitFor();
    await page.waitForLoadState("networkidle");
  }
  // The rules of the browser hold when a page has a mistake: no program from text, and nothing goes to another website.
  bad = [];
  const held = await page.evaluate(async () => {
    const tries = {
      html: () => { document.body.insertAdjacentHTML("beforeend", "<b>x</b>"); },
      eval: () => { (0, eval)("1"); },
      fetch: () => fetch("https://example.com/"),
    };
    const out = [];
    await new Promise((ok) => setTimeout(ok)); // the test tool itself may use eval
    for (const [name, f] of Object.entries(tries)) try { await f(); out.push(name); } catch { /* refused */ }
    return out;
  });
  assert.deepEqual(held, []);
});

test("connections: add, change the token, remove, and never show a token", async () => {
  const token = process.env.UCG_OTHER_TOKEN;
  const page = await enter("all-tenant-owner");
  const seen = [];
  page.on("response", async (r) => { if (r.url().includes("/api/")) seen.push(await r.text().catch(() => "")); });
  await goTo(page, "Connections");
  const add = page.getByRole("region", { name: "Add a connection" });
  await add.getByLabel(/^Name/).fill("second");
  await add.getByLabel(/^CI system/).fill("nowhere");
  await add.getByLabel(/^Token/).fill(token);
  await add.getByRole("button", { name: "Add connection" }).click();
  await add.getByRole("alert").waitFor();
  assert.equal(await add.getByLabel(/^Token/).inputValue(), "", "the token stays in the page");
  assert.equal(await add.getByLabel(/^Name/).inputValue(), "second");
  await accessible(page, "connections, with an error");
  const one = page.getByRole("region", { name: "Connection main" });
  await one.getByRole("button", { name: "Synchronise" }).click();
  await page.getByRole("status").getByText("UCG copies from main soon").waitFor();
  await one.getByRole("button", { name: "Change token" }).click();
  await one.getByLabel(/^Token/).fill("wrong-token-wrong-token");
  await one.getByRole("button", { name: "Save new token" }).click();
  await one.getByRole("alert").waitFor();
  await one.getByLabel(/^Token/).fill(token);
  await one.getByRole("button", { name: "Save new token" }).click();
  await page.getByRole("status").getByText("The token of main is changed").waitFor();
  await one.getByRole("button", { name: "Remove", exact: true }).click();
  await one.getByRole("button", { name: "Keep it" }).click();
  await one.getByRole("button", { name: "Remove", exact: true }).click();
  await one.getByRole("button", { name: "Remove this connection" }).click();
  await page.getByRole("status").getByText("main is removed").waitFor();
  await add.getByLabel(/^CI system/).fill("gitlab");
  await add.getByLabel(/^Token/).fill(token);
  await add.getByRole("button", { name: "Add connection" }).click();
  await page.getByRole("region", { name: "Connection second" }).waitFor();
  const everything = seen.join() + await page.content() + await page.evaluate(() => JSON.stringify([localStorage, sessionStorage, location.href, [...document.querySelectorAll("input")].map((i) => i.value)]));
  assert.ok(seen.length > 5 && !everything.includes(token) && !everything.includes("wrong-token"), "a token is in an answer or in the page");
  // An admin sees them, and cannot change them.
  const admin = await enter("all-security-admin", { at: "#/connections" });
  await admin.getByRole("region", { name: "Connection second" }).waitFor();
  assert.equal(await admin.locator("main").getByRole("button").count(), 1); // Refresh
  quiet();
});

test("everything works with the keyboard", async () => {
  const { id } = await help("release", { environment: "trial" });
  const page = await enter("approver");
  const tab = async (want) => {
    for (let n = 0; n < 40; n++) {
      await page.keyboard.press("Tab");
      const now = await page.evaluate(() => { const e = document.activeElement; return { text: e?.getAttribute("href") ?? e?.getAttribute("name") ?? e?.textContent ?? "", ring: getComputedStyle(e).outlineStyle }; });
      if (now.text.includes(want)) { assert.notEqual(now.ring, "none", want + " has no visible focus"); return; }
    }
    assert.fail("the keyboard does not reach " + want);
  };
  await page.evaluate(() => document.activeElement?.blur());
  await tab("#/approvals");
  await page.keyboard.press("Enter");
  await heading(page, "Approvals");
  assert.equal(await page.evaluate(() => document.activeElement?.tagName), "H1");
  await tab("#/releases/" + id);
  await page.keyboard.press("Enter");
  await page.getByRole("button", { name: "Approve release" }).waitFor();
  await tab("read");
  await page.keyboard.press("Space");
  await tab("Reject release");
  await page.keyboard.press("Enter");
  await page.getByText("Rejected").first().waitFor();
  quiet();
});

test("the pages are accessible, also on a small screen", async () => {
  await help("release", { environment: "production" });
  for (const size of [{ width: 1280, height: 900 }, { width: 320, height: 640 }]) {
    const out = await open(size);
    await out.goto(url);
    await heading(out, "Sign in to UCG");
    await out.getByRole("button", { name: "Sign in" }).click();
    await out.getByText("for example payments-team").waitFor();
    await accessible(out, "sign in");
    const page = await enter("all-tenant-owner", { size });
    for (const name of ["Releases", "Approvals", "Connections", "Audit record"]) {
      await goTo(page, name);
      await page.waitForLoadState("networkidle");
      await accessible(page, `${name} at ${size.width}`);
      if (process.env.UCG_SHOTS) await page.screenshot({ path: `${process.env.UCG_SHOTS}/${name}-${size.width}.png`, fullPage: true });
    }
    await goTo(page, "Releases");
    for (const n of [0, -1]) {
      await page.getByRole("row").getByRole("link").nth(n).click();
      await page.getByRole("heading", { name: "What was asked" }).waitFor();
      await accessible(page, `a release at ${size.width}`);
      if (process.env.UCG_SHOTS) await page.screenshot({ path: `${process.env.UCG_SHOTS}/release${n}-${size.width}.png`, fullPage: true });
      await page.goBack();
      await heading(page, "Releases");
    }
  }
  quiet();
});

// Last, because it moves the clock of the server.
test("a session without use ends, and the page asks to sign in again", async () => {
  const page = await enter("approver");
  await goTo(page, "Releases");
  // The page asks nothing by itself: that would keep the session alive.
  let asked = 0;
  page.on("request", () => { asked++; });
  await page.waitForLoadState("networkidle");
  asked = 0;
  await page.clock.install();
  await page.clock.runFor("29:00");
  assert.equal(asked, 0);
  await help("later", { time: "31m" });
  await page.getByRole("button", { name: "Refresh" }).click();
  await page.getByText("Your session has ended").waitFor();
  assert.equal(await page.getByRole("table").count(), 0);
  await page.getByRole("button", { name: "Sign in" }).click();
  await heading(page, "Releases");
  assert.match(page.url(), /#\/releases$/);
});
