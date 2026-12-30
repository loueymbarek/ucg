import { type ReactNode, useRef, useState } from "react";
import { change, get, Problem } from "./api.ts";
import type { Me, Release } from "./contract.ts";
import { mayAnswer, rights, whyNot } from "./rights.ts";
import { asProblem, End, Facts, Heading, type Part, Refresh, sentence, Text, Time, Trouble, useLoad, usePages } from "./ui.tsx";

const words: Record<Release["status"], [string, Mark]> = {
  denied: ["Refused by the policy", "stop"],
  waiting_approval: ["Waits for approval", "wait"],
  rejected: ["Rejected", "stop"],
  pending: ["Waits for the gateway", "wait"],
  deploying: ["Deploying", "wait"],
  succeeded: ["Deployed", "done"],
  failed: ["Deployment failed", "stop"],
  unknown: ["Result unknown", "stop"],
  expired: ["Not deployed", "stop"],
};

type Mark = "done" | "let" | "wait" | "stop" | "none"; // let: only the mode let it pass
type Step = { name: string; mark: Mark; text: ReactNode };

const proof = ["nothing", "a registered key", "a verified identity", "an identity that the CI system confirmed"];

// people counts who approved. The server decides whether they are enough: two members can be one person.
const people = (r: Release): number => new Set(r.approvals?.map((a) => a.issuer + " " + a.subject)).size;

// steps is the way of a release through UCG, up to the place where it is now or where it was stopped.
function steps(r: Release): Step[] {
  const d = r.decision;
  const needed = d.approvals ?? 0;
  const low = r.assurance_level < (d.min_level ?? 0);
  const waits = d.obligations?.includes("HUMAN_APPROVAL") ?? false;
  const reached = d.allow && !["waiting_approval", "rejected", "denied"].includes(r.status);
  const list: Step[] = [
    { name: "Asked", mark: "done", text: <>by <Pipeline of={r} />, <Time at={r.created} /></> },
    {
      name: `Proof L${r.assurance_level}`,
      mark: !low ? "done" : d.allow ? "let" : "stop",
      text: <>{proof[r.assurance_level] ?? "unknown"}{d.min_level !== undefined && `; this environment needs L${d.min_level}`}</>,
    },
    {
      name: "Policy",
      mark: d.would_deny ? "let" : d.allow ? "done" : "stop",
      text: <>{d.would_deny ? `is against it; ${d.mode ?? "observe"} mode let it through` : d.allow ? waits ? "allows it when people approve" : "allows it" : "refuses it"}{d.reasons?.map((x) => <span key={x} className="line"><Text>{x}</Text></span>)}</>,
    },
  ];
  if (waits) {
    const n = people(r);
    list.push({
      name: "Approval",
      // One that ended can have ended here or at the gateway. Its reason, above the steps, says it.
      mark: r.status === "expired" ? "none" : reached ? "done" : r.status === "waiting_approval" ? "wait" : "stop",
      text: `${n} ${n === 1 ? "person" : "people"} approved; ${needed} needed`,
    });
  }
  const [text, mark] = words[r.status];
  list.push({ name: "Gateway", mark: reached ? mark : "none", text: reached ? text : "not reached" });
  return list;
}

function Pipeline({ of: r }: { of: Release }): ReactNode {
  const name = r.pipeline_key_id.startsWith("ci:") ? r.pipeline_key_id.slice(3) : r.pipeline_key_id;
  return <>{r.pipeline_key_id.startsWith("ci:") ? "pipeline " : "key "}<Text code>{name}</Text></>;
}

// Way is the small picture of the steps. The words beside it say the same.
function Way({ of: r }: { of: Release }): ReactNode {
  return <span className="way" aria-hidden="true">{steps(r).map((s) => <i key={s.name} className={s.mark} />)}</span>;
}

export function Status({ of: r }: { of: Release }): ReactNode {
  const [text, mark] = words[r.status];
  return <><span className={`status ${mark}`}>{text}</span>{r.decision.would_deny && <span className="against"> against the policy ({r.decision.mode ?? "observe"} mode)</span>}</>;
}

const link = (r: Release): string => "#/releases/" + encodeURIComponent(r.id);

// file returns the last part of the artifact without its digest. The page of the release has everything.
const file = (artifact: string): string => (artifact.split("@sha256:")[0] ?? "").replace(/^file:/, "").split("/").at(-1) || artifact;

function Table({ list, label }: { list: readonly Release[]; label: string }): ReactNode {
  return (
    <div className="scroll" role="region" aria-label={label} tabIndex={0}>
      <table>
        <thead><tr><th scope="col">Release</th><th scope="col">Project</th><th scope="col">Environment</th><th scope="col">Asked</th><th scope="col">State</th></tr></thead>
        <tbody>
          {list.map((r) => (
            <tr key={r.id}>
              <th scope="row"><a href={link(r)}><Text>{file(r.request.artifact)}</Text><span className="id" translate="no">{r.id.slice(-8)}</span></a></th>
              <td><Text>{r.request.project}</Text></td>
              <td><Text>{r.request.environment}</Text></td>
              <td className="nowrap"><Time at={r.created} /></td>
              <td><Way of={r} /><Status of={r} /></td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

type List = { releases: readonly Release[] };
const page = 50;

async function read(next: string): Promise<Part<Release>> {
  const { releases } = await get<List>(`release-requests?limit=${page}` + (next && "&before=" + encodeURIComponent(next)));
  return { list: releases, next: releases.length < page ? "" : releases.at(-1)?.id ?? "" };
}

export function Releases(): ReactNode {
  const { first, all, more, busy, end, grown, problem } = usePages(read, "releases");
  return (
    <>
      <Heading tools={<Refresh of={first} />}>Releases</Heading>
      <Trouble problem={first.problem} />
      {first.data && all.length === 0 && <p className="empty">No release yet. A pipeline asks for one with the <code>ucg</code> command.</p>}
      {all.length > 0 && <Table list={all} label="Releases, newest first" />}
      <Trouble problem={problem} />
      {all.length > 0 && !end && <button type="button" onClick={more} aria-disabled={busy}>{busy ? "Loading…" : "Show older releases"}</button>}
      {end && grown && <End>These are all releases.</End>}
    </>
  );
}

const longest = 24 * 60 * 60 * 1000; // a release waits at most one day for people
const mostPages = 20;

// waiting reads all releases that can still wait, not only the newest.
async function waiting(): Promise<{ list: Release[]; complete: boolean }> {
  const list: Release[] = [];
  let before = "";
  let newest = 0; // the clock of this computer can be wrong, so only times of the server are compared
  for (let n = 0; n < mostPages; n++) {
    const { releases } = await get<List>("release-requests?limit=100" + (before && "&before=" + encodeURIComponent(before)));
    list.push(...releases.filter((r) => r.status === "waiting_approval"));
    const last = releases.at(-1);
    newest ||= Date.parse(releases[0]?.created ?? "");
    if (!last || releases.length < 100 || newest - Date.parse(last.created) > longest) return { list, complete: true };
    before = last.id;
  }
  return { list, complete: false };
}

export function Approvals({ me }: { me: Me }): ReactNode {
  const of = useLoad(waiting, "approvals");
  const mine = of.data?.list.filter((r) => whyNot(me, r) === "") ?? [];
  const others = of.data?.list.filter((r) => whyNot(me, r) !== "") ?? [];
  return (
    <>
      <Heading tools={<Refresh of={of} />}>Approvals</Heading>
      <Trouble problem={of.problem} />
      {of.data && !of.data.complete && <p className="notice warn">There are very many releases, so older ones that wait may be missing here. Open them from their pipeline.</p>}
      {of.data && mine.length === 0 && <p className="empty">No release waits for you.</p>}
      {mine.length > 0 && <Table list={mine} label="Releases that wait for you" />}
      {others.length > 0 && <><h2>Other people must answer these</h2><Table list={others} label="Releases that wait for others" /></>}
    </>
  );
}

// warnings lists what a person should know before they approve.
function warnings(r: Release): string[] {
  const list: string[] = [];
  const c = r.cross_check;
  if (r.assurance_level < 2) list.push("Only a registered key asked for this. UCG does not know which run or which code it was.");
  if (r.decision.would_deny) list.push(`The environment is in ${r.decision.mode ?? "observe"} mode. In enforce mode, UCG would not allow this release like this.`);
  if (c && !c.confirmed) list.push("The CI system did not confirm this run: " + (c.detail ?? "no reason"));
  list.push(...(c?.warnings ?? []));
  if ((r.decision.approvals ?? 0) > 0 && !r.identity?.starter) list.push("UCG does not know who started the run. Make sure that it was not you.");
  return list;
}

export function OneRelease({ me, id }: { me: Me; id: string }): ReactNode {
  const of = useLoad(() => get<Release>("release-requests/" + encodeURIComponent(id)), id);
  const r = of.data;
  const status = useRef<HTMLParagraphElement>(null);
  if (!r) return <><Heading tools={<Refresh of={of} />}>Release</Heading>{of.problem ? <Trouble problem={of.problem} /> : <p role="status">Loading…</p>}</>;
  const q = r.request;
  const i = r.identity;
  const warn = warnings(r);
  return (
    <>
      <Heading key={r.id} tools={<Refresh of={of} />}><Text>{file(q.artifact)}</Text> to <Text>{q.environment}</Text></Heading>
      <Trouble problem={of.problem} />
      <p className="lead" role="status" ref={status} tabIndex={-1}><Status of={r} />{r.reason && <>: <Text>{r.reason}</Text></>}</p>
      <ol className="steps">
        {steps(r).map((s) => <li key={s.name} className={s.mark}><b>{s.name}</b><span>{s.text}</span></li>)}
      </ol>
      {warn.length > 0 && (
        <section className="notice warn" aria-labelledby="warnings">
          <h2 id="warnings">{r.status === "waiting_approval" ? "Know before you approve" : "Warnings"}</h2>
          <ul>{warn.map((w) => <li key={w}><Text>{sentence(w)}</Text></li>)}</ul>
        </section>
      )}
      {r.status === "waiting_approval" && <Answer me={me} release={r} warned={warn.length > 0} done={(sent) => { if (sent) status.current?.focus(); of.again(); }} />}
      <h2>What was asked</h2>
      <Facts of={[
        ["Artifact", <Text code>{q.artifact}</Text>],
        ["Project", <Text>{q.project}</Text>],
        ["Environment", <Text>{q.environment}</Text>],
        ["Commit", q.commit && <Text code>{q.commit}</Text>],
        ["Run", q.run_id && <Text code>{q.run_id}</Text>],
        ...Object.entries(q.params ?? {}).map(([k, v]): [string, ReactNode] => ["Parameter " + k, <Text code>{v}</Text>]),
        ["Policy", <Text code>{r.decision.policy_version}</Text>],
        ["Mode", r.decision.mode],
        ["Release ID", <Text code>{r.id}</Text>],
      ]} />
      {i && (
        <>
          <h2>What the pipeline proved</h2>
          <Facts of={[
            ["CI system", <><Text>{i.ci_system}</Text> at <Text code>{i.issuer}</Text></>],
            ["Repository", <Text code>{i.project}</Text>],
            ["Branch", <Text code>{i.branch}</Text>],
            ["Pipeline file", <Text code>{i.pipeline_file}</Text>],
            ["Run", <Text code>{i.run}</Text>],
            ["Commit", i.commit && <Text code>{i.commit}</Text>],
            ["Started by", i.starter && <Text code>{`${i.starter_claim ?? ""}:${i.starter}`}</Text>],
          ]} />
        </>
      )}
      {r.cross_check && (
        <>
          <h2>What the CI system said</h2>
          <Facts of={[
            ["Answer", r.cross_check.confirmed ? "It confirmed the run" : <>Not confirmed: <Text>{r.cross_check.detail}</Text></>],
            ["Asked at", <Time at={r.cross_check.time} />],
            ["Commit", r.cross_check.commit && <Text code>{r.cross_check.commit}</Text>],
          ]} />
        </>
      )}
      {r.approvals && r.approvals.length > 0 && (
        <>
          <h2>Answers of people</h2>
          <ul className="answers">
            {r.approvals.map((a) => (
              <li key={a.event}>
                <Text code>{a.subject}</Text>{a.subject === me.subject && a.issuer === me.issuer && " (you)"}, <Time at={a.time} />
                {a.comment && <q><Text>{a.comment}</Text></q>}
              </li>
            ))}
          </ul>
        </>
      )}
      {rights(me).audit && <p><a href={"#/audit?find=" + encodeURIComponent(r.id)}>Show its audit events</a></p>}
    </>
  );
}

function Answer({ me, release: r, warned, done }: { me: Me; release: Release; warned: boolean; done: (sent: boolean) => void }): ReactNode {
  const form = useRef<HTMLFormElement>(null);
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState<Problem>();
  const no = whyNot(me, r);
  if (!mayAnswer(me, r)) return <p className="notice">{no}</p>;
  const until = new Date(Date.parse(r.created) + (r.decision.approval_minutes ?? 0) * 60_000).toISOString();
  const send = async (decision: "approve" | "reject"): Promise<void> => {
    if (busy || !form.current) return;
    const fields = new FormData(form.current);
    if (decision === "approve" && warned && !fields.get("read")) {
      setProblem(new Problem(0, "READ", "Read the warnings and tick the box before you approve"));
      form.current.querySelector<HTMLInputElement>("[name=read]")?.focus();
      return;
    }
    setBusy(true);
    setProblem(undefined);
    let sent = false;
    try {
      const comment = String(fields.get("comment") ?? "").trim();
      await change<Release>(me, "POST", `release-requests/${encodeURIComponent(r.id)}/approvals`, { decision, ...(comment && { comment }) });
      sent = true;
    } catch (x) {
      setProblem(asProblem(x));
    }
    setBusy(false);
    done(sent); // also after a refusal: somebody else can have answered
  };
  return (
    // Only a button answers. Enter in a field does nothing: somebody who writes "do not deploy this" must not approve.
    <form ref={form} className="answer" onSubmit={(e) => e.preventDefault()} aria-labelledby="answer">
      <h2 id="answer">Your answer</h2>
      <p>Your answer is for exactly this file. Without enough approvals, UCG does not deploy it after <Time at={until} />.</p>
      <Facts of={[
        ["Artifact", <Text code>{r.request.artifact}</Text>],
        ["Goes to", <><Text>{r.request.environment}</Text>, project <Text>{r.request.project}</Text></>],
        ["Repository", r.identity && <><Text code>{r.identity.project}</Text> at <Text code>{r.identity.issuer}</Text></>],
        ["Branch", r.identity && <Text code>{r.identity.branch}</Text>],
        ["Commit", (r.cross_check?.commit || r.identity?.commit || r.request.commit) && <Text code>{r.cross_check?.commit || r.identity?.commit || r.request.commit}</Text>],
      ]} />
      {no && <p className="notice">{no} You can still reject it.</p>}
      <label>Reason (optional, everybody who reads the audit record sees it)<input name="comment" maxLength={500} autoComplete="off" /></label>
      {warned && !no && <label className="check"><input type="checkbox" name="read" />I read the warnings above</label>}
      <Trouble problem={problem} />
      <div className="buttons">
        {!no && <button type="button" className="main" aria-disabled={busy} onClick={() => void send("approve")}>{busy ? "Sending…" : "Approve release"}</button>}
        <button type="button" className="danger" aria-disabled={busy} onClick={() => void send("reject")}>Reject release</button>
      </div>
    </form>
  );
}
