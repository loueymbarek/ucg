import { type FormEvent, type ReactNode, useEffect, useRef, useState } from "react";
import { change, get, Problem } from "./api.ts";
import type { Integration, Me, NewToken } from "./contract.ts";
import { rights } from "./rights.ts";
import { asProblem, Facts, Heading, Refresh, Text, Time, Trouble, useLoad } from "./ui.tsx";

const words: Record<Integration["status"], [string, "done" | "wait" | "stop"]> = {
  not_checked: ["Not checked yet", "wait"],
  working: ["Works", "done"],
  token_refused: ["Token refused", "stop"],
  not_reachable: ["Not reachable", "stop"],
  needs_token: ["Needs a new token", "stop"],
  policy_expired: ["The policy has expired", "stop"],
  removed: ["Removed", "wait"],
};

export function Connections({ me }: { me: Me }): ReactNode {
  const of = useLoad(async () => (await get<{ integrations: readonly Integration[] }>("integrations")).integrations, "connections");
  const [said, say] = useState("");
  const manage = rights(me).manage;
  const live = of.data?.filter((c) => c.status !== "removed") ?? [];
  const gone = of.data?.filter((c) => c.status === "removed") ?? [];
  const status = useRef<HTMLParagraphElement>(null);
  // The form that was used can be gone, so the keyboard continues at the message.
  const done = (text: string): void => { say(text); status.current?.focus(); of.again(); };
  return (
    <>
      <Heading tools={<Refresh of={of} />}>Connections</Heading>
      <p>With a connection, UCG can ask a CI system about its runs. The token can only read, and is never shown again.</p>
      <p role="status" ref={status} tabIndex={-1} className={said ? "notice good" : "nothing"}>{said}</p>
      <Trouble problem={of.problem} />
      {of.data && live.length === 0 && <p className="empty">No connection yet.{manage ? " Add the first one below." : " An owner of the organisation can add one."}</p>}
      {live.map((c) => <Connection key={c.id} me={me} of={c} done={done} />)}
      {manage && of.data && <Add me={me} done={done} />}
      {gone.length > 0 && (
        <>
          <h2>Removed</h2>
          <ul className="answers">{gone.map((c) => <li key={c.id}><Text>{c.name}</Text>, <Time at={c.removed} />. Its copies are deleted after <Time at={c.deleted_after} />.</li>)}</ul>
        </>
      )}
    </>
  );
}

function Connection({ me, of: c, done }: { me: Me; of: Integration; done: (text: string) => void }): ReactNode {
  const [open, setOpen] = useState<"" | "token" | "remove">("");
  const removeButton = useRef<HTMLButtonElement>(null);
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState<Problem>();
  const [text, mark] = words[c.status];
  const path = "integrations/" + encodeURIComponent(c.id);
  const run = async (what: () => Promise<unknown>, after: string): Promise<void> => {
    if (busy) return;
    setBusy(true);
    setProblem(undefined);
    try {
      await what();
      setOpen("");
      done(after);
    } catch (e) {
      setProblem(asProblem(e));
    }
    setBusy(false);
  };
  return (
    <section className="connection" aria-label={"Connection " + c.name}>
      <h2><Text>{c.name}</Text> <span className={`status ${mark}`}>{text}</span></h2>
      {c.detail && <p><Text>{c.detail}</Text></p>}
      <Facts of={[
        ["CI system", <><Text>{c.ci_system}</Text>, {c.kind === "github" ? "GitHub" : "GitLab"}</>],
        ["The token goes to", <Text code>{c.address}</Text>],
        ["Last copy", <Time at={c.copied} />],
        ["Token since", <Time at={c.token_since} />],
        ["Messages", c.messages_since ? <>accepted since <Time at={c.messages_since} /></> : "not accepted"],
      ]} />
      {rights(me).manage && (
        <div className="buttons">
          <button type="button" aria-disabled={busy} onClick={() => void run(() => change(me, "POST", path + "/sync"), `UCG copies from ${c.name} soon. Refresh in a minute.`)}>Synchronise</button>
          <button type="button" aria-expanded={open === "token"} aria-disabled={busy} onClick={() => { if (busy) return; setProblem(undefined); setOpen(open === "token" ? "" : "token"); }}>Change token</button>
          <button type="button" ref={removeButton} aria-expanded={open === "remove"} className="danger" aria-disabled={busy} onClick={() => { if (busy) return; setProblem(undefined); setOpen(open === "remove" ? "" : "remove"); }}>Remove</button>
        </div>
      )}
      {open === "token" && (
        <Secret kind={c.kind} busy={busy} button="Save new token" send={(s) => run(() => change(me, "PUT", path + "/token", s), `The token of ${c.name} is changed.`)} fail={setProblem} />
      )}
      {open === "remove" && (
        <div className="notice bad">
          <p>UCG deletes the token now. Releases of <Text>{c.ci_system}</Text> then reach only level L2, so environments that need L3 refuse them.</p>
          <div className="buttons">
            <button type="button" className="danger" aria-disabled={busy} onClick={() => void run(() => change(me, "DELETE", path), `${c.name} is removed.`)}>Remove this connection</button>
            <button type="button" aria-disabled={busy} onClick={() => { setOpen(""); removeButton.current?.focus(); }}>Keep it</button>
          </div>
        </div>
      )}
      <Trouble problem={problem} />
    </section>
  );
}

// Secret asks for a token. The fields are not in the state of React, and they are empty after each try.
function Secret({ kind, busy, button, send, fail, children }: {
  kind: Integration["kind"]; busy: boolean; button: string; children?: ReactNode;
  send: (s: NewToken, form: FormData) => Promise<void>; fail: (p: Problem) => void;
}): ReactNode {
  const form = useRef<HTMLFormElement>(null);
  const first = useRef<HTMLInputElement>(null);
  useEffect(() => { if (!children) first.current?.focus(); }, [children]);
  const submit = async (e: FormEvent<HTMLFormElement>): Promise<void> => {
    e.preventDefault();
    if (busy) return;
    const f = new FormData(e.currentTarget);
    const text = (name: string): string => String(f.get(name) ?? "").trim();
    let secret: NewToken;
    if (kind === "github") {
      const key = f.get("key");
      if (!(key instanceof File) || key.size === 0 || key.size > 16_384) {
        fail(new Problem(0, "FILE", "Choose the private key file that GitHub made (.pem)"));
        return;
      }
      secret = { app: { app_id: text("app"), installation_id: text("installation"), private_key: await key.text() } };
    } else {
      secret = { token: text("token") };
    }
    await send(secret, f);
    for (const x of form.current?.querySelectorAll<HTMLInputElement>("[data-secret]") ?? []) x.value = "";
  };
  return (
    <form ref={form} onSubmit={(e) => void submit(e)} className="fields" autoComplete="off">
      {children}
      {kind === "gitlab"
        ? <label>Token that can only read (scope read_api)<input ref={first} name="token" type="password" data-secret="" required autoComplete="new-password" spellCheck={false} /></label>
        : (
          <>
            <label>App ID<input ref={first} name="app" required inputMode="numeric" autoComplete="off" /></label>
            <label>Installation ID<input name="installation" required inputMode="numeric" autoComplete="off" /></label>
            <label>Private key file of the App<input name="key" type="file" data-secret="" accept=".pem" required /></label>
          </>
        )}
      <div className="buttons"><button className="main" aria-disabled={busy}>{busy ? "Checking the token…" : button}</button></div>
    </form>
  );
}

function Add({ me, done }: { me: Me; done: (text: string) => void }): ReactNode {
  const [kind, setKind] = useState<Integration["kind"]>("gitlab");
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState<Problem>();
  const [round, setRound] = useState(0);
  const send = async (secret: NewToken, form: FormData): Promise<void> => {
    if (busy) return;
    setBusy(true);
    setProblem(undefined);
    const name = String(form.get("name") ?? "").trim();
    try {
      const c = await change<Integration>(me, "POST", "integrations", { name, ci_system: String(form.get("system") ?? "").trim(), ...secret });
      setRound(round + 1);
      done(`${c.name} is added. Its token goes only to ${c.address}.`);
    } catch (e) {
      setProblem(asProblem(e));
    }
    setBusy(false);
  };
  return (
    <section aria-labelledby="add">
      <h2 id="add">Add a connection</h2>
      <Secret key={round} kind={kind} busy={busy} button="Add connection" send={send} fail={setProblem}>
        <fieldset>
          <legend>Kind</legend>
          {(["gitlab", "github"] as const).map((k) => (
            <label key={k} className="check"><input type="radio" name="kind" value={k} checked={kind === k} onChange={() => { setKind(k); setProblem(undefined); }} />{k === "gitlab" ? "GitLab, with a token" : "GitHub, with an App"}</label>
          ))}
        </fieldset>
        <label>Name (small letters, digits and hyphens)<input name="name" required pattern="[a-z0-9\-]+" maxLength={63} autoComplete="off" spellCheck={false} /></label>
        <label>CI system, as it is named in the signed policy<input name="system" required autoComplete="off" spellCheck={false} aria-describedby="where" /></label>
        <p id="where" className="small">The signed policy decides to which address the token goes. Nobody can change that here.</p>
      </Secret>
      <Trouble problem={problem} />
    </section>
  );
}
