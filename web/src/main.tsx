import "./app.css";
import { Component, type FormEvent, type ReactNode, useEffect, useRef, useState } from "react";
import { createRoot } from "react-dom/client";
import { get, Problem, same, watchSession } from "./api.ts";
import { Audit } from "./audit.tsx";
import { Connections } from "./connections.tsx";
import type { Me } from "./contract.ts";
import { Approvals, OneRelease, Releases } from "./releases.tsx";
import { rights } from "./rights.ts";
import { asProblem, Heading, Text, Time, Trouble } from "./ui.tsx";

type Place = { page: string; id: string; query: URLSearchParams };

function place(): Place {
  const [path = "", query = ""] = location.hash.replace(/^#\/?/, "").split("?");
  const [page = "", id = ""] = path.split("/");
  try {
    return { page, id: decodeURIComponent(id), query: new URLSearchParams(query) };
  } catch {
    return { page: "?", id: "", query: new URLSearchParams() };
  }
}

type State = { is: "asking" } | { is: "out"; why: string } | { is: "in"; me: Me } | { is: "trouble"; problem: Problem };

function App(): ReactNode {
  const [state, set] = useState<State>({ is: "asking" });
  const [at, go] = useState(place);
  const shown = useRef<Me>(undefined);
  useEffect(() => {
    const ask = (): void => {
      get<Me>("me").then(
        (me) => {
          // The role can change at any time. Another person begins with fresh pages.
          if (shown.current && !same(shown.current, me)) location.reload();
          if (!shown.current) comeBack();
          shown.current = me;
          set((s) => (s.is === "in" && JSON.stringify(s.me) === JSON.stringify(me) ? s : { is: "in", me }));
        },
        (e: unknown) => {
          const problem = asProblem(e);
          if (problem.status === 401) return; // watchSession did it
          // A short trouble of the network does not take the page away.
          set((s) => (s.is === "in" ? s : { is: "trouble", problem }));
        },
      );
    };
    watchSession((why) => {
      if (why === "changed") location.reload();
      set((s) => ({ is: "out", why: s.is === "in" ? "Your session has ended. Sign in again to continue on this page." : s.is === "out" ? s.why : "" }));
    });
    const moved = (): void => go(place());
    const back = (): void => { if (document.visibilityState === "visible") ask(); };
    const again = (e: PageTransitionEvent): void => { if (e.persisted) ask(); };
    ask();
    addEventListener("hashchange", moved);
    addEventListener("pageshow", again); // the browser kept the page, and somebody can have signed out since
    addEventListener("focus", ask); // two windows side by side are both visible all the time
    document.addEventListener("visibilitychange", back);
    return () => {
      removeEventListener("hashchange", moved);
      removeEventListener("pageshow", again);
      removeEventListener("focus", ask);
      document.removeEventListener("visibilitychange", back);
    };
  }, []);
  switch (state.is) {
    case "asking": return <main id="main"><p role="status">Loading…</p></main>;
    case "trouble": return <main id="main"><Heading>UCG is not available now</Heading><Trouble problem={state.problem} /><p>Releases are not affected by these pages.</p><button type="button" onClick={() => location.reload()}>Try again</button></main>;
    case "out": return <SignIn why={state.why} />;
    case "in": return <Inside me={state.me} at={at} />;
  }
}

const remembered = "organisation";
const recall = (): string => { try { return localStorage.getItem(remembered) ?? ""; } catch { return ""; } };
const remember = (name: string): void => { try { localStorage.setItem(remembered, name); } catch { /* then a person types it again */ } };

// The provider sends people back to the first page. This window then opens the page that they wanted.
const wanted = "wanted";
const leave = (): void => { try { sessionStorage.setItem(wanted, location.hash); } catch { /* then they begin at the first page */ } };
function comeBack(): void {
  try {
    const hash = sessionStorage.getItem(wanted);
    sessionStorage.removeItem(wanted);
    if (hash?.startsWith("#/") && !location.hash) location.replace(hash);
  } catch { /* the first page is good too */ }
}

function SignIn({ why }: { why: string }): ReactNode {
  const [wrong, setWrong] = useState(false);
  const enter = (e: FormEvent<HTMLFormElement>): void => {
    e.preventDefault();
    const name = String(new FormData(e.currentTarget).get("organisation") ?? "").trim().toLowerCase();
    if (!/^[a-z0-9-]{1,63}$/.test(name)) {
      setWrong(true);
      e.currentTarget.querySelector("input")?.focus();
      return;
    }
    remember(name);
    leave();
    location.assign("/auth/login/" + name);
  };
  return (
    <main id="main" className="door">
      <Heading>Sign in to UCG</Heading>
      {why && <p className="notice warn" role="alert">{why}</p>}
      <form onSubmit={enter} noValidate>
        <label>Name of your organisation<input name="organisation" defaultValue={recall()} autoComplete="organization" spellCheck={false} autoCapitalize="none" aria-invalid={wrong} aria-describedby="hint" /></label>
        {wrong && <p className="notice bad" role="alert">Use small letters, digits and hyphens, for example payments-team.</p>}
        <p id="hint" className="small">Your administrator knows it.</p>
        <button className="main">Sign in</button>
      </form>
      <p className="small">You enter your password only at the identity provider of your organisation, never here.</p>
    </main>
  );
}

function Inside({ me, at }: { me: Me; at: Place }): ReactNode {
  const may = rights(me);
  useEffect(() => remember(me.organisation), [me.organisation]);
  const pages: [string, string, boolean][] = [["releases", "Releases", may.releases], ["approvals", "Approvals", may.approve], ["connections", "Connections", may.connections], ["audit", "Audit record", may.audit]];
  const open = pages.filter(([, , ok]) => ok);
  const page = at.page || (open[0]?.[0] ?? "me");
  const show = (): ReactNode => {
    if (page === "me") return <You me={me} />;
    const known = pages.find(([name]) => name === page);
    if (!known) return <><Heading>There is no such page</Heading><p>Choose one in the menu.</p></>;
    // Without the right, the page asks nothing: each refused request would be in the audit record.
    if (!known[2]) return <><Heading>{known[1]}</Heading><p className="notice">Your role does not allow this page. An owner of your organisation can change your role.</p></>;
    switch (page) {
      case "releases": return at.id ? <OneRelease key={at.id} me={me} id={at.id} /> : <Releases />;
      case "approvals": return <Approvals me={me} />;
      case "connections": return <Connections me={me} />;
      default: return <Audit key={at.query.get("find") ?? ""} find={at.query.get("find") ?? ""} />;
    }
  };
  return (
    <>
      <button type="button" className="skip" onClick={() => document.querySelector<HTMLElement>("#main h1")?.focus()}>Go to the content</button>
      <header>
        <a className="logo" href="#/" translate="no">UCG</a>
        {open.length > 0 && <nav aria-label="Pages">
          <ul>{open.map(([name, title]) => <li key={name}><a href={"#/" + name} aria-current={page === name ? (at.id ? "true" : "page") : undefined}>{title}</a></li>)}</ul>
        </nav>}
        <div className="who">
          <a href="#/me" aria-current={page === "me" ? "page" : undefined}><Text>{me.name || me.subject}</Text><span><Text>{me.organisation}</Text></span></a>
          <form method="post" action="/auth/logout"><button className="quiet">Sign out</button></form>
        </div>
      </header>
      <main id="main" key={page}>{show()}</main>
    </>
  );
}

function You({ me }: { me: Me }): ReactNode {
  return (
    <>
      <Heading>Your account</Heading>
      {!me.role && <p className="notice warn">You have no role yet, so you see nothing. Give the ID below to an owner of your organisation.</p>}
      <dl className="facts">
        <div><dt>Name</dt><dd>{me.name ? <Text>{me.name}</Text> : "not known"}</dd></div>
        <div><dt>ID</dt><dd><Text code>{me.subject}</Text></dd></div>
        <div><dt>Organisation</dt><dd><Text>{me.organisation}</Text></dd></div>
        <div><dt>Role</dt><dd>{me.role || "none"}</dd></div>
        <div><dt>Projects</dt><dd>{me.all_projects ? "all" : <Text>{me.projects?.join(", ") || "none"}</Text>}</dd></div>
        <div><dt>May approve</dt><dd><Text>{me.approves?.join(", ") || "nothing"}</Text></dd></div>
        {Object.entries(me.accounts ?? {}).map(([issuer, account]) => <div key={issuer}><dt>Account at <Text>{issuer}</Text></dt><dd><Text code>{account}</Text></dd></div>)}
        <div><dt>Signed in</dt><dd><Time at={me.signed_in_at} /></dd></div>
        <div><dt>Session ends</dt><dd><Time at={me.session_ends_at} />, or after 30 minutes without use</dd></div>
      </dl>
    </>
  );
}

// Guard shows a message in place of an empty page when these pages have a mistake.
class Guard extends Component<{ children: ReactNode }, { broken: boolean }> {
  override state = { broken: false };
  static getDerivedStateFromError(): { broken: boolean } { return { broken: true }; }
  override render(): ReactNode {
    return this.state.broken ? <main id="main"><h1>This page has a mistake</h1><p>If you just answered or changed something, UCG may have done it. Refresh the page and look before you try again.</p></main> : this.props.children;
  }
}

createRoot(document.getElementById("app") as HTMLElement).render(<Guard><App /></Guard>);
