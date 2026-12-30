import { type ReactNode, useCallback, useEffect, useRef, useState } from "react";
import { Problem } from "./api.ts";

// Branches, comments and answers of CI systems are chosen by others. React shows them as text and never as part of
// the page. Characters that hide something or turn the reading direction are written out, so that a name
// cannot look like another one.
const hidden = /(?! )[\p{C}\p{Z}\p{Default_Ignorable_Code_Point}\u2800]/gu;
export const clear = (s: string): string => s.replace(hidden, (c) => `[U+${(c.codePointAt(0) ?? 0).toString(16).toUpperCase().padStart(4, "0")}]`);

export function Text({ children, code = false }: { children: string | undefined; code?: boolean }): ReactNode {
  const text = clear(children ?? "");
  return code ? <code translate="no">{text}</code> : <bdi>{text}</bdi>;
}

const format = new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit", timeZoneName: "short" });
export function Time({ at }: { at: string | undefined }): ReactNode {
  const d = new Date(at ?? "");
  if (Number.isNaN(d.getTime()) || d.getUTCFullYear() < 2000) return "never";
  return <time dateTime={d.toISOString()} title={d.toISOString()}>{format.format(d)}</time>;
}

export type Loaded<T> = { data: T | undefined; problem: Problem | undefined; busy: boolean; again: () => void };

// useLoad reads something when the page opens and when a person asks. Never by itself: each question
// keeps the session alive, and a session without use must end.
export function useLoad<T>(load: () => Promise<T>, key: string): Loaded<T> {
  const [state, set] = useState<{ key: string; data?: T; problem?: Problem; busy: boolean }>({ key, busy: true });
  const last = useRef(0);
  const current = useRef(load);
  current.current = load;
  const again = useCallback(() => {
    const mine = ++last.current;
    set((s) => (s.key === key ? { ...s, busy: true } : { key, busy: true }));
    current.current().then(
      (data) => { if (mine === last.current) set({ key, data, busy: false }); },
      (e: unknown) => {
        if (mine !== last.current) return;
        const problem = asProblem(e);
        // When UCG only did not answer, what the page has stays, with the message. After a refusal it goes.
        const keep = problem.status === 0 || problem.status >= 500;
        set((s) => ({ key, ...(keep && s.key === key && s.data !== undefined ? { data: s.data } : {}), problem, busy: false }));
      },
    );
  }, [key]);
  useEffect(() => {
    again();
    return () => { last.current++; };
  }, [again]);
  const now: { data?: T; problem?: Problem; busy: boolean } = state.key === key ? state : { busy: true };
  return { data: now.data, problem: now.problem, busy: now.busy, again };
}

export type Part<T> = { list: readonly T[]; next: string }; // next is empty at the end

// usePages reads a list, and its older parts when a person asks. An older part belongs to the first one that it was
// read after: when the list was read again since, or is gone, it is not shown.
export function usePages<T>(read: (next: string) => Promise<Part<T>>, key: string): { first: Loaded<Part<T>>; all: readonly T[]; more: () => void; busy: boolean; end: boolean; grown: boolean; problem: Problem | undefined } {
  type Older = Part<T> & { of: Part<T> | undefined; busy: boolean; problem?: Problem };
  const first = useLoad(() => read(""), key);
  const [saved, set] = useState<Older>({ of: undefined, list: [], next: "", busy: false });
  const start = first.data;
  const current = useRef(start);
  current.current = start;
  const older: Older = start && saved.of === start ? saved : { of: start, list: [], next: start?.next ?? "", busy: false };
  const more = (): void => {
    if (!start || older.busy || !older.next) return;
    const { list, next } = older;
    const put = (o: Older): void => { if (current.current === start) set(o); };
    put({ of: start, list, next, busy: true });
    read(next).then(
      (p) => put({ of: start, list: [...list, ...p.list], next: p.next, busy: false }),
      (e: unknown) => put({ of: start, list, next, busy: false, problem: asProblem(e) }),
    );
  };
  return { first, all: start ? [...start.list, ...older.list] : [], more, busy: older.busy, end: !older.next, grown: older.list.length > 0, problem: older.problem };
}

export const asProblem = (e: unknown): Problem => (e instanceof Problem ? e : new Problem(0, "PAGE", "This page has a mistake. Refresh it."));

export function Trouble({ problem }: { problem: Problem | undefined }): ReactNode {
  if (!problem) return null;
  return (
    <div className="notice bad" role="alert">
      <p><Text>{sentence(problem.message)}</Text></p>
      {problem.number && <p className="small">Error number for your administrator: <Text code>{problem.number}</Text></p>}
    </div>
  );
}

export const sentence = (s: string): string => s.charAt(0).toUpperCase() + s.slice(1) + (/[.!?]$/.test(s) ? "" : ".");

export function Heading({ children, tools }: { children: ReactNode; tools?: ReactNode }): ReactNode {
  const h = useRef<HTMLHeadingElement>(null);
  // A new page is announced, and the keyboard continues at its start.
  useEffect(() => {
    h.current?.focus();
    document.title = `${h.current?.textContent ?? ""} - UCG`;
  }, []);
  return <div className="heading"><h1 ref={h} tabIndex={-1}>{children}</h1>{tools}</div>;
}

// End is what comes after the last page of a list. The button that was used is gone, so the keyboard continues here.
export function End({ children }: { children: string }): ReactNode {
  const p = useRef<HTMLParagraphElement>(null);
  useEffect(() => p.current?.focus(), []);
  return <p ref={p} tabIndex={-1}>{children}</p>;
}

export function Refresh({ of }: { of: Loaded<unknown> }): ReactNode {
  return <button type="button" className="quiet" onClick={of.again}>{of.busy ? "Loading…" : "Refresh"}</button>;
}

export function Facts({ of }: { of: [string, ReactNode][] }): ReactNode {
  return <dl className="facts">{of.map(([name, value]) => value ? <div key={name}><dt>{name}</dt><dd>{value}</dd></div> : null)}</dl>;
}
