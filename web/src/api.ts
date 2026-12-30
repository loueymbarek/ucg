import type { Error as Answer, Me } from "./contract.ts";

// Problem is an answer that is not what a page asked for.
export class Problem extends Error {
  readonly status: number;
  readonly code: string;
  readonly number: string;
  constructor(status: number, code: string, message: string, number = "") {
    super(message);
    this.status = status;
    this.code = code;
    this.number = number;
  }
}

// What the pages do when the session ended, or when the browser has the session of another person now.
let onSession: (why: "ended" | "changed") => void = () => {};
export function watchSession(f: typeof onSession): void {
  onSession = f;
}

async function call<T>(method: string, path: string, body?: unknown): Promise<T> {
  const sent = method !== "GET";
  let res: Response;
  try {
    res = await fetch("/api/v1/" + path, {
      method,
      credentials: "same-origin",
      redirect: "error",
      cache: "no-store",
      ...(body === undefined ? {} : { body: JSON.stringify(body), headers: { "Content-Type": "application/json" } }),
    });
  } catch {
    throw new Problem(0, "NO_ANSWER", sent
      ? "UCG did not answer. It may have done this. Refresh the page and look before you try again."
      : "UCG did not answer. Check your network, then try again.");
  }
  let value: unknown;
  try {
    value = await res.json();
  } catch {
    throw new Problem(res.status, "NOT_UNDERSTOOD", sent
      ? "The answer of UCG was cut off. It may have done this. Refresh the page and look before you try again."
      : "The answer was not understood. Try again.");
  }
  if (res.ok) return value as T;
  const e = (value as Partial<Answer>).error;
  if (res.status === 401) onSession("ended");
  throw new Problem(res.status, e?.code ?? "UNKNOWN", e?.message ?? "UCG refused this.", e?.correlation_id);
}

export const get = <T>(path: string): Promise<T> => call<T>("GET", path);

export const same = (a: Me, b: Me): boolean =>
  a.organisation === b.organisation && a.issuer === b.issuer && a.subject === b.subject;

// change sends something that changes UCG. Another window can have signed in another person since the page was
// shown, and nobody should act in the name of somebody else by mistake.
export async function change<T>(me: Me, method: "POST" | "PUT" | "DELETE", path: string, body?: unknown): Promise<T> {
  if (!same(me, await get<Me>("me"))) {
    onSession("changed");
    throw new Problem(0, "OTHER_PERSON", "Another person signed in with this browser. Nothing was sent.");
  }
  return call<T>(method, path, body);
}
