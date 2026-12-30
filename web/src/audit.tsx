import { type ReactNode, useState } from "react";
import { get } from "./api.ts";
import type { AuditEvent } from "./contract.ts";
import { clear, End, Heading, type Part, Refresh, Text, Time, Trouble, usePages } from "./ui.tsx";

// The API gives the newest events with the oldest of them first.
async function read(next: string): Promise<Part<AuditEvent>> {
  const p = await get<{ events: readonly AuditEvent[]; next_before: number }>("audit?limit=100" + (next && "&before=" + next));
  return { list: p.events.toReversed(), next: p.next_before > 0 ? String(p.next_before) : "" };
}

export function Audit({ find }: { find: string }): ReactNode {
  const [text, setText] = useState(find);
  const { first, all, more, busy, end, grown, problem } = usePages(read, "audit");
  const words = text.toLowerCase().split(/\s+/).filter(Boolean);
  const shown = all.filter((e) => {
    const line = clear([e.seq, e.time, e.actor, e.action, e.target, e.detail].join(" ")).toLowerCase();
    return words.every((w) => line.includes(w));
  });
  const change = (value: string): void => {
    setText(value);
    // The address keeps the search, for a bookmark or a colleague.
    history.replaceState(null, "", "#/audit" + (value && "?find=" + encodeURIComponent(value)));
  };
  return (
    <>
      <Heading tools={<Refresh of={first} />}>Audit record</Heading>
      <label className="search">Find words in the events below<input type="search" name="find" value={text} onChange={(e) => change(e.target.value)} autoComplete="off" spellCheck={false} /></label>
      <Trouble problem={first.problem} />
      {first.data && (
        <p role="status">
          {words.length > 0 ? `${shown.length} of the newest ${all.length} events have these words.` : `The newest ${all.length} events.`}
          {!end ? " There are older ones that are not searched yet." : " This is the whole record."}
        </p>
      )}
      {shown.length > 0 && (
        <div className="scroll" role="region" aria-label="Audit events, newest first" tabIndex={0}>
          <table className="audit">
            <thead><tr><th scope="col">No.</th><th scope="col">Time</th><th scope="col">Who</th><th scope="col">Did</th><th scope="col">To</th><th scope="col">Details</th></tr></thead>
            <tbody>
              {shown.map((e) => (
                <tr key={`${e.seq} ${e.action}`}>
                  <td>{e.seq}</td>
                  <td className="nowrap"><Time at={e.time} /></td>
                  <td><Text>{e.actor}</Text></td>
                  <td><Text>{e.action}</Text></td>
                  <td><Text>{e.target}</Text></td>
                  <td><Text>{e.detail}</Text></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <Trouble problem={problem} />
      {!end && <button type="button" onClick={more} aria-disabled={busy}>{busy ? "Loading…" : "Load older events"}</button>}
      {end && grown && <End>These are all events.</End>}
    </>
  );
}
