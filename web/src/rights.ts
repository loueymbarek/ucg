import type { Me, Release } from "./contract.ts";

// What the pages show. The server decides again, and its table is in internal/roles.
export type Rights = { releases: boolean; approve: boolean; audit: boolean; connections: boolean; manage: boolean };

export function rights(me: Me): Rights {
  const is = (...roles: Me["role"][]): boolean => roles.includes(me.role);
  const all = me.all_projects === true;
  const some = all || (me.projects?.length ?? 0) > 0;
  return {
    releases: some && is("tenant-owner", "security-admin", "security-analyst", "platform-engineer", "developer", "auditor"),
    approve: some && is("tenant-owner", "security-admin", "platform-engineer"),
    audit: all && is("tenant-owner", "security-admin", "auditor"),
    connections: all && is("tenant-owner", "security-admin"),
    manage: all && is("tenant-owner"),
  };
}

// mayAnswer says whether this person may reject a release that waits. Who started the run, or approved it already, still may.
export const mayAnswer = (me: Me, r: Release): boolean =>
  rights(me).approve && me.approves?.includes(r.request.environment) === true;

// whyNot says why this person cannot approve a release that waits, or nothing. The rules are those of internal/store/approval.go.
export function whyNot(me: Me, r: Release): string {
  if (!rights(me).approve) return "Your role does not approve releases.";
  if (!mayAnswer(me, r)) return "An owner did not give you the right to approve this environment.";
  if (r.approvals?.some((a) => a.issuer === me.issuer && a.subject === me.subject)) return "You approved this release. Another person must approve it too.";
  const i = r.identity;
  if (!i?.starter) return "";
  const claim = (i.starter_claim ?? "") + ":";
  const account = me.accounts?.[i.issuer] ?? "";
  if (!account.startsWith(claim)) return "UCG does not know your account in this CI system, so it cannot tell whether you started this run. Ask an owner to add it.";
  if (account.slice(claim.length).toLowerCase() === i.starter.toLowerCase()) return "You started this run. Another person must approve it.";
  return "";
}
