// Unapproved task scope rows: the worker's egress stays closed until an operator
// promotes each one through POST /api/tasks/{id}/scope.
import type { AssetInterceptRule, TaskScopeRow } from "@/lib/types";

export type ScopeApproval = {
  key: string;
  kind: TaskScopeRow["kind"];
  value: string;
  label: string;
  inherited: boolean;
  // The pattern of an enabled task allow rule that already opens egress for this
  // row; approving the row would change nothing, so it is not counted as pending.
  coveredBy?: string;
};

// Only kinds the worker's egress allowlist reads (company, domain, ip/cidr) return a
// target; approving an icp or keyword row would hide the banner without opening egress.
export function scopeApprovalTarget(row: TaskScopeRow): { kind: TaskScopeRow["kind"]; value: string } | null {
  switch (row.kind) {
    case "company":
      return (row.company_id ?? 0) > 0 ? { kind: row.kind, value: String(row.company_id) } : null;
    case "root_domain":
    case "subdomain":
      return row.domain ? { kind: row.kind, value: row.domain } : null;
    case "ip":
    case "cidr":
      return row.net ? { kind: row.kind, value: row.net } : null;
    default:
      // icp and keyword rows never open egress, so approving them would only hide the banner.
      return null;
  }
}

// Egress is granted only by an approved, unexpanded row of THIS task (db/task_scope_egress.go);
// an approved row inherited from a source task grants nothing, so it must not mask a pending
// own row. A key approved here still clears identical inherited rows from the list, and so
// does an approved ip/cidr or domain row whose egress already admits the target
// (approvedRowCovering): approving it again would open nothing new.
export function pendingScopeApprovals(
  rows: TaskScopeRow[],
  taskId: string,
  allowRules: AssetInterceptRule[] = [],
): ScopeApproval[] {
  const ownTaskID = Number(taskId);
  const approved = new Set<string>();
  const approvedTargets: { kind: TaskScopeRow["kind"]; value: string }[] = [];
  for (const row of rows) {
    if (row.task_id !== ownTaskID || row.approved_by_operator !== true || row.expanded === true) continue;
    const target = scopeApprovalTarget(row);
    if (!target) continue;
    approved.add(`${target.kind}:${target.value}`);
    approvedTargets.push(target);
  }
  const seen = new Set<string>();
  const pending: ScopeApproval[] = [];
  for (const row of rows) {
    if (row.approved_by_operator === true) continue;
    const target = scopeApprovalTarget(row);
    if (!target) continue;
    const key = `${target.kind}:${target.value}`;
    if (approved.has(key) || seen.has(key)) continue;
    if (approvedRowCovering(target, approvedTargets)) continue;
    seen.add(key);
    pending.push({
      key,
      kind: target.kind,
      value: target.value,
      label: [row.domain, row.net, row.value, row.company_name].find(Boolean) ?? target.value,
      inherited: row.task_id !== ownTaskID,
      coveredBy: allowRuleCovering(target, allowRules),
    });
  }
  return pending;
}

// The worker's egress allowlist also takes every enabled task allow rule
// (server/sandbox.go taskSandboxRunInfo): exact_domain and domain_suffix as a
// domain, which the proxy matches with its subdomains (sandbox/policy.go
// domainAllowed), and exact_ip and cidr as an address range. allowRuleCovering
// returns the pattern of the first such rule that already admits the target, so
// the banner does not ask for an approval that would open nothing new.
export function allowRuleCovering(
  target: { kind: TaskScopeRow["kind"]; value: string },
  rules: AssetInterceptRule[],
): string | undefined {
  for (const rule of rules) {
    if (!rule.enabled || rule.action !== "allow") continue;
    const pattern = rule.pattern.trim().toLowerCase();
    if (!pattern) continue;
    switch (target.kind) {
      case "root_domain":
      case "subdomain": {
        if (rule.kind !== "exact_domain" && rule.kind !== "domain_suffix") break;
        const domain = pattern.replace(/^\*\./, "").replace(/^\./, "").replace(/\.$/, "");
        const host = target.value.trim().toLowerCase().replace(/\.$/, "");
        if (domain && (host === domain || host.endsWith(`.${domain}`))) return rule.pattern;
        break;
      }
      case "ip":
      case "cidr":
        if (rule.kind !== "exact_ip" && rule.kind !== "cidr") break;
        if (cidrContains(pattern, target.value.trim().toLowerCase())) return rule.pattern;
        break;
      default:
        break;
    }
  }
  return undefined;
}

// approvedRowCovering reports whether an approved own scope row already opens egress
// for target. The worker's allowlist reads approved ip and cidr rows alike as an
// address range, and approved root_domain and subdomain rows as a domain the proxy
// matches with its subdomains (db/task_scope_egress.go, sandbox/policy.go
// domainAllowed). So an unapproved ip row 203.0.113.7/32 is covered by an approved
// cidr row with the same net, and api.example.com by an approved example.com row.
export function approvedRowCovering(
  target: { kind: TaskScopeRow["kind"]; value: string },
  approved: { kind: TaskScopeRow["kind"]; value: string }[],
): boolean {
  for (const row of approved) {
    switch (target.kind) {
      case "root_domain":
      case "subdomain": {
        if (row.kind !== "root_domain" && row.kind !== "subdomain") break;
        const domain = row.value.trim().toLowerCase().replace(/\.$/, "");
        const host = target.value.trim().toLowerCase().replace(/\.$/, "");
        if (domain && (host === domain || host.endsWith(`.${domain}`))) return true;
        break;
      }
      case "ip":
      case "cidr":
        if (row.kind !== "ip" && row.kind !== "cidr") break;
        if (cidrContains(row.value.trim().toLowerCase(), target.value.trim().toLowerCase())) return true;
        break;
      default:
        break;
    }
  }
  return false;
}

// cidrContains reports whether the address or range inner lies inside outer.
// IPv4 is compared numerically; IPv6 only matches the same text.
function cidrContains(outer: string, inner: string): boolean {
  const o = parseV4Prefix(outer);
  const i = parseV4Prefix(inner);
  if (!o || !i) return outer === inner || outer === inner.replace(/\/128$/, "");
  if (i.bits < o.bits) return false;
  if (o.bits === 0) return true;
  const mask = o.bits === 32 ? 0xffffffff : (~0 << (32 - o.bits)) >>> 0;
  return (o.addr & mask) >>> 0 === (i.addr & mask) >>> 0;
}

function parseV4Prefix(s: string): { addr: number; bits: number } | null {
  const [ip, len] = s.split("/");
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  let addr = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part) || Number(part) > 255) return null;
    addr = (addr * 256 + Number(part)) >>> 0;
  }
  const bits = len === undefined ? 32 : Number(len);
  if (!Number.isInteger(bits) || bits < 0 || bits > 32) return null;
  return { addr, bits };
}
