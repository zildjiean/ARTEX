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
// A wider ip/cidr grant counts only when the sandbox enforces it as written: a
// grant overlapping a range a backend refuses (private, loopback, documentation,
// NAT64, mapped) hides only rows with exactly its net.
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
      case "cidr": {
        if (row.kind !== "ip" && row.kind !== "cidr") break;
        const pending = parseScopeNetwork(target.value);
        const grant = parseScopeNetwork(row.value);
        if (pending === null || grant === null) break;
        // The same net: approving the row again opens nothing new, whatever the
        // sandbox does with it.
        if (sameNetwork(grant, pending)) return true;
        // A wider grant hides the row only where the sandbox enforces it as
        // written (enforceableGrant, as upstream's scopeGrantCovers).
        const enforceable = enforceableGrant(row.value);
        if (enforceable !== null && networkContains(enforceable, pending)) return true;
        break;
      }
      default:
        break;
    }
  }
  return false;
}

// Address parsing below is ported from upstream BaaRai/ARTEX (63a281f5, a7464a3a)
// so the banner reads IPv4 and IPv6 the way the server and the proxy do, and an
// unparsable value never hides a row (fail closed).

// canonicalIPv4 returns the dotted form of a valid IPv4 address. Go's
// net.ParseIP rejects leading zeros, so they are rejected here too rather than
// writing a value the server would refuse.
function canonicalIPv4(addr: string): string | null {
  const parts = addr.split(".");
  if (parts.length !== 4) return null;
  const octets = parts.map((part) => (/^(0|[1-9]\d{0,2})$/.test(part) ? Number(part) : Number.NaN));
  if (octets.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return octets.join(".");
}

// parseIPv6 expands an IPv6 address (including a dotted IPv4 tail) into eight
// 16-bit groups, or returns null when the text is not a valid address.
function parseIPv6(addr: string): number[] | null {
  if (!addr.includes(":")) return null;
  const halves = addr.trim().toLowerCase().split("::");
  if (halves.length > 2) return null;
  const parseGroups = (text: string, allowIPv4: boolean): number[] | null => {
    if (text === "") return [];
    const out: number[] = [];
    const parts = text.split(":");
    for (let i = 0; i < parts.length; i++) {
      const part = parts[i];
      if (part.includes(".")) {
        // An embedded IPv4 address is only valid as the final 32 bits.
        if (!allowIPv4 || i !== parts.length - 1) return null;
        const v4 = canonicalIPv4(part);
        if (!v4) return null;
        const [a, b, c, d] = v4.split(".").map(Number);
        out.push((a << 8) | b, (c << 8) | d);
      } else {
        if (!/^[0-9a-f]{1,4}$/.test(part)) return null;
        out.push(Number.parseInt(part, 16));
      }
    }
    return out;
  };
  if (halves.length === 1) {
    const groups = parseGroups(halves[0], true);
    return groups && groups.length === 8 ? groups : null;
  }
  const head = parseGroups(halves[0], false);
  const tail = parseGroups(halves[1], true);
  if (!head || !tail) return null;
  const missing = 8 - head.length - tail.length;
  if (missing < 1) return null;
  return [...head, ...Array<number>(missing).fill(0), ...tail];
}

// formatIPv6 writes the lowercase form PostgreSQL returns for a cidr: the
// longest run of zeros is compressed (RFC 5952) and an IPv4-mapped address is

type ScopeNetwork = { family: 4 | 6; bytes: number[]; bits: number; mapped: boolean };

function maskedBytes(bytes: number[], bits: number): number[] {
  const masked = [...bytes];
  const wholeBytes = Math.floor(bits / 8);
  const remaining = bits % 8;
  if (remaining !== 0) masked[wholeBytes] &= (0xff << (8 - remaining)) & 0xff;
  masked.fill(0, Math.ceil(bits / 8));
  return masked;
}

// Parse the address forms PostgreSQL can return for task_scope.net. Coverage is
// checked on bytes so IPv4 and IPv6 stay separate, as they do in netip.Prefix.
function parseScopeNetwork(value: string): ScopeNetwork | null {
  const v = value.trim();
  const slash = v.lastIndexOf("/");
  if (slash !== v.indexOf("/")) return null;
  const address = slash < 0 ? v : v.slice(0, slash);
  const prefix = slash < 0 ? null : v.slice(slash + 1);
  if (!address || /\s/.test(address) || (prefix !== null && !/^\d+$/.test(prefix))) return null;

  const ipv4 = canonicalIPv4(address);
  if (ipv4) {
    const bits = prefix === null ? 32 : Number(prefix);
    if (!Number.isInteger(bits) || bits < 0 || bits > 32) return null;
    const bytes = ipv4.split(".").map(Number);
    return { family: 4, bytes: maskedBytes(bytes, bits), bits, mapped: false };
  }

  const groups = parseIPv6(address);
  if (!groups) return null;
  const bits = prefix === null ? 128 : Number(prefix);
  if (!Number.isInteger(bits) || bits < 0 || bits > 128) return null;
  const bytes = groups.flatMap((group) => [group >> 8, group & 0xff]);
  const masked = maskedBytes(bytes, bits);
  const mapped = masked.slice(0, 10).every((byte) => byte === 0) && masked[10] === 0xff && masked[11] === 0xff;
  return { family: 6, bytes: masked, bits, mapped };
}

function networkContains(grant: ScopeNetwork, pending: ScopeNetwork): boolean {
  // The sandbox converts mapped prefixes of /96 or narrower to IPv4, but the
  // target gate does not unmap the grant. Such a grant is not safe to hide.
  if (grant.mapped) return false;
  if (pending.mapped && (grant.family !== 4 || pending.bits < 96)) return false;
  const target: ScopeNetwork = pending.mapped
    ? { family: 4, bytes: pending.bytes.slice(12), bits: pending.bits - 96, mapped: false }
    : pending;
  if (grant.family !== target.family || grant.bits > target.bits) return false;
  const wholeBytes = Math.floor(grant.bits / 8);
  for (let i = 0; i < wholeBytes; i++) {
    if (grant.bytes[i] !== target.bytes[i]) return false;
  }
  const remaining = grant.bits % 8;
  if (remaining === 0) return true;
  const mask = (0xff << (8 - remaining)) & 0xff;
  return (grant.bytes[wholeBytes] & mask) === (target.bytes[wholeBytes] & mask);
}

function networkOverlaps(a: ScopeNetwork, b: ScopeNetwork): boolean {
  return a.family === b.family && (networkContains(a, b) || networkContains(b, a));
}

// Keep this list in sync with sandbox/policy.go defaultDeniedPrefixes. Without
// ARTEX_KUBE_CLUSTER_CIDRS, the Kubernetes backend drops a scope network that
// overlaps any of these prefixes, so such a grant cannot safely cover another row.
const defaultDeniedPrefixes = [
  "0.0.0.0/8",
  "10.0.0.0/8",
  "100.64.0.0/10",
  "100.100.100.200/32",
  "127.0.0.0/8",
  "168.63.129.16/32",
  "169.254.0.0/16",
  "172.16.0.0/12",
  "192.168.0.0/16",
  "224.0.0.0/4",
  "240.0.0.0/4",
  "::/128",
  "::1/128",
  "fc00::/7",
  "fe80::/10",
  "fd00:ec2::254/128",
  "ff00::/8",
  "2001::/23",
  "2001:db8::/32",
  "3fff::/20",
  "2002::/16",
].map((value) => parseScopeNetwork(value) as ScopeNetwork);

// Both sandbox backends refuse the NAT64 form (sandbox/never.go nat64Prefix,
// policy.go ipInScopeCIDR) of any denied IPv4 address, and configured Never
// ranges are not known here, so a grant overlapping the NAT64 well-known
// prefix cannot safely cover another row.
const coverageUnsafePrefixes = [...defaultDeniedPrefixes, parseScopeNetwork("64:ff9b::/96") as ScopeNetwork];

// enforceableGrant returns the CIDR a grant opens for ip/cidr coverage, or null
// when the sandbox cannot enforce it: a mapped prefix, or one overlapping a
// range both backends refuse to allow.
function enforceableGrant(value: string): ScopeNetwork | null {
  const grant = parseScopeNetwork(value);
  if (grant === null || grant.mapped) return null;
  return coverageUnsafePrefixes.some((denied) => networkOverlaps(grant, denied)) ? null : grant;
}

function sameNetwork(a: ScopeNetwork, b: ScopeNetwork): boolean {
  return (
    a.family === b.family &&
    a.mapped === b.mapped &&
    a.bits === b.bits &&
    a.bytes.every((byte, index) => byte === b.bytes[index])
  );
}

// cidrContains reports whether the address or range inner lies inside outer. A
// value that does not parse covers nothing.
function cidrContains(outer: string, inner: string): boolean {
  const o = parseScopeNetwork(outer);
  const i = parseScopeNetwork(inner);
  return o !== null && i !== null && (sameNetwork(o, i) || networkContains(o, i));
}
