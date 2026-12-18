import { list, record, type Policy, type Statement } from './parser.ts';

/** Greedy glob matching with a single backtrack point. Never turn policy input into a regex. */
export function globMatch(pattern: string, value: string): boolean {
  const p = pattern.toLowerCase();
  const v = value.toLowerCase();
  let i = 0;
  let j = 0;
  let star = -1;
  let start = 0;
  while (j < v.length) {
    if (p[i] === '?' || p[i] === v[j]) {
      i++;
      j++;
    } else if (p[i] === '*') {
      star = i++;
      start = j;
    } else if (star >= 0) {
      i = star + 1;
      j = ++start;
    } else return false;
  }
  while (p[i] === '*') i++;
  return i === p.length;
}

export function statementHasAction(statement: Statement, operation: string): boolean {
  const actions = list(statement.Action);
  if (actions.length) return actions.some((a) => typeof a === 'string' && globMatch(a, operation));
  const excluded = list(statement.NotAction);
  if (excluded.length)
    return !excluded.some((a) => typeof a === 'string' && globMatch(a, operation));
  return false;
}

export function isWildcardPrincipal(principal: Statement['Principal']): boolean {
  if (typeof principal === 'string') return principal.trim() === '*';
  if (!record(principal)) return false;
  for (const value of Object.values(principal)) {
    for (const entry of list(value)) {
      if (typeof entry === 'string' && entry.trim() === '*') return true;
    }
  }
  return false;
}

const conditionScope: Record<string, 'account' | 'caller'> = {
  'aws:principalorgid': 'account',
  'aws:sourceaccount': 'account',
  'aws:principalaccount': 'caller',
  'aws:principalarn': 'caller',
  'aws:sourcearn': 'caller',
  'aws:sourceorgid': 'caller',
  'aws:sourcevpc': 'caller',
  'aws:sourcevpce': 'caller',
  'aws:vpceaccount': 'caller',
  'aws:vpceorgid': 'caller',
};

function fixedValue(value: unknown): boolean {
  return typeof value === 'string' && !!value.trim() &&
    !/[*?]|\$\{|^anonymous$/i.test(value.trim());
}

function restrictedIp(value: unknown): boolean {
  if (typeof value !== 'string') return false;
  const match = /^([\da-f:.]+)(?:\/(\d{1,3}))?$/i.exec(value.trim());
  if (!match) return false;
  const ipv6 = match[1].includes(':');
  if (!ipv6 && !match[1].includes('.')) return false;
  if (match[2] === undefined) return true;
  const prefix = Number(match[2]);
  // S3 considers ranges broader than /8 (IPv4) or /32 (IPv6) public.
  return ipv6 ? prefix >= 32 && prefix <= 128 : prefix >= 8 && prefix <= 32;
}

export function hasRestrictingCondition(statement: Statement, scope: 'caller' | 'account' = 'caller'): boolean {
  if (!statement.Condition) return false;
  for (const [operator, fields] of Object.entries(statement.Condition)) {
    // Keys are ANDed, but values under a positive operator are alternatives.
    // Negation, IfExists and caller-supplied request headers prove no identity.
    for (const [key, value] of Object.entries(fields)) {
      const name = key.toLowerCase();
      if (scope === 'caller' && /^IpAddress$/i.test(operator) &&
          (name === 'aws:sourceip' || name === 'aws:vpcsourceip') && list(value).every(restrictedIp))
        return true;
      const restriction = conditionScope[name];
      if (restriction !== 'account' && !(scope === 'caller' && restriction === 'caller')) continue;
      if (/^(?:StringEquals|StringEqualsIgnoreCase|StringLike|ArnEquals|ArnLike)$/i.test(operator) &&
          list(value).every(fixedValue))
        return true;
    }
  }
  return false;
}

/** Additional condition keys or operators narrow a Deny to a subset of requests. */
export function policyGuards(statements: Statement[]) {
  const transport: Statement[] = [];
  const upload: Statement[] = [];
  for (const deny of statements) {
    if (deny.Effect !== 'Deny' || !deny.Condition || !deny.Principal || !deny.Resource || !deny.Action)
      continue;
    const conditions = Object.entries(deny.Condition);
    if (conditions.length !== 1) continue;
    const [operator, fields] = conditions[0];
    const entries = Object.entries(fields);
    if (entries.length !== 1) continue;
    const [key, value] = entries[0];
    const values = list(value);
    if (key.toLowerCase() === 'aws:securetransport' &&
        /^(?:Bool|BoolIfExists|StringEquals|StringEqualsIgnoreCase)$/i.test(operator) &&
        values.some((v) => String(v).toLowerCase() === 'false'))
      transport.push(deny);
    if (key.toLowerCase() === 's3:x-amz-server-side-encryption' &&
        ((/^Null$/i.test(operator) && values.some((v) => String(v).toLowerCase() === 'true')) ||
         /^(?:StringNotEquals|StringNotEqualsIgnoreCase|StringNotLike|StringNotEqualsIfExists)$/i.test(operator)))
      upload.push(deny);
  }
  return { transport, upload };
}

function coversPrincipal(deny: Statement['Principal'], grant: Statement['Principal']): boolean {
  if (deny === '*') return true;
  if (!deny || !grant) return false;
  const principals = typeof deny === 'string' ? { AWS: deny } : deny;
  const allowed = typeof grant === 'string' ? { AWS: grant } : grant;
  return Object.entries(allowed).every(([kind, value]) => {
    const denied = list(principals[kind]);
    return denied.includes('*') || list(value).every((id) => denied.includes(id));
  });
}

// Matching a glob against another glob as if it were a literal can mistake
// partial coverage for containment. Accept only provable supersets.
function coversPattern(pattern: string, allowed: string): boolean {
  if (pattern === '*' || pattern === allowed) return true;
  if (!pattern.endsWith('*')) return false;
  const prefix = pattern.slice(0, -1);
  return !/[*?]/.test(prefix) && allowed.startsWith(prefix);
}

export function coversGrant(guards: Statement[], grant: Statement, uploadOnly = false): boolean {
  if (!guards.length) return false;
  const actions = uploadOnly ? ['s3:PutObject'] : list(grant.Action ?? 's3:*');
  const resources = list(grant.Resource ?? '*');
  return guards.some((deny) => {
    if (!coversPrincipal(deny.Principal, grant.Principal)) return false;
    const deniedActions = list(deny.Action);
    if (!actions.every((action) => deniedActions.some((pattern) => {
      if (!/[*?]/.test(action)) return globMatch(pattern, action);
      return coversPattern(pattern.toLowerCase(), action === '*' ? 's3:*' : action.toLowerCase());
    }))) return false;
    const deniedResources = list(deny.Resource);
    return resources.every((resource) =>
      // PutObject cannot target the bucket ARN in a mixed bucket/object grant.
      (uploadOnly && resources.length > 1 && /^arn:[^:]+:s3:::[\w.-]+$/.test(resource)) ||
      deniedResources.some((pattern) => coversPattern(pattern, resource)),
    );
  });
}

/** Return AWS account IDs referenced by an Allow statement's Principal (excluding "*"). */
export function accountPrincipals(statement: Statement): string[] {
  const principal = statement.Principal;
  const values: string[] = [];
  if (typeof principal === 'string') values.push(principal.trim());
  else if (record(principal)) {
    for (const key of ['AWS', 'aws']) {
      const field = principal[key];
      if (field === undefined) continue;
      for (const entry of list(field)) if (typeof entry === 'string') values.push(entry.trim());
    }
  }
  const accounts: string[] = [];
  for (const value of values) {
    if (/^\d{12}$/.test(value)) {
      accounts.push(value);
      continue;
    }
    const match = /^arn:aws(?:-[a-z-]+)?:(?:iam|sts)::(\d{12}):/.exec(value);
    if (match) accounts.push(match[1]);
  }
  return accounts;
}

export function isPublicCannedAcl(value: string): boolean {
  const normalized = value.trim().toLowerCase();
  return (
    normalized === 'public-read' ||
    normalized === 'public-read-write' ||
    normalized === 'authenticated-read'
  );
}

export function extractBucketFromPolicy(policy: Policy): string | undefined {
  let deniedBucket: string | undefined;
  for (const statement of policy.Statement) {
    for (const resource of list(statement.Resource ?? statement.NotResource)) {
      if (typeof resource !== 'string') continue;
      const match = /^arn:aws(?:-[a-z-]+)?:s3:::([a-z0-9][a-z0-9.-]*)/i.exec(resource);
      if (!match) continue;
      if (statement.Effect === 'Allow') return match[1];
      deniedBucket ??= match[1];
    }
  }
  return deniedBucket;
}
