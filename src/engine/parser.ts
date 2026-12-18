export class PolicyError extends Error {}

export type Statement = {
  Sid?: string;
  Effect: 'Allow' | 'Deny';
  Action?: string | string[];
  NotAction?: string | string[];
  Resource?: string | string[];
  NotResource?: string | string[];
  Principal?: string | Record<string, string | string[]>;
  NotPrincipal?: Statement['Principal'];
  Condition?: Record<string, Record<string, unknown>>;
};

export type Policy = {
  Version?: string;
  Id?: string;
  Statement: Statement[];
};

export const record = (v: unknown): v is Record<string, unknown> =>
  v !== null && typeof v === 'object' && !Array.isArray(v);

export const list = <T>(v: T | T[] | undefined): T[] =>
  v === undefined ? [] : Array.isArray(v) ? v : [v];

const text = (v: unknown): v is string => typeof v === 'string' && !!v.trim();
const strings = (v: unknown): boolean => list(v).length > 0 && list(v).every(text);

function requireValid(ok: unknown, message: string): asserts ok {
  if (!ok) throw new PolicyError(message);
}

// JSON.parse accepts duplicate keys. Reject them and retain the statement source lines for CI.
function locations(json: string): number[] {
  const stack: Set<string>[] = [];
  let line = 1;
  let statements = false;
  const lines: number[] = [];
  for (const match of json.matchAll(/"(?:[^"\\]|\\.)*"\s*:|"(?:[^"\\]|\\.)*"|[{}\[\]\n]/g)) {
    const token = match[0];
    if (token.endsWith(':')) {
      let key: string;
      try {
        key = JSON.parse(token.slice(0, -1)) as string;
      } catch {
        key = token;
      }
      const keys = stack.at(-1)!;
      requireValid(!keys.has(key), 'Duplicate JSON property');
      keys.add(key);
      if (stack.length === 1) statements = key === 'Statement';
    } else if (token === '{' || token === '[') {
      if (statements && token === '{' && (stack.length === 1 || (stack.length === 2 && !stack[1].size)))
        lines.push(line);
      stack.push(new Set());
    } else if (token === '}' || token === ']') stack.pop();
    line += token.split('\n').length - 1;
  }
  return lines;
}

export function parsePolicy(input: unknown): { policy: Policy; lines: number[] } {
  let raw = input;
  let lines: number[] = [];
  if (typeof input === 'string') {
    requireValid(input.length <= 1_500_000, 'Policy is too large');
    try {
      raw = JSON.parse(input);
    } catch {
      throw new PolicyError('Expected a valid JSON policy');
    }
    lines = locations(input);
  }
  requireValid(record(raw), 'Expected a policy object');
  requireValid(
    Object.keys(raw).every((k) => ['Statement', 'Version', 'Id'].includes(k)),
    'Unknown policy property',
  );
  requireValid(
    raw.Version === undefined || ['2012-10-17', '2008-10-17'].includes(raw.Version),
    'Unsupported policy version',
  );
  requireValid(raw.Id === undefined || text(raw.Id), 'Invalid Id');
  const statements = list(raw.Statement);
  requireValid(statements.length && statements.length <= 1024, 'Expected 1–1024 statements');
  for (const [i, s] of statements.entries()) {
    const msg = `Invalid Statement[${i}]`;
    requireValid(record(s) && ['Allow', 'Deny'].includes(s.Effect), `${msg} Effect`);
    requireValid(
      Object.keys(s).every((k) =>
        [
          'Sid',
          'Effect',
          'Action',
          'NotAction',
          'Resource',
          'NotResource',
          'Principal',
          'NotPrincipal',
          'Condition',
        ].includes(k),
      ),
      `${msg} property`,
    );
    requireValid(s.Sid === undefined || typeof s.Sid === 'string', `${msg} Sid`);
    requireValid(('Action' in s) !== ('NotAction' in s), `${msg} Action/NotAction`);
    const actions = list(s.Action ?? s.NotAction);
    requireValid(
      actions.length &&
        actions.every(
          (a) => typeof a === 'string' && a.length <= 256 && /^(?:\*|(?:[\w-]+|\*):[\w*?]+)$/.test(a),
        ),
      `${msg} action`,
    );
    requireValid(
      !('Resource' in s && 'NotResource' in s) && !('Principal' in s && 'NotPrincipal' in s),
      `${msg} exclusions`,
    );
    requireValid(
      ['Resource', 'NotResource', 'Principal', 'NotPrincipal'].some((k) => k in s),
      `${msg}: expected resource or principal`,
    );
    for (const k of ['Resource', 'NotResource']) if (k in s) requireValid(strings(s[k]), `${msg} ${k}`);
    for (const k of ['Principal', 'NotPrincipal'])
      if (k in s) {
        const p = s[k];
        requireValid(
          text(p) || (record(p) && Object.keys(p).length && Object.values(p).every(strings)),
          `${msg} ${k}`,
        );
      }
    if ('Condition' in s)
      requireValid(
        record(s.Condition) &&
          Object.values(s.Condition).every(
            (fields) =>
              record(fields) &&
              Object.keys(fields).length &&
              Object.values(fields).every(
                (v) =>
                  list(v).length &&
                  list(v).every(
                    (x) => text(x) || typeof x === 'boolean' || typeof x === 'number',
                  ),
              ),
          ),
        `${msg} Condition`,
      );
  }
  return { policy: { ...raw, Statement: statements } as Policy, lines };
}

// ---------------------------------------------------------------------------
// Terraform HCL subset scanner
// ---------------------------------------------------------------------------

export interface HclBlock {
  type: string;
  labels: string[];
  attrs: Record<string, string>;
  blocks: HclBlock[];
  line: number;
}

function decodeHclString(raw: string): string {
  let out = '';
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i];
    if (ch !== '\\') {
      out += ch;
      continue;
    }
    const next = raw[++i];
    if (next === undefined) break;
    if (next === 'n') out += '\n';
    else if (next === 'r') out += '\r';
    else if (next === 't') out += '\t';
    else if (next === 'u') {
      const hex = raw.slice(i + 1, i + 5);
      if (/^[0-9a-fA-F]{4}$/.test(hex)) {
        out += String.fromCharCode(parseInt(hex, 16));
        i += 4;
      } else out += 'u';
    } else out += next;
  }
  return out;
}

class HclScanner {
  pos = 0;
  line: number;
  private text: string;
  constructor(text: string, line = 1) {
    this.text = text;
    this.line = line;
  }
  private get len() {
    return this.text.length;
  }
  private peek(offset = 0) {
    return this.text[this.pos + offset];
  }
  private advance(n = 1) {
    for (let k = 0; k < n && this.pos < this.len; k++) {
      if (this.text[this.pos] === '\n') this.line += 1;
      this.pos += 1;
    }
  }
  private skipTrivia() {
    while (this.pos < this.len) {
      const ch = this.peek();
      if (ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n') {
        this.advance();
        continue;
      }
      if (ch === '#') {
        while (this.pos < this.len && this.peek() !== '\n') this.advance();
        continue;
      }
      if (ch === '/' && this.peek(1) === '/') {
        while (this.pos < this.len && this.peek() !== '\n') this.advance();
        continue;
      }
      if (ch === '/' && this.peek(1) === '*') {
        this.advance(2);
        while (this.pos < this.len && !(this.peek() === '*' && this.peek(1) === '/')) this.advance();
        this.advance(2);
        continue;
      }
      break;
    }
  }
  private skipInline() {
    while (this.pos < this.len) {
      const ch = this.peek();
      if (ch === ' ' || ch === '\t' || ch === '\r') this.advance();
      else break;
    }
  }
  private readIdentifier(): string {
    const start = this.pos;
    while (this.pos < this.len && /[A-Za-z0-9_-]/.test(this.peek())) this.advance();
    return this.text.slice(start, this.pos);
  }
  private readQuoted(): string {
    // Assumes current char is a double quote.
    this.advance();
    let raw = '';
    while (this.pos < this.len) {
      const ch = this.peek();
      this.advance();
      if (ch === '\\') {
        if (this.pos < this.len) {
          raw += ch + this.peek();
          this.advance();
        }
        continue;
      }
      if (ch === '"') break;
      raw += ch;
    }
    return decodeHclString(raw);
  }
  private readHeredoc(): string {
    // Assumes current position is at '<<'.
    this.advance(2);
    if (this.peek() === '-') this.advance();
    const markerStart = this.pos;
    while (this.pos < this.len && this.peek() !== '\n') this.advance();
    const marker = this.text.slice(markerStart, this.pos).trim();
    if (this.peek() === '\n') this.advance();
    const lines: string[] = [];
    while (this.pos < this.len) {
      const start = this.pos;
      while (this.pos < this.len && this.peek() !== '\n') this.advance();
      const line = this.text.slice(start, this.pos);
      if (this.peek() === '\n') this.advance();
      if (line.trim() === marker) break;
      lines.push(line);
    }
    return JSON.stringify(lines.join('\n'));
  }
  private readValue(): string {
    this.skipInline();
    if (this.peek() === '<' && this.peek(1) === '<') return this.readHeredoc();
    let paren = 0;
    let bracket = 0;
    let brace = 0;
    let inString = false;
    let escape = false;
    const start = this.pos;
    while (this.pos < this.len) {
      const ch = this.peek();
      if (inString) {
        if (escape) escape = false;
        else if (ch === '\\') escape = true;
        else if (ch === '"') inString = false;
        this.advance();
        continue;
      }
      if (ch === '"') {
        inString = true;
        this.advance();
        continue;
      }
      if ((ch === '#' || (ch === '/' && this.peek(1) === '/')) && paren === 0 && bracket === 0 && brace === 0)
        break;
      if (ch === '{') {
        brace += 1;
        this.advance();
        continue;
      }
      if (ch === '}') {
        if (brace > 0) {
          brace -= 1;
          this.advance();
          continue;
        }
        break;
      }
      if (ch === '[') {
        bracket += 1;
        this.advance();
        continue;
      }
      if (ch === ']') {
        bracket = Math.max(0, bracket - 1);
        this.advance();
        continue;
      }
      if (ch === '(') {
        paren += 1;
        this.advance();
        continue;
      }
      if (ch === ')') {
        paren = Math.max(0, paren - 1);
        this.advance();
        continue;
      }
      if (ch === '\n' && paren === 0 && bracket === 0 && brace === 0) {
        this.advance();
        break;
      }
      this.advance();
    }
    return this.text.slice(start, this.pos).trim();
  }
  parseStatements(stopAtBrace: boolean): { blocks: HclBlock[]; attrs: Record<string, string> } {
    const blocks: HclBlock[] = [];
    const attrs: Record<string, string> = {};
    while (this.pos < this.len) {
      this.skipTrivia();
      if (this.pos >= this.len) break;
      const ch = this.peek();
      if (ch === '}') {
        this.advance();
        if (stopAtBrace) break;
        continue;
      }
      if (!/[A-Za-z_]/.test(ch)) {
        this.advance();
        continue;
      }
      const startLine = this.line;
      const ident = this.readIdentifier();
      if (!ident) {
        this.advance();
        continue;
      }
      this.skipInline();
      const after = this.peek();
      if (after === '=' || after === ':') {
        this.advance();
        attrs[ident] = this.readValue();
        continue;
      }
      if (after === '\n' || after === undefined) {
        if (after === '\n') this.advance();
        continue;
      }
      const labels: string[] = [];
      let opened = false;
      while (this.pos < this.len) {
        this.skipInline();
        const next = this.peek();
        if (next === '"') {
          labels.push(this.readQuoted());
          continue;
        }
        if (next === '{') {
          this.advance();
          const nested = this.parseStatements(true);
          blocks.push({
            type: ident,
            labels,
            attrs: nested.attrs,
            blocks: nested.blocks,
            line: startLine,
          });
          opened = true;
          break;
        }
        if (next === '\n' || next === undefined) {
          if (next === '\n') this.advance();
          break;
        }
        if (next === '#' || (next === '/' && this.peek(1) === '/')) {
          while (this.pos < this.len && this.peek() !== '\n') this.advance();
          continue;
        }
        // Unexpected token: skip to newline or brace to guarantee progress.
        if (next === '}') {
          this.advance();
          break;
        }
        this.advance();
      }
      if (!opened && labels.length === 0) continue;
    }
    return { blocks, attrs };
  }
}

export function parseHclBlocks(text: string): HclBlock[] {
  const scanner = new HclScanner(text);
  return scanner.parseStatements(false).blocks;
}

function matchClosingParen(text: string, open: number): number {
  let depth = 0;
  let inString = false;
  let escape = false;
  for (let i = open; i < text.length; i++) {
    const ch = text[i];
    if (inString) {
      if (escape) escape = false;
      else if (ch === '\\') escape = true;
      else if (ch === '"') inString = false;
      continue;
    }
    if (ch === '"') {
      inString = true;
      continue;
    }
    if (ch === '(') depth += 1;
    else if (ch === ')') {
      depth -= 1;
      if (depth === 0) return i;
    }
  }
  return -1;
}

/** Parse a small HCL expression subset: objects, lists, strings, numbers, booleans. */
export function parseHclExpression(input: string): unknown {
  let i = 0;
  const len = input.length;
  const skipWs = () => {
    while (i < len && /\s/.test(input[i])) i++;
  };
  const parseString = (): string => {
    i++;
    let out = '';
    while (i < len) {
      const ch = input[i++];
      if (ch === '"') break;
      if (ch === '\\') {
        const e = input[i++];
        if (e === undefined) break;
        if (e === 'n') out += '\n';
        else if (e === 'r') out += '\r';
        else if (e === 't') out += '\t';
        else if (e === 'u') {
          const hex = input.slice(i, i + 4);
          if (/^[0-9a-fA-F]{4}$/.test(hex)) {
            out += String.fromCharCode(parseInt(hex, 16));
            i += 4;
          } else out += 'u';
        } else out += e;
      } else out += ch;
    }
    return out;
  };
  const parseValue = (): unknown => {
    skipWs();
    if (i >= len) return null;
    const ch = input[i];
    if (ch === '"') return parseString();
    if (ch === '{') {
      i++;
      const obj: Record<string, unknown> = {};
      while (i < len) {
        skipWs();
        if (i >= len) break;
        if (input[i] === '}') {
          i++;
          break;
        }
        if (input[i] === ',') {
          i++;
          continue;
        }
        let key = '';
        if (input[i] === '"') key = parseString();
        else {
          const start = i;
          while (i < len && !/[\s=:{},]/.test(input[i])) i++;
          key = input.slice(start, i);
        }
        if (!key) {
          i++;
          continue;
        }
        skipWs();
        if (input[i] === '=' || input[i] === ':') i++;
        skipWs();
        obj[key] = parseValue();
        skipWs();
        if (input[i] === ',') i++;
      }
      return obj;
    }
    if (ch === '[') {
      i++;
      const arr: unknown[] = [];
      while (i < len) {
        skipWs();
        if (i >= len) break;
        if (input[i] === ']') {
          i++;
          break;
        }
        if (input[i] === ',') {
          i++;
          continue;
        }
        arr.push(parseValue());
        skipWs();
        if (input[i] === ',') i++;
      }
      return arr;
    }
    if (ch === '(') {
      i++;
      const value = parseValue();
      skipWs();
      if (input[i] === ')') i++;
      return value;
    }
    const start = i;
    // Colons belong to unquoted YAML actions and ARNs. Consume even an
    // unsupported delimiter so a list can never retry the same character.
    while (i < len && !/[\s,}\])={]/.test(input[i])) i++;
    if (i === start) i++;
    const token = input.slice(start, i);
    if (token === 'true') return true;
    if (token === 'false') return false;
    if (token === 'null') return null;
    if (/^-?\d+(?:\.\d+)?$/.test(token)) return Number(token);
    return token;
  };
  return parseValue();
}

function unwrapCall(raw: string): string {
  let t = raw.trim();
  for (let guard = 0; guard < 8; guard++) {
    const match = /^[A-Za-z_][\w.]*\s*\(/.exec(t);
    if (!match) break;
    const open = t.indexOf('(', match[0].length - 1);
    const close = matchClosingParen(t, open);
    if (close !== t.length - 1) break;
    t = t.slice(open + 1, close).trim();
  }
  return t;
}

function attrRaw(block: HclBlock, name: string): string | undefined {
  if (name in block.attrs) return block.attrs[name];
  const lower = name.toLowerCase();
  for (const [key, value] of Object.entries(block.attrs))
    if (key.toLowerCase() === lower) return value;
  return undefined;
}

function attrToken(raw: string | undefined): string | undefined {
  if (raw === undefined) return undefined;
  const t = raw.trim();
  if (!t) return undefined;
  if (t.startsWith('"')) {
    try {
      const value = parseHclExpression(t);
      return typeof value === 'string' ? value : t;
    } catch {
      return decodeHclString(t.slice(1, -1));
    }
  }
  return t;
}

function attrString(block: HclBlock, name: string): string | undefined {
  const raw = attrRaw(block, name);
  if (raw === undefined) return undefined;
  const t = raw.trim();
  if (!t) return undefined;
  if (t.startsWith('"')) return attrToken(raw);
  return t;
}

function attrLiteral(block: HclBlock, name: string): string | undefined {
  const raw = attrRaw(block, name);
  if (raw === undefined) return undefined;
  const t = raw.trim();
  if (!t.startsWith('"')) return undefined;
  return attrToken(raw);
}

function attrBool(block: HclBlock, name: string): boolean | undefined {
  const raw = attrRaw(block, name);
  if (raw === undefined) return undefined;
  const t = raw.trim().replace(/^"|"$/g, '').toLowerCase();
  if (t === 'true' || t === 'enabled') return true;
  if (t === 'false' || t === 'disabled') return false;
  return undefined;
}

function attrList(block: HclBlock, name: string): string[] {
  const raw = attrRaw(block, name);
  if (raw === undefined) return [];
  const t = raw.trim();
  if (!t) return [];
  if (t.startsWith('[')) {
    try {
      const value = parseHclExpression(t);
      if (Array.isArray(value)) return value.map((v) => String(v));
    } catch {
      /* fall through to quoted scan */
    }
    return Array.from(t.matchAll(/"((?:[^"\\]|\\.)*)"/g), (m) => decodeHclString(m[1]));
  }
  if (t.startsWith('"')) {
    const value = attrToken(t);
    return value ? [value] : [];
  }
  return [];
}

function attrMap(block: HclBlock, name: string): Record<string, string> {
  const raw = attrRaw(block, name);
  if (raw === undefined) return {};
  try {
    const value = parseHclExpression(raw);
    if (record(value))
      return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, String(v)]));
  } catch {
    /* ignore malformed tags */
  }
  return {};
}

function walkBlocks(block: HclBlock, type: string, out: HclBlock[] = []): HclBlock[] {
  for (const child of block.blocks) {
    if (child.type.toLowerCase() === type.toLowerCase()) out.push(child);
    walkBlocks(child, type, out);
  }
  return out;
}

function childBlocks(block: HclBlock, ...types: string[]): HclBlock[] {
  const set = new Set(types.map((t) => t.toLowerCase()));
  return block.blocks.filter((child) => set.has(child.type.toLowerCase()));
}

// ---------------------------------------------------------------------------
// Normalized S3 bucket model
// ---------------------------------------------------------------------------

export interface PublicAccessBlockConfig {
  present: boolean;
  blockPublicAcls: boolean;
  ignorePublicAcls: boolean;
  blockPublicPolicy: boolean;
  restrictPublicBuckets: boolean;
}

export interface EncryptionConfig {
  present: boolean;
  algorithm?: string;
}

export interface VersioningConfig {
  present: boolean;
  enabled: boolean;
  mfaDelete: boolean;
}

export interface ObjectLockConfig {
  present: boolean;
  enabled: boolean;
}

export interface LoggingConfig {
  present: boolean;
  enabled: boolean;
  targetBucket?: string;
}

export interface CorsRuleConfig {
  allowedOrigins: string[];
  allowedMethods: string[];
}

export interface LifecycleConfig {
  present: boolean;
  abortIncompleteMultipartUpload: boolean;
  days?: number;
}

export interface BucketModel {
  name: string;
  resource?: string;
  file: string;
  line: number;
  acls: string[];
  publicAccessBlock: PublicAccessBlockConfig;
  encryption: EncryptionConfig;
  versioning: VersioningConfig;
  objectLock: ObjectLockConfig;
  logging: LoggingConfig;
  cors: CorsRuleConfig[];
  lifecycle: LifecycleConfig;
  tags: Record<string, string>;
  purpose?: string;
}

export interface PolicyContext {
  policy: Policy;
  lines: number[];
  file: string;
  resource?: string;
}

export interface ParsedInput {
  policies: PolicyContext[];
  buckets: BucketModel[];
  notes: string[];
  filename: string;
}

function newPublicAccessBlock(): PublicAccessBlockConfig {
  return {
    present: false,
    blockPublicAcls: false,
    ignorePublicAcls: false,
    blockPublicPolicy: false,
    restrictPublicBuckets: false,
  };
}

function newBucket(name: string, file: string, line: number, resource?: string): BucketModel {
  return {
    name,
    resource,
    file,
    line,
    acls: [],
    publicAccessBlock: newPublicAccessBlock(),
    encryption: { present: false },
    versioning: { present: false, enabled: false, mfaDelete: false },
    objectLock: { present: false, enabled: false },
    logging: { present: false, enabled: false },
    cors: [],
    lifecycle: { present: false, abortIncompleteMultipartUpload: false },
    tags: {},
  };
}

function normalizeAcl(value: unknown): string | undefined {
  if (typeof value !== 'string' || !value.trim()) return undefined;
  return value
    .trim()
    .replace(/([a-z0-9])([A-Z])/g, '$1-$2')
    .replace(/_/g, '-')
    .toLowerCase();
}

function applyInlineBucketConfig(model: BucketModel, block: HclBlock): void {
  const acl = attrLiteral(block, 'acl');
  if (acl) {
    const normalized = normalizeAcl(acl);
    if (normalized) model.acls.push(normalized);
  }
  for (const versioning of childBlocks(block, 'versioning')) {
    const enabled =
      attrBool(versioning, 'enabled') === true ||
      (attrLiteral(versioning, 'status') ?? '').toLowerCase() === 'enabled';
    const mfa =
      attrBool(versioning, 'mfa_delete') === true ||
      (attrLiteral(versioning, 'mfa_delete') ?? '').toLowerCase() === 'enabled';
    model.versioning.present = true;
    model.versioning.enabled = model.versioning.enabled || enabled;
    model.versioning.mfaDelete = model.versioning.mfaDelete || mfa;
  }
  for (const logging of childBlocks(block, 'logging')) {
    const target = attrLiteral(logging, 'target_bucket') ?? attrString(logging, 'target_bucket');
    model.logging.present = true;
    if (target) {
      model.logging.enabled = true;
      model.logging.targetBucket = target;
    }
  }
  for (const cors of childBlocks(block, 'cors_rule')) {
    model.cors.push({
      allowedOrigins: attrList(cors, 'allowed_origins'),
      allowedMethods: attrList(cors, 'allowed_methods').map((m) => m.toUpperCase()),
    });
  }
  for (const rule of childBlocks(block, 'lifecycle_rule')) {
    applyLifecycleBlock(model, rule);
  }
  for (const enc of childBlocks(block, 'server_side_encryption_configuration')) {
    applyEncryptionBlock(model, enc);
  }
  const objectLock = attrBool(block, 'object_lock_enabled');
  if (objectLock === true || (attrLiteral(block, 'object_lock_enabled') ?? '').toLowerCase() === 'enabled') {
    model.objectLock.present = true;
    model.objectLock.enabled = true;
  }
  Object.assign(model.tags, attrMap(block, 'tags'));
}

function applyEncryptionBlock(model: BucketModel, block: HclBlock): void {
  model.encryption.present = true;
  const defaults = walkBlocks(block, 'apply_server_side_encryption_by_default');
  for (const def of defaults) {
    const algorithm = attrLiteral(def, 'sse_algorithm');
    const kmsKey = attrLiteral(def, 'kms_master_key_id');
    if (algorithm) model.encryption.algorithm = algorithm;
    else if (kmsKey) model.encryption.algorithm = 'aws:kms';
  }
  if (!model.encryption.algorithm) {
    for (const child of walkBlocks(block, 'rule')) {
      const algorithm = attrLiteral(child, 'sse_algorithm');
      if (algorithm) model.encryption.algorithm = algorithm;
    }
  }
}

function applyLifecycleBlock(model: BucketModel, block: HclBlock): void {
  for (const abort of walkBlocks(block, 'abort_incomplete_multipart_upload')) {
    const raw = attrRaw(abort, 'days_after_initiation') ?? attrRaw(abort, 'days');
    const days = raw !== undefined ? Number(raw.trim().replace(/^"|"$/g, '')) : NaN;
    if (Number.isFinite(days) && days > 0) {
      model.lifecycle.present = true;
      model.lifecycle.abortIncompleteMultipartUpload = true;
      model.lifecycle.days = days;
    }
  }
}

const BUCKET_TYPES = new Set([
  'aws_s3_bucket_public_access_block',
  'aws_s3_bucket_acl',
  'aws_s3_bucket_server_side_encryption_configuration',
  'aws_s3_bucket_versioning',
  'aws_s3_bucket_object_lock_configuration',
  'aws_s3_bucket_logging',
  'aws_s3_bucket_cors_configuration',
  'aws_s3_bucket_lifecycle_configuration',
  'aws_s3_bucket_policy',
]);

// Only direct references identify a declared bucket. Keep quoted names
// distinct from Terraform labels, even when the spelling is identical.
function bucketTarget(raw: string): string {
  const expression = raw.startsWith('"${') && raw.endsWith('}"') ? raw.slice(3, -2).trim() : raw;
  const ref = /^(aws_s3_bucket\.[\w-]+)\.(?:id|bucket)$/.exec(expression);
  return ref ? ref[1] : raw;
}

function policyFromRaw(raw: string, file: string, line: number, notes: string[], resource: string): PolicyContext | null {
  let t = raw.trim();
  if (!t) return null;
  if (t.startsWith('"')) {
    const decoded = attrToken(t);
    if (decoded === undefined) return null;
    t = decoded.trim();
  }
  if (!t) return null;
  let candidate: unknown = t;
  const unwrapped = unwrapCall(t);
  if (unwrapped !== t) {
    try {
      candidate = parseHclExpression(unwrapped);
    } catch {
      notes.push(`Could not parse ${resource} policy expression`);
      return null;
    }
  } else if (!t.startsWith('{') && !t.startsWith('[')) {
    notes.push(`Could not parse ${resource} policy value`);
    return null;
  } else {
    let parsed: unknown;
    let ok = false;
    try {
      parsed = JSON.parse(t);
      ok = true;
    } catch {
      ok = false;
    }
    if (!ok) {
      try {
        parsed = parseHclExpression(t);
        ok = true;
      } catch {
        ok = false;
      }
    }
    if (!ok) {
      notes.push(`Could not parse ${resource} policy JSON`);
      return null;
    }
    candidate = parsed;
  }
  try {
    const { policy } = parsePolicy(candidate);
    return {
      policy,
      lines: policy.Statement.map(() => line),
      file,
      resource,
    };
  } catch (error) {
    notes.push(
      `Invalid ${resource} policy: ${error instanceof Error ? error.message : 'parse error'}`,
    );
    return null;
  }
}

export function parseTerraformText(
  text: string,
  filename = 'main.tf',
): { policies: PolicyContext[]; buckets: BucketModel[]; notes: string[] } {
  const notes: string[] = [];
  const blocks = parseHclBlocks(text);
  const policies: PolicyContext[] = [];
  const models: BucketModel[] = [];
  const targets = new Map<string, BucketModel>();
  const resources = blocks.filter((block) =>
    block.type === 'resource' && block.labels.length >= 2 &&
    !/^0+(?:\.0+)?$/.test(attrToken(attrRaw(block, 'count')) ?? ''),
  );

  for (const block of resources) {
    const type = block.labels[0];
    if (type !== 'aws_s3_bucket') continue;
    const label = block.labels[1];
    const literalName = attrLiteral(block, 'bucket');
    const name = literalName || label;
    const model = newBucket(name, filename, block.line, `aws_s3_bucket.${label}`);
    applyInlineBucketConfig(model, block);
    models.push(model);
    targets.set(`aws_s3_bucket.${label}`, model);
    const raw = attrRaw(block, 'bucket');
    if (raw) targets.set(raw, model);
  }

  for (const block of resources) {
    const type = block.labels[0];
    const label = block.labels[1];
    if (type === 'aws_s3_bucket' || type === 'aws_s3_bucket_policy') {
      const raw = attrRaw(block, 'policy');
      if (raw !== undefined) {
        const context = policyFromRaw(
          raw,
          filename,
          block.line,
          notes,
          `${type}.${label}`,
        );
        if (context) policies.push(context);
      }
      continue;
    }
    if (!BUCKET_TYPES.has(type)) continue;
    const raw = attrRaw(block, 'bucket');
    const key = raw ? bucketTarget(raw) : undefined;
    let target = key ? targets.get(key) : undefined;
    if (!target) {
      const name = attrLiteral(block, 'bucket') || key?.match(/^aws_s3_bucket\.([\w-]+)$/)?.[1] || label;
      target = newBucket(name, filename, block.line, `${type}.${label}`);
      models.push(target);
      if (key) targets.set(key, target);
    }
    switch (type) {
      case 'aws_s3_bucket_public_access_block': {
        target.publicAccessBlock.present = true;
        target.publicAccessBlock.blockPublicAcls =
          target.publicAccessBlock.blockPublicAcls || attrBool(block, 'block_public_acls') === true;
        target.publicAccessBlock.ignorePublicAcls =
          target.publicAccessBlock.ignorePublicAcls || attrBool(block, 'ignore_public_acls') === true;
        target.publicAccessBlock.blockPublicPolicy =
          target.publicAccessBlock.blockPublicPolicy || attrBool(block, 'block_public_policy') === true;
        target.publicAccessBlock.restrictPublicBuckets =
          target.publicAccessBlock.restrictPublicBuckets ||
          attrBool(block, 'restrict_public_buckets') === true;
        break;
      }
      case 'aws_s3_bucket_acl': {
        const acl = attrLiteral(block, 'acl');
        const normalized = normalizeAcl(acl);
        if (normalized) target.acls.push(normalized);
        break;
      }
      case 'aws_s3_bucket_server_side_encryption_configuration':
        applyEncryptionBlock(target, block);
        break;
      case 'aws_s3_bucket_versioning': {
        target.versioning.present = true;
        for (const config of childBlocks(block, 'versioning_configuration')) {
          const status = attrLiteral(config, 'status') ?? attrString(config, 'status');
          if ((status ?? '').toLowerCase() === 'enabled') target.versioning.enabled = true;
          const mfa = attrLiteral(config, 'mfa_delete') ?? attrString(config, 'mfa_delete');
          if (mfa && (mfa.toLowerCase() === 'enabled' || mfa.toLowerCase() === 'true'))
            target.versioning.mfaDelete = true;
          if (attrBool(config, 'enabled') === true) target.versioning.enabled = true;
          if (attrBool(config, 'mfa_delete') === true) target.versioning.mfaDelete = true;
        }
        break;
      }
      case 'aws_s3_bucket_object_lock_configuration': {
        target.objectLock.present = true;
        target.objectLock.enabled = true;
        break;
      }
      case 'aws_s3_bucket_logging': {
        target.logging.present = true;
        const destination = attrLiteral(block, 'target_bucket') ?? attrString(block, 'target_bucket');
        if (destination) {
          target.logging.enabled = true;
          target.logging.targetBucket = destination;
        }
        break;
      }
      case 'aws_s3_bucket_cors_configuration': {
        for (const cors of childBlocks(block, 'cors_rule')) {
          target.cors.push({
            allowedOrigins: attrList(cors, 'allowed_origins'),
            allowedMethods: attrList(cors, 'allowed_methods').map((m) => m.toUpperCase()),
          });
        }
        break;
      }
      case 'aws_s3_bucket_lifecycle_configuration': {
        for (const rule of childBlocks(block, 'rule')) {
          applyLifecycleBlock(target, rule);
        }
        for (const abort of walkBlocks(block, 'abort_incomplete_multipart_upload')) {
          const raw = attrRaw(abort, 'days_after_initiation') ?? attrRaw(abort, 'days');
          const days = raw !== undefined ? Number(raw.trim().replace(/^"|"$/g, '')) : NaN;
          if (Number.isFinite(days) && days > 0) {
            target.lifecycle.present = true;
            target.lifecycle.abortIncompleteMultipartUpload = true;
            target.lifecycle.days = days;
          }
        }
        break;
      }
    }
  }

  return { policies, buckets: models, notes };
}

// ---------------------------------------------------------------------------
// Minimal YAML subset parser for CloudFormation templates
// ---------------------------------------------------------------------------

function stripYamlComment(line: string): string {
  let inSingle = false;
  let inDouble = false;
  let escape = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (inDouble) {
      if (escape) escape = false;
      else if (ch === '\\') escape = true;
      else if (ch === '"') inDouble = false;
      continue;
    }
    if (inSingle) {
      if (ch === "'") inSingle = false;
      continue;
    }
    if (ch === '"') inDouble = true;
    else if (ch === "'") inSingle = true;
    else if (ch === '#' && (i === 0 || /\s/.test(line[i - 1]))) return line.slice(0, i);
  }
  return line;
}

function splitYamlPair(content: string): [string, string] | null {
  let inSingle = false;
  let inDouble = false;
  let escape = false;
  for (let i = 0; i < content.length; i++) {
    const ch = content[i];
    if (inDouble) {
      if (escape) escape = false;
      else if (ch === '\\') escape = true;
      else if (ch === '"') inDouble = false;
      continue;
    }
    if (inSingle) {
      if (ch === "'") inSingle = false;
      continue;
    }
    if (ch === '"') inDouble = true;
    else if (ch === "'") inSingle = true;
    else if (ch === ':') {
      const next = content[i + 1];
      if (next === undefined || /\s/.test(next))
        return [content.slice(0, i), content.slice(i + 1)];
    }
  }
  return null;
}

function yamlUnquote(value: string): string {
  const t = value.trim();
  if (t.startsWith('"') && t.endsWith('"') && t.length >= 2) {
    try {
      const parsed = JSON.parse(t);
      if (typeof parsed === 'string') return parsed;
    } catch {
      /* fall through */
    }
    return decodeHclString(t.slice(1, -1));
  }
  if (t.startsWith("'") && t.endsWith("'") && t.length >= 2) return t.slice(1, -1).replace(/''/g, "'");
  return t;
}

function parseYamlScalar(raw: string): unknown {
  const t = raw.trim();
  if (!t) return '';
  if (t.startsWith('!')) {
    const match = /^!([A-Za-z:]+)\s*(.*)$/.exec(t);
    if (match) {
      const tag = match[1];
      const value = yamlUnquote(match[2]);
      if (tag === 'Ref') return { Ref: value };
      if (tag === 'GetAtt') return { 'Fn::GetAtt': value };
      return { [`Fn::${tag}`]: value };
    }
  }
  if (t.startsWith('"') || t.startsWith("'")) return yamlUnquote(t);
  const lower = t.toLowerCase();
  if (lower === 'true') return true;
  if (lower === 'false') return false;
  if (lower === 'null' || t === '~') return null;
  if (/^-?\d+(?:\.\d+)?$/.test(t)) return Number(t);
  if (t.startsWith('[') || t.startsWith('{')) {
    try {
      return JSON.parse(t);
    } catch {
      try {
        return parseHclExpression(t);
      } catch {
        return t;
      }
    }
  }
  return t;
}

export function parseYamlSubset(text: string): unknown {
  const rawLines = text.replace(/\r\n?/g, '\n').split('\n');
  let idx = 0;
  const indentOf = (line: string) => {
    let n = 0;
    while (n < line.length && line[n] === ' ') n++;
    return n;
  };
  const isIgnorable = (line: string) => {
    const t = line.trim();
    return !t || t.startsWith('#');
  };
  const skipBlank = () => {
    while (idx < rawLines.length && isIgnorable(rawLines[idx])) idx++;
  };
  const readBlockScalar = (parentIndent: number, indicator: string): string => {
    const collected: string[] = [];
    while (idx < rawLines.length) {
      const line = rawLines[idx];
      if (!line.trim()) {
        collected.push('');
        idx++;
        continue;
      }
      const ind = indentOf(line);
      if (ind <= parentIndent) break;
      collected.push(line);
      idx++;
    }
    let minIndent = Infinity;
    for (const line of collected)
      if (line.trim()) minIndent = Math.min(minIndent, indentOf(line));
    if (!Number.isFinite(minIndent)) minIndent = 0;
    const dedented = collected.map((line) =>
      line.trim() ? line.slice(minIndent) : '',
    );
    let out = indicator.startsWith('>')
      ? dedented.map((l) => l.trim()).join(' ').replace(/\s+/g, ' ').trim()
      : dedented.join('\n');
    if (indicator.endsWith('-')) out = out.replace(/\n+$/, '');
    else out = out.replace(/\n*$/, '\n');
    return out;
  };
  const parseBlock = (minIndent: number): unknown => {
    skipBlank();
    if (idx >= rawLines.length) return null;
    const line = rawLines[idx];
    const indent = indentOf(line);
    if (indent < minIndent) return null;
    const content = stripYamlComment(line.slice(indent)).trimEnd();
    if (content === '-' || content.startsWith('- ')) return parseSequence(indent);
    return parseMapping(indent);
  };
  const mappingChild = (indent: number): unknown => {
    skipBlank();
    // YAML permits the dashes of a sequence to align with its mapping key.
    if (idx < rawLines.length && indentOf(rawLines[idx]) === indent &&
        /^-(?:\s|$)/.test(rawLines[idx].slice(indent)))
      return parseSequence(indent);
    return parseBlock(indent + 1);
  };
  const parseMapping = (indent: number): Record<string, unknown> => {
    const obj: Record<string, unknown> = {};
    while (idx < rawLines.length) {
      skipBlank();
      if (idx >= rawLines.length) break;
      const line = rawLines[idx];
      const ind = indentOf(line);
      if (ind !== indent) break;
      const content = stripYamlComment(line.slice(indent)).trimEnd();
      if (!content || content === '-' || content.startsWith('- ')) break;
      const pair = splitYamlPair(content);
      if (!pair) {
        idx++;
        continue;
      }
      const key = yamlUnquote(pair[0].trim());
      const rest = pair[1].trim();
      idx++;
      if (/^\|[-+]?$|^>[-+]?$/.test(rest)) obj[key] = readBlockScalar(indent, rest);
      else if (rest === '') obj[key] = mappingChild(indent);
      else obj[key] = parseYamlScalar(rest);
    }
    return obj;
  };
  const parseSequence = (indent: number): unknown[] => {
    const arr: unknown[] = [];
    while (idx < rawLines.length) {
      skipBlank();
      if (idx >= rawLines.length) break;
      const line = rawLines[idx];
      const ind = indentOf(line);
      if (ind !== indent) break;
      const content = stripYamlComment(line.slice(indent)).trimEnd();
      if (!(content === '-' || content.startsWith('- '))) break;
      const rest = content === '-' ? '' : content.slice(2).trim();
      idx++;
      if (!rest) {
        skipBlank();
        if (idx < rawLines.length && indentOf(rawLines[idx]) > indent)
          arr.push(parseBlock(indent + 1));
        else arr.push(null);
        continue;
      }
      const pair = splitYamlPair(rest);
      if (pair) {
        const obj: Record<string, unknown> = {};
        const key = yamlUnquote(pair[0].trim());
        const val = pair[1].trim();
        if (val === '') obj[key] = mappingChild(indent + 2);
        else if (/^\|[-+]?$|^>[-+]?$/.test(val)) {
          obj[key] = readBlockScalar(indent + 1, val);
        } else obj[key] = parseYamlScalar(val);
        skipBlank();
        if (idx < rawLines.length && indentOf(rawLines[idx]) > indent) {
          const nested = parseBlock(indent + 1);
          if (record(nested)) Object.assign(obj, nested);
        }
        arr.push(obj);
      } else {
        arr.push(parseYamlScalar(rest));
      }
    }
    return arr;
  };
  skipBlank();
  if (idx >= rawLines.length) return null;
  const result = parseBlock(indentOf(rawLines[idx]));
  skipBlank();
  if (idx < rawLines.length) throw new PolicyError(`Unexpected YAML at line ${idx + 1}`);
  return result;
}

function prop(obj: unknown, ...names: string[]): unknown {
  if (!record(obj)) return undefined;
  for (const name of names) {
    if (name in obj) return obj[name];
    const lower = name.toLowerCase();
    for (const key of Object.keys(obj))
      if (key.toLowerCase() === lower) return obj[key];
  }
  return undefined;
}

function truthyFlag(value: unknown): boolean {
  if (value === true) return true;
  if (typeof value === 'string') {
    const t = value.trim().toLowerCase();
    return t === 'true' || t === 'enabled';
  }
  return false;
}

function resolveCfnRef(value: unknown, bucketsByLogical: Map<string, BucketModel>, bucketsByName: Map<string, string>): string | undefined {
  if (typeof value === 'string') return bucketsByName.get(value) ?? value;
  if (record(value) && typeof value.Ref === 'string') {
    return bucketsByName.get(value.Ref) ?? value.Ref;
  }
  if (record(value) && value['Fn::GetAtt']) {
    const getAtt = value['Fn::GetAtt'];
    const logical = Array.isArray(getAtt) ? getAtt[0] : String(getAtt).split('.')[0];
    return bucketsByName.get(logical) ?? logical;
  }
  return undefined;
}

export function parseCloudFormationObject(
  value: Record<string, unknown>,
  filename = 'template.yaml',
): { policies: PolicyContext[]; buckets: BucketModel[]; notes: string[] } {
  const policies: PolicyContext[] = [];
  const buckets: BucketModel[] = [];
  const notes: string[] = [];
  const resourcesRaw = prop(value, 'Resources');
  if (!record(resourcesRaw)) throw new PolicyError('CloudFormation template requires a Resources object');
  const byLogical = new Map<string, BucketModel>();
  const nameByLogical = new Map<string, string>();
  const byName = new Map<string, BucketModel>();

  for (const [logicalId, resourceRaw] of Object.entries(resourcesRaw)) {
    if (!record(resourceRaw)) continue;
    if (prop(resourceRaw, 'Type') !== 'AWS::S3::Bucket') continue;
    const properties = record(prop(resourceRaw, 'Properties')) ? prop(resourceRaw, 'Properties') : {};
    const bucketName = typeof prop(properties, 'BucketName') === 'string'
      ? String(prop(properties, 'BucketName'))
      : logicalId;
    const model = newBucket(bucketName, filename, 1, logicalId);
    const acl = normalizeAcl(prop(properties, 'AccessControl'));
    if (acl) model.acls.push(acl);
    const pab = prop(properties, 'PublicAccessBlockConfiguration');
    if (record(pab)) {
      model.publicAccessBlock.present = true;
      model.publicAccessBlock.blockPublicAcls = truthyFlag(prop(pab, 'BlockPublicAcls'));
      model.publicAccessBlock.ignorePublicAcls = truthyFlag(prop(pab, 'IgnorePublicAcls'));
      model.publicAccessBlock.blockPublicPolicy = truthyFlag(prop(pab, 'BlockPublicPolicy'));
      model.publicAccessBlock.restrictPublicBuckets = truthyFlag(prop(pab, 'RestrictPublicBuckets'));
    }
    const encryption = prop(properties, 'BucketEncryption');
    if (encryption !== undefined && encryption !== null) {
      model.encryption.present = true;
      const configs = list(prop(encryption, 'ServerSideEncryptionConfiguration'));
      for (const cfg of configs) {
        if (!record(cfg)) continue;
        const def = prop(cfg, 'ServerSideEncryptionByDefault');
        const algorithm = record(def) ? prop(def, 'SSEAlgorithm') : prop(cfg, 'SSEAlgorithm');
        if (typeof algorithm === 'string' && algorithm.trim()) model.encryption.algorithm = algorithm.trim();
        if (!model.encryption.algorithm && record(def) && prop(def, 'KMSMasterKeyID'))
          model.encryption.algorithm = 'aws:kms';
      }
    }
    const versioning = prop(properties, 'VersioningConfiguration');
    if (record(versioning)) {
      model.versioning.present = true;
      const status = prop(versioning, 'Status');
      model.versioning.enabled = typeof status === 'string' && status.toLowerCase() === 'enabled';
      model.versioning.mfaDelete = truthyFlag(prop(versioning, 'MFADelete'));
    }
    if (truthyFlag(prop(properties, 'ObjectLockEnabled'))) {
      model.objectLock.present = true;
      model.objectLock.enabled = true;
    }
    const logging = prop(properties, 'LoggingConfiguration');
    if (record(logging)) {
      model.logging.present = true;
      const target = resolveCfnRef(
        prop(logging, 'DestinationBucketName', 'TargetBucket'),
        byLogical,
        nameByLogical,
      );
      if (target) {
        model.logging.enabled = true;
        model.logging.targetBucket = target;
      }
    }
    const cors = prop(properties, 'CorsConfiguration');
    if (record(cors)) {
      for (const ruleRaw of list(prop(cors, 'CorsRules'))) {
        if (!record(ruleRaw)) continue;
        const origins = list(prop(ruleRaw, 'AllowedOrigins')).map((x) => String(x));
        const methods = list(prop(ruleRaw, 'AllowedMethods')).map((x) => String(x).toUpperCase());
        model.cors.push({ allowedOrigins: origins, allowedMethods: methods });
      }
    }
    const lifecycle = prop(properties, 'LifecycleConfiguration');
    if (record(lifecycle)) {
      for (const ruleRaw of list(prop(lifecycle, 'Rules'))) {
        if (!record(ruleRaw)) continue;
        if (String(prop(ruleRaw, 'Status') ?? '').toLowerCase() === 'disabled') continue;
        const abort = prop(ruleRaw, 'AbortIncompleteMultipartUpload');
        if (record(abort)) {
          const days = Number(prop(abort, 'DaysAfterInitiation'));
          if (Number.isFinite(days) && days > 0) {
            model.lifecycle.present = true;
            model.lifecycle.abortIncompleteMultipartUpload = true;
            model.lifecycle.days = days;
          }
        }
      }
    }
    const tagList = prop(properties, 'Tags');
    if (Array.isArray(tagList)) {
      for (const tag of tagList) {
        if (record(tag) && typeof prop(tag, 'Key') === 'string')
          model.tags[String(prop(tag, 'Key'))] = String(prop(tag, 'Value') ?? '');
      }
    } else if (record(tagList)) {
      for (const [k, v] of Object.entries(tagList)) model.tags[k] = String(v);
    }
    buckets.push(model);
    byLogical.set(logicalId, model);
    byName.set(bucketName, model);
    nameByLogical.set(logicalId, bucketName);
  }

  for (const [logicalId, resourceRaw] of Object.entries(resourcesRaw)) {
    if (!record(resourceRaw)) continue;
    if (prop(resourceRaw, 'Type') !== 'AWS::S3::BucketPolicy') continue;
    const properties = record(prop(resourceRaw, 'Properties')) ? prop(resourceRaw, 'Properties') : {};
    const document = prop(properties, 'PolicyDocument');
    if (document === undefined) continue;
    let candidate: unknown = document;
    if (typeof document === 'string') {
      try {
        candidate = JSON.parse(document);
      } catch {
        notes.push(`Invalid AWS::S3::BucketPolicy document on ${logicalId}`);
        continue;
      }
    }
    try {
      const { policy } = parsePolicy(candidate);
      policies.push({
        policy,
        lines: policy.Statement.map(() => 1),
        file: filename,
        resource: logicalId,
      });
    } catch (error) {
      notes.push(
        `Invalid AWS::S3::BucketPolicy document on ${logicalId}: ${error instanceof Error ? error.message : 'parse error'}`,
      );
    }
  }

  return { policies, buckets, notes };
}

export function parseCloudFormationText(
  text: string,
  filename = 'template.yaml',
): { policies: PolicyContext[]; buckets: BucketModel[]; notes: string[] } {
  const trimmed = text.trim();
  let value: unknown;
  if (trimmed.startsWith('{')) {
    try {
      value = JSON.parse(trimmed);
    } catch {
      throw new PolicyError('Expected valid CloudFormation JSON');
    }
  } else {
    value = parseYamlSubset(text);
  }
  if (!record(value)) throw new PolicyError('Expected a CloudFormation template object');
  return parseCloudFormationObject(value, filename);
}

// ---------------------------------------------------------------------------
// Normalized config object & top-level input dispatcher
// ---------------------------------------------------------------------------

function bucketFromConfigObject(
  value: Record<string, unknown>,
  filename: string,
  notes: string[],
): { bucket: BucketModel; policies: PolicyContext[] } {
  const rawName = prop(value, 'bucket', 'bucketName', 'bucket_name', 'name');
  const name = typeof rawName === 'string' && rawName.trim() ? rawName.trim() : 'bucket';
  const bucket = newBucket(name, filename, 1);
  const acl = normalizeAcl(prop(value, 'acl'));
  if (acl) bucket.acls.push(acl);
  const pab = prop(value, 'publicAccessBlock', 'public_access_block');
  if (record(pab)) {
    bucket.publicAccessBlock.present = true;
    bucket.publicAccessBlock.blockPublicAcls = truthyFlag(prop(pab, 'blockPublicAcls', 'block_public_acls', 'BlockPublicAcls'));
    bucket.publicAccessBlock.ignorePublicAcls = truthyFlag(prop(pab, 'ignorePublicAcls', 'ignore_public_acls', 'IgnorePublicAcls'));
    bucket.publicAccessBlock.blockPublicPolicy = truthyFlag(prop(pab, 'blockPublicPolicy', 'block_public_policy', 'BlockPublicPolicy'));
    bucket.publicAccessBlock.restrictPublicBuckets = truthyFlag(prop(pab, 'restrictPublicBuckets', 'restrict_public_buckets', 'RestrictPublicBuckets'));
  } else if (prop(value, 'publicAccessBlock', 'public_access_block') === true) {
    bucket.publicAccessBlock = {
      present: true,
      blockPublicAcls: true,
      ignorePublicAcls: true,
      blockPublicPolicy: true,
      restrictPublicBuckets: true,
    };
  }
  const encryption = prop(value, 'encryption', 'bucketEncryption', 'bucket_encryption');
  if (record(encryption)) {
    bucket.encryption.present = true;
    const algorithm = prop(encryption, 'algorithm', 'sseAlgorithm', 'sse_algorithm', 'SSEAlgorithm');
    if (typeof algorithm === 'string' && algorithm.trim()) bucket.encryption.algorithm = algorithm.trim();
  } else if (typeof encryption === 'string') {
    bucket.encryption = { present: true, algorithm: encryption };
  } else if (encryption === true) {
    bucket.encryption = { present: true, algorithm: 'AES256' };
  }
  const versioning = prop(value, 'versioning');
  if (record(versioning)) {
    bucket.versioning.present = true;
    bucket.versioning.enabled = truthyFlag(prop(versioning, 'enabled', 'status')) || String(prop(versioning, 'status') ?? '').toLowerCase() === 'enabled';
    bucket.versioning.mfaDelete = truthyFlag(prop(versioning, 'mfaDelete', 'mfa_delete'));
  } else if (typeof versioning === 'boolean') {
    bucket.versioning = { present: true, enabled: versioning, mfaDelete: false };
  } else if (typeof versioning === 'string') {
    bucket.versioning = { present: true, enabled: versioning.toLowerCase() === 'enabled', mfaDelete: false };
  }
  const objectLock = prop(value, 'objectLock', 'object_lock', 'objectLockEnabled', 'object_lock_enabled');
  if (truthyFlag(objectLock) || objectLock === true) {
    bucket.objectLock.present = true;
    bucket.objectLock.enabled = true;
  }
  const logging = prop(value, 'logging', 'accessLogging', 'access_logging');
  if (record(logging)) {
    bucket.logging.present = true;
    bucket.logging.enabled = truthyFlag(prop(logging, 'enabled')) || Boolean(prop(logging, 'targetBucket', 'target_bucket'));
    const target = prop(logging, 'targetBucket', 'target_bucket');
    if (typeof target === 'string') bucket.logging.targetBucket = target;
  } else if (logging === true) {
    bucket.logging = { present: true, enabled: true };
  }
  const cors = prop(value, 'cors', 'corsRules', 'cors_rules');
  if (Array.isArray(cors)) {
    for (const rule of cors) {
      if (!record(rule)) continue;
      bucket.cors.push({
        allowedOrigins: list(prop(rule, 'allowedOrigins', 'allowed_origins', 'AllowedOrigins')).map(String),
        allowedMethods: list(prop(rule, 'allowedMethods', 'allowed_methods', 'AllowedMethods')).map((m) => String(m).toUpperCase()),
      });
    }
  }
  const lifecycle = prop(value, 'lifecycle', 'lifecycleConfiguration', 'lifecycle_configuration');
  if (record(lifecycle)) {
    const abort = prop(lifecycle, 'abortIncompleteMultipartUpload', 'abort_incomplete_multipart_upload');
    if (abort === true || (record(abort) && truthyFlag(prop(abort, 'enabled', 'days', 'daysAfterInitiation')) === true) || (typeof abort === 'number' && abort > 0)) {
      bucket.lifecycle = { present: true, abortIncompleteMultipartUpload: true };
    } else if (record(abort)) {
      const days = Number(prop(abort, 'days', 'daysAfterInitiation', 'days_after_initiation'));
      if (Number.isFinite(days) && days > 0)
        bucket.lifecycle = { present: true, abortIncompleteMultipartUpload: true, days };
    }
  } else if (lifecycle === true) {
    bucket.lifecycle = { present: true, abortIncompleteMultipartUpload: true };
  }
  const tags = prop(value, 'tags');
  if (record(tags)) for (const [k, v] of Object.entries(tags)) bucket.tags[k] = String(v);
  const purpose = prop(value, 'purpose');
  if (typeof purpose === 'string') bucket.purpose = purpose;

  const policies: PolicyContext[] = [];
  const rawPolicy = prop(value, 'policy', 'bucketPolicy', 'bucket_policy', 'policyDocument');
  if (rawPolicy !== undefined) {
    if (typeof rawPolicy === 'string') {
      try {
        const { policy } = parsePolicy(rawPolicy);
        policies.push({ policy, lines: policy.Statement.map(() => 1), file: filename });
      } catch (error) {
        notes.push(`Invalid bucket policy: ${error instanceof Error ? error.message : 'parse error'}`);
      }
    } else if (rawPolicy !== null) {
      try {
        const { policy } = parsePolicy(rawPolicy);
        policies.push({ policy, lines: policy.Statement.map(() => 1), file: filename });
      } catch (error) {
        notes.push(`Invalid bucket policy: ${error instanceof Error ? error.message : 'parse error'}`);
      }
    }
  }
  return { bucket, policies };
}

const CONFIG_KEYS = [
  'bucket',
  'bucketName',
  'bucket_name',
  'acl',
  'publicAccessBlock',
  'public_access_block',
  'encryption',
  'bucketEncryption',
  'bucket_encryption',
  'versioning',
  'objectLock',
  'object_lock',
  'objectLockEnabled',
  'object_lock_enabled',
  'logging',
  'accessLogging',
  'access_logging',
  'cors',
  'corsRules',
  'cors_rules',
  'lifecycle',
  'lifecycleConfiguration',
  'lifecycle_configuration',
  'tags',
  'purpose',
  'name',
];

const BUNDLE_KEYS = [
  'policy',
  'bucketPolicy',
  'bucket_policy',
  'policyJson',
  'policy_json',
  'terraform',
  'tf',
  'hcl',
  'cloudformation',
  'cfn',
  'template',
  'stack',
  'content',
  'input',
  'source',
];

function processTextInto(
  text: string,
  filename: string,
  out: ParsedInput,
  label?: string,
): void {
  const trimmed = text.trim();
  if (!trimmed) return;
  if (trimmed.length > 1_500_000) throw new PolicyError('Input is too large');
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    let parsed: unknown;
    let ok = false;
    try {
      parsed = JSON.parse(trimmed);
      ok = true;
    } catch {
      ok = false;
    }
    if (ok) {
      if (record(parsed) && 'Statement' in parsed && !record(parsed.Resources)) {
        const { policy, lines } = parsePolicy(text);
        out.policies.push({ policy, lines: lines.length ? lines : policy.Statement.map(() => 1), file: filename });
        return;
      }
      processValueInto(parsed, filename, out);
      return;
    }
    if (/\baws_s3_bucket/.test(trimmed) || /^resource\s+"/m.test(trimmed)) {
      const tf = parseTerraformText(text, filename);
      out.policies.push(...tf.policies);
      out.buckets.push(...tf.buckets);
      out.notes.push(...tf.notes);
      return;
    }
    throw new PolicyError(label ? `Expected valid JSON in ${label}` : 'Expected valid JSON');
  }
  if (/AWS::S3::Bucket|AWSTemplateFormatVersion/.test(text)) {
    const cfn = parseCloudFormationText(text, filename);
    out.policies.push(...cfn.policies);
    out.buckets.push(...cfn.buckets);
    out.notes.push(...cfn.notes);
    return;
  }
  if (/\baws_s3_bucket/.test(text) || /^\s*(?:resource|terraform|provider)\s/m.test(text) || /^\s*resource\s+"/m.test(text)) {
    const tf = parseTerraformText(text, filename);
    out.policies.push(...tf.policies);
    out.buckets.push(...tf.buckets);
    out.notes.push(...tf.notes);
    return;
  }
  throw new PolicyError(
    label
      ? `Expected a bucket policy JSON, Terraform or CloudFormation document in ${label}`
      : 'Expected a bucket policy JSON, Terraform or CloudFormation document',
  );
}

function processValueInto(value: unknown, filename: string, out: ParsedInput): void {
  if (Array.isArray(value)) throw new PolicyError('Expected an object');
  if (!record(value)) throw new PolicyError('Expected an object');
  const keys = Object.keys(value);

  // CloudFormation JSON template.
  if (record(value.Resources)) {
    const cfn = parseCloudFormationObject(value, filename);
    out.policies.push(...cfn.policies);
    out.buckets.push(...cfn.buckets);
    out.notes.push(...cfn.notes);
    return;
  }

  // Raw bucket policy.
  if ('Statement' in value) {
    const { policy, lines } = parsePolicy(value);
    out.policies.push({ policy, lines, file: filename });
    return;
  }

  // Bundle: policy + terraform + cloudformation.
  if (keys.some((k) => BUNDLE_KEYS.includes(k))) {
    const policyRaw = value.policy ?? value.bucketPolicy ?? value.bucket_policy ?? value.policyJson ?? value.policy_json;
    if (policyRaw !== undefined && policyRaw !== null) {
      if (typeof policyRaw === 'string') processTextInto(policyRaw, filename, out, 'policy');
      else processValueInto(policyRaw, filename, out);
    }
    const terraformRaw = value.terraform ?? value.tf ?? value.hcl;
    if (terraformRaw !== undefined && terraformRaw !== null) {
      const text = Array.isArray(terraformRaw) ? terraformRaw.map(String).join('\n') : String(terraformRaw);
      const tf = parseTerraformText(text, filename);
      out.policies.push(...tf.policies);
      out.buckets.push(...tf.buckets);
      out.notes.push(...tf.notes);
    }
    const cfnRaw = value.cloudformation ?? value.cfn ?? value.template ?? value.stack;
    if (cfnRaw !== undefined && cfnRaw !== null) {
      if (typeof cfnRaw === 'string') {
        const cfn = parseCloudFormationText(cfnRaw, filename);
        out.policies.push(...cfn.policies);
        out.buckets.push(...cfn.buckets);
        out.notes.push(...cfn.notes);
      } else if (record(cfnRaw)) {
        const cfn = parseCloudFormationObject(cfnRaw, filename);
        out.policies.push(...cfn.policies);
        out.buckets.push(...cfn.buckets);
        out.notes.push(...cfn.notes);
      }
    }
    const contentRaw = value.content ?? value.input ?? value.source;
    if (contentRaw !== undefined && contentRaw !== null && !policyRaw && !terraformRaw && !cfnRaw) {
      if (typeof contentRaw === 'string') processTextInto(contentRaw, filename, out);
      else processValueInto(contentRaw, filename, out);
    }
    return;
  }

  // Normalized config object.
  if (keys.some((k) => CONFIG_KEYS.includes(k))) {
    const { bucket, policies } = bucketFromConfigObject(value, filename, out.notes);
    out.buckets.push(bucket);
    out.policies.push(...policies);
    return;
  }

  throw new PolicyError('Unrecognized S3 input. Provide a bucket policy, Terraform, CloudFormation or a combined input object.');
}

export function parseS3Input(
  input: unknown,
  options: { filename?: string; bucket?: string; purpose?: string } = {},
): ParsedInput {
  const out: ParsedInput = {
    policies: [],
    buckets: [],
    notes: [],
    filename: options.filename?.trim() || (record(input) && typeof input.filename === 'string' ? input.filename : 'input.json'),
  };
  if (typeof input === 'string') {
    processTextInto(input, out.filename, out);
  } else if (input !== null && input !== undefined) {
    processValueInto(input, out.filename, out);
  } else {
    throw new PolicyError('Expected an S3 bucket policy, Terraform or CloudFormation document');
  }
  if (!out.policies.length && !out.buckets.length)
    throw new PolicyError(out.notes[0] ?? 'No S3 bucket policy or bucket configuration found');
  if (options.bucket && out.buckets.length) {
    const match = out.buckets.find((b) => b.name === options.bucket);
    if (match) out.buckets = [match];
  }
  if (options.purpose) for (const b of out.buckets) b.purpose = options.purpose;
  return out;
}
