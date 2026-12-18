import {
  list,
  parsePolicy,
  record,
  type Policy,
  type Statement,
} from './parser.ts';
import {
  accountPrincipals,
  coversGrant,
  extractBucketFromPolicy,
  hasRestrictingCondition,
  isWildcardPrincipal,
  policyGuards,
} from './utils.ts';

export interface HardenOptions {
  bucket?: string;
  policy?: unknown;
  principal?: string;
  algorithm?: string;
  kmsKey?: string;
}

function cleanBucket(value: string | undefined): string {
  let bucket = (value ?? '').trim();
  bucket = bucket.replace(/^arn:aws(?:-[a-z-]+)?:s3:::/i, '').replace(/\/.*$/, '');
  bucket = bucket.replace(/[^A-Za-z0-9._-]+/g, '-').replace(/^-+|-+$/g, '');
  if (!bucket) return 'secure-bucket';
  return bucket.slice(0, 63);
}

function sourceOf(
  input: unknown,
  options: HardenOptions,
): { bucket?: string; policy?: Policy; notes: string[] } {
  const notes: string[] = [];
  let bucket = options.bucket;
  let policy: Policy | undefined;
  const rawPolicy = options.policy;
  if (rawPolicy !== undefined && rawPolicy !== null) {
    if (typeof rawPolicy === 'string') {
      try {
        policy = parsePolicy(rawPolicy).policy;
      } catch (error) {
        notes.push(
          `Could not parse supplied policy: ${error instanceof Error ? error.message : 'invalid JSON'}`,
        );
      }
    } else {
      try {
        policy = parsePolicy(rawPolicy).policy;
      } catch (error) {
        notes.push(
          `Could not parse supplied policy: ${error instanceof Error ? error.message : 'invalid policy'}`,
        );
      }
    }
  }
  if (typeof input === 'string') {
    const trimmed = input.trim();
    if (trimmed.startsWith('{')) {
      if (!policy) {
        try {
          policy = parsePolicy(trimmed).policy;
        } catch (error) {
          notes.push(
            `Could not parse supplied policy: ${error instanceof Error ? error.message : 'invalid JSON'}`,
          );
        }
      }
    } else if (trimmed && !bucket) {
      bucket = trimmed;
    }
  } else if (record(input)) {
    if (!bucket) {
      const candidate = input.bucket ?? input.bucketName ?? input.bucket_name;
      if (typeof candidate === 'string') bucket = candidate;
    }
    if (!policy) {
      const candidate = input.policy ?? input.bucketPolicy ?? input.bucket_policy;
      if (candidate !== undefined && candidate !== null) {
        if (typeof candidate === 'string') {
          try {
            policy = parsePolicy(candidate).policy;
          } catch {
            /* ignore */
          }
        } else {
          try {
            policy = parsePolicy(candidate).policy;
          } catch {
            /* ignore */
          }
        }
      } else if ('Statement' in input) {
        try {
          policy = parsePolicy(input).policy;
        } catch {
          /* ignore */
        }
      }
    }
  }
  return { bucket, policy, notes };
}

function wildcardActionsRemoved(statement: Statement): {
  statement: Statement | null;
  removed: string[];
} {
  const actions = list(statement.Action);
  if (!actions.length) return { statement, removed: [] };
  const kept = actions.filter((action) => {
    if (typeof action !== 'string') return false;
    const normalized = action.trim().toLowerCase();
    return normalized !== '*' && normalized !== 's3:*';
  });
  const removed = actions.filter((action) => !kept.includes(action)).map(String);
  if (!kept.length) return { statement: null, removed };
  if (removed.length) {
    return {
      statement: { ...statement, Action: kept.length === 1 ? kept[0] : kept },
      removed,
    };
  }
  return { statement, removed };
}

export function buildHardenedPolicy(
  input?: unknown,
  options: HardenOptions = {},
): Policy {
  const source = sourceOf(input, options);
  const policy = source.policy;
  const bucket = cleanBucket(options.bucket ?? source.bucket ?? (policy ? extractBucketFromPolicy(policy) : undefined));
  const bucketArn = `arn:aws:s3:::${bucket}`;

  const preservedDenies: Statement[] = [];
  const preservedAllows: Statement[] = [];
  if (policy) {
    for (const statement of policy.Statement) {
      if (statement.Effect === 'Deny') {
        preservedDenies.push(statement);
        continue;
      }
      if (isWildcardPrincipal(statement.Principal)) continue;
      if (statement.NotPrincipal) continue;
      const accounts = accountPrincipals(statement);
      if (accounts.length && !hasRestrictingCondition(statement, 'account'))
        continue;
      const filtered = wildcardActionsRemoved(statement);
      if (filtered.statement) preservedAllows.push(filtered.statement);
    }
  }

  const guards = policyGuards(preservedDenies);
  const tls: Statement = {
    Sid: 'DenyInsecureTransport',
    Effect: 'Deny',
    Principal: '*',
    Action: 's3:*',
    Resource: [bucketArn, `${bucketArn}/*`],
    Condition: { Bool: { 'aws:SecureTransport': 'false' } },
  };
  const encryption: Statement = {
    Sid: 'DenyUnencryptedObjectUploads',
    Effect: 'Deny',
    Principal: '*',
    Action: 's3:PutObject',
    Resource: `${bucketArn}/*`,
    Condition: { StringNotEquals: { 's3:x-amz-server-side-encryption': ['aws:kms', 'AES256'] } },
  };
  const statements: Statement[] = [];
  for (const [required, existing] of [[encryption, guards.upload], [tls, guards.transport]] as const) {
    if (coversGrant(existing, required)) continue;
    if (policy?.Statement.some((s) => s.Sid === required.Sid)) delete required.Sid;
    statements.push(required);
  }
  const seen = new Set<string>();
  for (const statement of [...preservedDenies, ...preservedAllows]) {
    const key = JSON.stringify(statement);
    if (seen.has(key)) continue;
    seen.add(key);
    statements.push(statement);
  }
  return { Version: '2012-10-17', Statement: statements };
}

function hclValue(value: unknown, indent = 0): string {
  const pad = ' '.repeat(indent);
  const inner = ' '.repeat(indent + 2);
  if (value === null || value === undefined) return 'null';
  if (typeof value === 'string') return JSON.stringify(value);
  if (typeof value === 'number' || typeof value === 'boolean') return String(value);
  if (Array.isArray(value)) {
    if (!value.length) return '[]';
    return `[\n${value.map((item) => `${inner}${hclValue(item, indent + 2)}`).join('\n')}\n${pad}]`;
  }
  if (record(value)) {
    const entries = Object.entries(value);
    if (!entries.length) return '{}';
    return `{\n${entries
      .map(([key, item]) => `${inner}${JSON.stringify(key)} = ${hclValue(item, indent + 2)}`)
      .join('\n')}\n${pad}}`;
  }
  return JSON.stringify(String(value));
}

export function generateHardenedPolicy(
  input?: unknown,
  options: HardenOptions = {},
): Policy {
  return buildHardenedPolicy(input, options);
}

export function generateHardenedTerraform(
  input?: unknown,
  options: HardenOptions = {},
): string {
  const source = sourceOf(input, options);
  const policy = buildHardenedPolicy(input, {
    ...options,
    bucket: options.bucket ?? source.bucket,
    policy: options.policy ?? source.policy,
  });
  const bucket = cleanBucket(
    options.bucket ?? source.bucket ?? (source.policy ? extractBucketFromPolicy(source.policy) : undefined),
  );
  const algorithm = options.algorithm?.trim() || 'AES256';
  const kmsLine =
    algorithm.toLowerCase().startsWith('aws:kms') || options.kmsKey
      ? `\n      kms_master_key_id = ${JSON.stringify(options.kmsKey ?? 'alias/aws/s3')}`
      : '';
  return `resource "aws_s3_bucket" "this" {
  bucket = ${JSON.stringify(bucket)}
}

resource "aws_s3_bucket_public_access_block" "this" {
  bucket = aws_s3_bucket.this.id
  block_public_acls = true
  ignore_public_acls = true
  block_public_policy = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "this" {
  bucket = aws_s3_bucket.this.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = ${JSON.stringify(algorithm)}${kmsLine}
    }
  }
}

resource "aws_s3_bucket_versioning" "this" {
  bucket = aws_s3_bucket.this.id
  versioning_configuration {
    status = "Enabled"
    mfa_delete = "Enabled"
  }
}

resource "aws_s3_bucket_logging" "this" {
  bucket = aws_s3_bucket.this.id
  target_bucket = ${JSON.stringify(`${bucket}-logs`)}
  target_prefix = "logs/"
}

resource "aws_s3_bucket_lifecycle_configuration" "this" {
  bucket = aws_s3_bucket.this.id
  rule {
    id = "abort-incomplete-multipart-uploads"
    status = "Enabled"
    filter {}
    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }
}

resource "aws_s3_bucket_policy" "this" {
  bucket = aws_s3_bucket.this.id
  policy = jsonencode(${hclValue(policy, 2)})
}
`;
}

export interface HardenedBundle {
  bucket: string;
  policy: Policy;
  terraform: string;
  notes: string[];
}

export function generateHardened(
  input?: unknown,
  options: HardenOptions = {},
): HardenedBundle {
  const source = sourceOf(input, options);
  const bucket = cleanBucket(
    options.bucket ?? source.bucket ?? (source.policy ? extractBucketFromPolicy(source.policy) : undefined),
  );
  const policy = buildHardenedPolicy(input, { ...options, bucket });
  const terraform = generateHardenedTerraform(bucket, { ...options, bucket, policy });
  return { bucket, policy, terraform, notes: source.notes };
}

export const generateHardenedS3Policy = generateHardenedPolicy;
export const hardenedS3Policy = buildHardenedPolicy;
