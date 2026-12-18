import type { Policy, Statement } from './parser.ts';
import { generateHardened } from './harden.ts';

export const levels = ['none', 'critical', 'high', 'medium', 'low'] as const;
export type Level = (typeof levels)[number];
export type Severity = Exclude<Level, 'none'>;

export type RuleId =
  | 'S3001'
  | 'S3002'
  | 'S3003'
  | 'S3004'
  | 'S3005'
  | 'S3006'
  | 'S3007'
  | 'S3008'
  | 'S3009'
  | 'S3010'
  | 'S3011'
  | 'S3012'
  | 'S3013'
  | 'S3014';

export interface RuleInfo {
  id: RuleId;
  slug: string;
  path: string;
  title: string;
  severity: Severity;
  summary: string;
  why: string;
  fix: string;
}

const defs: {
  id: RuleId;
  slug: string;
  title: string;
  severity: Severity;
  summary: string;
  why: string;
  fix: string;
}[] = [
  {
    id: 'S3001',
    slug: 'wildcard-read-principal',
    title: 'Public read via wildcard principal',
    severity: 'critical',
    summary:
      'An Allow statement grants s3:GetObject or s3:ListBucket to Principal "*" without a restricting Condition.',
    why: 'Anyone on the internet can read or enumerate objects in the bucket as soon as the policy is attached.',
    fix: 'Remove the wildcard Allow and grant read access to explicit roles or accounts with conditions such as aws:PrincipalOrgID or aws:SourceVpc.',
  },
  {
    id: 'S3002',
    slug: 'public-write-access',
    title: 'Public write, delete or policy control',
    severity: 'critical',
    summary:
      'An Allow statement grants s3:PutObject, s3:DeleteObject or s3:PutBucketPolicy to Principal "*" without a restricting Condition.',
    why: 'Anonymous or arbitrary internet callers can overwrite, delete or hijack the bucket policy.',
    fix: 'Remove public write and policy-control grants. Use scoped IAM roles and conditions to authorise writes.',
  },
  {
    id: 'S3003',
    slug: 'missing-secure-transport-deny',
    title: 'Missing TLS enforcement Deny',
    severity: 'high',
    summary:
      'The bucket policy has Allow statements but no Deny statement for aws:SecureTransport == false, so cleartext HTTP requests are not blocked.',
    why: 'Requests over plain HTTP expose bucket names, object keys and data to interception on the network path.',
    fix: 'Add a Deny statement with Principal "*", Action s3:*, Resource on the bucket and objects, and Condition Bool aws:SecureTransport "false".',
  },
  {
    id: 'S3004',
    slug: 'public-access-block',
    title: 'Missing or partial Public Access Block',
    severity: 'high',
    summary:
      'The bucket has no complete Public Access Block: block_public_acls, ignore_public_acls, block_public_policy and restrict_public_buckets must all be enabled.',
    why: 'Public Access Block is the account and bucket safety net that stops accidental public ACLs and policies before they propagate.',
    fix: 'Add an aws_s3_bucket_public_access_block resource (or PublicAccessBlockConfiguration) with all four flags set to true.',
  },
  {
    id: 'S3005',
    slug: 'public-canned-acl',
    title: 'Public canned ACL',
    severity: 'critical',
    summary:
      'The bucket or bucket ACL uses a public canned ACL: public-read, public-read-write or authenticated-read.',
    why: 'Canned public ACLs expose objects independently of bucket policy review and can grant anonymous list or write access.',
    fix: 'Use bucket-owner-enforced object ownership and remove the public ACL. Grant access through scoped bucket policies or IAM only.',
  },
  {
    id: 'S3006',
    slug: 'missing-default-encryption',
    title: 'Missing default server-side encryption',
    severity: 'high',
    summary:
      'The bucket has no default server-side encryption configured with SSE-KMS or AES256.',
    why: 'Without default encryption, objects can be written without encryption or with inconsistent algorithms across clients.',
    fix: 'Configure aws_s3_bucket_server_side_encryption_configuration (or BucketEncryption) with AES256 or aws:kms.',
  },
  {
    id: 'S3007',
    slug: 'missing-bucket-versioning',
    title: 'Missing bucket versioning',
    severity: 'medium',
    summary: 'Bucket versioning is not enabled, so overwritten or deleted objects cannot be recovered.',
    why: 'Versioning is a primary control against accidental deletion, malicious overwrite and ransomware damage.',
    fix: 'Enable versioning with status Enabled (VersioningConfiguration.Status: Enabled).',
  },
  {
    id: 'S3008',
    slug: 'missing-mfa-delete-object-lock',
    title: 'Backup or audit bucket lacks MFA Delete or Object Lock',
    severity: 'high',
    summary:
      'A backup or audit bucket has neither MFA Delete nor Object Lock enabled to protect retained data from tampering.',
    why: 'An attacker with write access can destroy backup and audit evidence; MFA Delete or Object Lock makes that materially harder.',
    fix: 'Enable MFA Delete on versioning or enable S3 Object Lock on the backup or audit bucket.',
  },
  {
    id: 'S3009',
    slug: 'unconditioned-cross-account-access',
    title: 'Unconditioned cross-account access',
    severity: 'high',
    summary:
      'An Allow statement grants access to another AWS account or role without aws:PrincipalOrgID or aws:SourceAccount.',
    why: 'Cross-account grants without an organisation or source-account condition can be abused through confused-deputy and external account risk.',
    fix: 'Add a StringEquals condition on aws:PrincipalOrgID (organisation-owned accounts) or aws:SourceAccount (AWS services), or remove the external principal.',
  },
  {
    id: 'S3010',
    slug: 'missing-access-logging',
    title: 'Missing S3 server access logging',
    severity: 'medium',
    summary: 'S3 server access logging is not configured for the bucket.',
    why: 'Without access logs there is little evidence to investigate unexpected reads, writes or exfiltration.',
    fix: 'Add aws_s3_bucket_logging (or LoggingConfiguration) with a dedicated log target bucket and prefix.',
  },
  {
    id: 'S3011',
    slug: 'wildcard-s3-actions',
    title: 'Wildcard s3:* action in bucket policy',
    severity: 'high',
    summary: 'An Allow statement uses s3:* or * and grants every current and future S3 operation.',
    why: 'A wildcard action grant includes destructive and administrative operations that the workload never needs.',
    fix: 'Replace s3:* with the exact object or bucket actions the principal requires, scoped to named ARNs.',
  },
  {
    id: 'S3012',
    slug: 'permissive-cors',
    title: 'Overly permissive CORS with write methods',
    severity: 'high',
    summary:
      'A CORS rule allows AllowedOrigins "*" together with PUT or DELETE, letting any website drive writes against the bucket.',
    why: 'Wildcard CORS with write methods enables cross-site browser attacks and misuse of presigned browser flows.',
    fix: 'List explicit trusted origins and restrict AllowedMethods to the minimum required (typically GET and HEAD).',
  },
  {
    id: 'S3013',
    slug: 'unencrypted-upload',
    title: 'Unencrypted upload allowed',
    severity: 'high',
    summary:
      'The bucket policy allows s3:PutObject but has no Deny enforcing s3:x-amz-server-side-encryption.',
    why: 'Clients can upload objects with no encryption header, bypassing consistent server-side encryption enforcement.',
    fix: 'Add a Deny on s3:PutObject with Condition StringNotEquals s3:x-amz-server-side-encryption ["aws:kms","AES256"] (or Null true).',
  },
  {
    id: 'S3014',
    slug: 'incomplete-multipart-lifecycle',
    title: 'Missing lifecycle rule for incomplete multipart uploads',
    severity: 'medium',
    summary:
      'No lifecycle rule aborts incomplete multipart uploads after a number of days.',
    why: 'Orphaned multipart parts silently accumulate storage cost and can hold sensitive fragments indefinitely.',
    fix: 'Add a lifecycle rule with AbortIncompleteMultipartUpload (days_after_initiation set, for example 7 days).',
  },
];

export const rules: Record<RuleId, RuleInfo> = Object.fromEntries(
  defs.map((rule) => [
    rule.id,
    {
      ...rule,
      path: `/rules/${rule.id.toLowerCase()}-${rule.slug}`,
    },
  ]),
) as Record<RuleId, RuleInfo>;

export const RULE_IDS: RuleId[] = defs.map((rule) => rule.id);
export const ruleList: RuleInfo[] = RULE_IDS.map((id) => rules[id]);
export const RULES = ruleList;
export function rulePath(id: RuleId): string {
  return rules[id].path;
}

export interface RuleSample {
  filename: string;
  bucket: string;
  policy?: Policy;
  terraform?: string;
  cloudformation?: string;
  intro: string;
  fixExample: string;
  related: RuleId[];
}

const bucketArn = (bucket: string) => `arn:aws:s3:::${bucket}`;

const denyTls = (bucket: string): Statement => ({
  Sid: 'DenyInsecureTransport',
  Effect: 'Deny',
  Principal: '*',
  Action: 's3:*',
  Resource: [bucketArn(bucket), `${bucketArn(bucket)}/*`],
  Condition: { Bool: { 'aws:SecureTransport': 'false' } },
});

const denyUnencryptedUploads = (bucket: string): Statement => ({
  Sid: 'DenyUnencryptedObjectUploads',
  Effect: 'Deny',
  Principal: '*',
  Action: 's3:PutObject',
  Resource: `${bucketArn(bucket)}/*`,
  Condition: { StringNotEquals: { 's3:x-amz-server-side-encryption': ['aws:kms', 'AES256'] } },
});

const scopedRead = (bucket: string, action: string | string[] = 's3:GetObject'): Statement => ({
  Sid: 'ScopedAppRead',
  Effect: 'Allow',
  Principal: { AWS: 'arn:aws:iam::111122223333:role/AppRole' },
  Action: action,
  Resource: `${bucketArn(bucket)}/*`,
  Condition: { StringEquals: { 'aws:PrincipalOrgID': 'o-example123' } },
});

function policy(bucket: string, statements: Statement[]): Policy {
  return { Version: '2012-10-17', Statement: statements };
}

interface TfOptions {
  pab?: boolean | 'partial';
  acl?: string;
  encryption?: boolean;
  versioning?: boolean;
  mfaDelete?: boolean;
  objectLock?: boolean;
  logging?: boolean;
  cors?: boolean;
  lifecycle?: boolean;
}

function terraform(bucket: string, options: TfOptions = {}): string {
  const sections: string[] = [];
  sections.push(
    `resource "aws_s3_bucket" "this" {\n  bucket = ${JSON.stringify(bucket)}${options.acl ? `\n  acl = ${JSON.stringify(options.acl)}` : ''}${options.objectLock ? '\n  object_lock_enabled = true' : ''}\n}`,
  );
  if (options.pab !== false) {
    const partial = options.pab === 'partial';
    sections.push(`resource "aws_s3_bucket_public_access_block" "this" {
  bucket = aws_s3_bucket.this.id
  block_public_acls = true
  ignore_public_acls = true
  block_public_policy = ${partial ? 'false' : 'true'}
  restrict_public_buckets = true
}`);
  }
  if (options.encryption !== false) {
    sections.push(`resource "aws_s3_bucket_server_side_encryption_configuration" "this" {
  bucket = aws_s3_bucket.this.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}`);
  }
  if (options.versioning !== false) {
    sections.push(`resource "aws_s3_bucket_versioning" "this" {
  bucket = aws_s3_bucket.this.id
  versioning_configuration {
    status = "Enabled"${options.mfaDelete ? '\n    mfa_delete = "Enabled"' : ''}
  }
}`);
  }
  if (options.logging !== false) {
    sections.push(`resource "aws_s3_bucket_logging" "this" {
  bucket = aws_s3_bucket.this.id
  target_bucket = ${JSON.stringify(`${bucket}-logs`)}
  target_prefix = "logs/"
}`);
  }
  if (options.cors) {
    sections.push(`resource "aws_s3_bucket_cors_configuration" "this" {
  bucket = aws_s3_bucket.this.id
  cors_rule {
    allowed_origins = ["*"]
    allowed_methods = ["GET", "PUT"]
    allowed_headers = ["*"]
    max_age_seconds = 3000
  }
}`);
  }
  if (options.lifecycle !== false) {
    sections.push(`resource "aws_s3_bucket_lifecycle_configuration" "this" {
  bucket = aws_s3_bucket.this.id
  rule {
    id = "abort-incomplete-multipart-uploads"
    status = "Enabled"
    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }
}`);
  }
  return `${sections.join('\n\n')}\n`;
}

function fixFor(bucket: string): string {
  const hardened = generateHardened({ bucket });
  return `# Hardened S3 bucket policy\n${JSON.stringify(hardened.policy, null, 2)}\n\n# Hardened Terraform baseline\n${hardened.terraform}`;
}

const B = 'prod-app-data';

export const ruleSamples: Record<RuleId, RuleSample> = {
  S3001: {
    filename: 'bucket-policy.json',
    bucket: B,
    policy: policy(B, [
      denyTls(B),
      denyUnencryptedUploads(B),
      {
        Sid: 'PublicRead',
        Effect: 'Allow',
        Principal: '*',
        Action: ['s3:GetObject', 's3:ListBucket'],
        Resource: [bucketArn(B), `${bucketArn(B)}/*`],
      },
    ]),
    intro:
      'This synthetic bucket policy allows Principal "*" to read objects without a Condition. Every other policy control is already in place.',
    fixExample: fixFor(B),
    related: ['S3002', 'S3011', 'S3013'],
  },
  S3002: {
    filename: 'bucket-policy.json',
    bucket: B,
    policy: policy(B, [
      denyTls(B),
      denyUnencryptedUploads(B),
      {
        Sid: 'PublicWrite',
        Effect: 'Allow',
        Principal: '*',
        Action: ['s3:PutObject', 's3:DeleteObject', 's3:PutBucketPolicy'],
        Resource: `${bucketArn(B)}/*`,
      },
    ]),
    intro:
      'This synthetic bucket policy lets anyone overwrite, delete or replace the policy, while TLS and upload encryption denies are present.',
    fixExample: fixFor(B),
    related: ['S3001', 'S3013', 'S3011'],
  },
  S3003: {
    filename: 'bucket-policy.json',
    bucket: B,
    policy: policy(B, [denyUnencryptedUploads(B), scopedRead(B)]),
    intro:
      'This synthetic bucket policy grants only scoped organisation access and encrypts uploads, but it has no Deny for cleartext HTTP.',
    fixExample: fixFor(B),
    related: ['S3001', 'S3009', 'S3013'],
  },
  S3004: {
    filename: 'main.tf',
    bucket: B,
    terraform: terraform(B, { pab: 'partial' }),
    intro:
      'This Terraform bucket configures encryption, versioning, logging and lifecycle cleanup, but Public Access Block leaves block_public_policy disabled.',
    fixExample: fixFor(B),
    related: ['S3005', 'S3006', 'S3007'],
  },
  S3005: {
    filename: 'main.tf',
    bucket: B,
    terraform: terraform(B, { acl: 'public-read' }),
    intro:
      'This Terraform bucket uses the public-read canned ACL while all other bucket controls remain enabled.',
    fixExample: fixFor(B),
    related: ['S3004', 'S3001', 'S3002'],
  },
  S3006: {
    filename: 'main.tf',
    bucket: B,
    terraform: terraform(B, { encryption: false }),
    intro:
      'This Terraform bucket has Public Access Block, versioning, logging and lifecycle cleanup, but no default encryption configuration.',
    fixExample: fixFor(B),
    related: ['S3007', 'S3013', 'S3004'],
  },
  S3007: {
    filename: 'main.tf',
    bucket: B,
    terraform: terraform(B, { versioning: false }),
    intro:
      'This Terraform bucket has public access blocks, encryption, logging and lifecycle rules, but versioning is not enabled.',
    fixExample: fixFor(B),
    related: ['S3006', 'S3008', 'S3014'],
  },
  S3008: {
    filename: 'main.tf',
    bucket: 'prod-audit-backups',
    terraform: terraform('prod-audit-backups', {
      versioning: true,
      mfaDelete: false,
      objectLock: false,
    }),
    intro:
      'This backup bucket enables versioning and every other baseline control, but neither MFA Delete nor Object Lock protects the retained audit data.',
    fixExample: fixFor('prod-audit-backups'),
    related: ['S3007', 'S3010', 'S3004'],
  },
  S3009: {
    filename: 'bucket-policy.json',
    bucket: B,
    policy: policy(B, [
      denyTls(B),
      denyUnencryptedUploads(B),
      {
        Sid: 'PartnerRead',
        Effect: 'Allow',
        Principal: { AWS: 'arn:aws:iam::222222222222:root' },
        Action: 's3:GetObject',
        Resource: `${bucketArn(B)}/*`,
      },
    ]),
    intro:
      'This synthetic bucket policy trusts another AWS account without an aws:PrincipalOrgID or aws:SourceAccount condition.',
    fixExample: fixFor(B),
    related: ['S3001', 'S3003', 'S3011'],
  },
  S3010: {
    filename: 'main.tf',
    bucket: B,
    terraform: terraform(B, { logging: false }),
    intro:
      'This Terraform bucket configures public access blocks, encryption, versioning and lifecycle cleanup, but no server access logging.',
    fixExample: fixFor(B),
    related: ['S3004', 'S3007', 'S3014'],
  },
  S3011: {
    filename: 'bucket-policy.json',
    bucket: B,
    policy: policy(B, [
      denyTls(B),
      denyUnencryptedUploads(B),
      scopedRead(B, 's3:*'),
    ]),
    intro:
      'This synthetic bucket policy gives a scoped role the s3:* wildcard action on every object instead of explicit operations.',
    fixExample: fixFor(B),
    related: ['S3001', 'S3002', 'S3009'],
  },
  S3012: {
    filename: 'main.tf',
    bucket: B,
    terraform: terraform(B, { cors: true }),
    intro:
      'This Terraform bucket has every baseline control, but its CORS rule allows AllowedOrigins "*" with the PUT method.',
    fixExample: fixFor(B),
    related: ['S3004', 'S3005', 'S3014'],
  },
  S3013: {
    filename: 'bucket-policy.json',
    bucket: B,
    policy: policy(B, [denyTls(B), scopedRead(B, ['s3:PutObject', 's3:GetObject'])]),
    intro:
      'This synthetic bucket policy allows scoped uploads but has no Deny requiring s3:x-amz-server-side-encryption on PutObject.',
    fixExample: fixFor(B),
    related: ['S3006', 'S3002', 'S3003'],
  },
  S3014: {
    filename: 'main.tf',
    bucket: B,
    terraform: terraform(B, { lifecycle: false }),
    intro:
      'This Terraform bucket has public access blocks, encryption, versioning and logging, but no lifecycle rule aborts incomplete multipart uploads.',
    fixExample: fixFor(B),
    related: ['S3007', 'S3010', 'S3004'],
  },
};

export type RuleSampleInput = {
  policy?: Policy;
  terraform?: string;
  cloudformation?: string;
  bucket?: string;
  filename?: string;
};
