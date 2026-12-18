import {
  parsePolicy,
  parseS3Input,
  PolicyError,
  type BucketModel,
  type Policy,
  type PolicyContext,
} from './parser.ts';
import {
  levels,
  rules,
  ruleList,
  RULE_IDS,
  rulePath,
  ruleSamples,
  type Level,
  type RuleId,
  type RuleInfo,
  type Severity,
} from './rules.ts';
import {
  accountPrincipals,
  coversGrant,
  extractBucketFromPolicy,
  hasRestrictingCondition,
  isPublicCannedAcl,
  isWildcardPrincipal,
  policyGuards,
  statementHasAction,
} from './utils.ts';
import {
  buildHardenedPolicy,
  generateHardened,
  generateHardenedPolicy,
  generateHardenedS3Policy,
  generateHardenedTerraform,
  hardenedS3Policy,
  type HardenOptions,
  type HardenedBundle,
} from './harden.ts';
import { list } from './parser.ts';

export { PolicyError, parsePolicy, parseS3Input } from './parser.ts';
export {
  parseTerraformText,
  parseCloudFormationObject,
  parseCloudFormationText,
  parseYamlSubset,
  parseHclBlocks,
  parseHclExpression,
  record,
  list,
} from './parser.ts';
export {
  levels,
  rules,
  ruleList,
  RULE_IDS,
  rulePath,
  ruleSamples,
};
export {
  generateHardened,
  buildHardenedPolicy,
  generateHardenedPolicy,
  generateHardenedS3Policy,
  generateHardenedTerraform,
  hardenedS3Policy,
};
export type {
  Level,
  RuleId,
  RuleInfo,
  Severity,
  Policy,
  PolicyContext,
  BucketModel,
  HardenOptions,
  HardenedBundle,
};

export interface Finding {
  rule: RuleId;
  id: RuleId;
  severity: Severity;
  title: string;
  message: string;
  fix: string;
  file: string;
  line: number;
  statement?: number;
  resource?: string;
}

export interface Summary {
  total: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  errors: number;
  warnings: number;
}

export interface Report {
  product: 's3guard';
  filename: string;
  generatedAt: string;
  findings: Finding[];
  summary: Summary;
  byRule: Partial<Record<RuleId, number>>;
  policy?: Policy;
  policies: number;
  buckets: string[];
  hardenedPolicy: Policy;
  hardenedTerraform: string;
  hardened: { policy: Policy; terraform: string; notes: string[] };
  rewrite: Policy;
  notes: string[];
  passed: boolean;
}

export interface AuditOptions {
  filename?: string;
  bucket?: string;
  purpose?: string;
  accountId?: string;
  backup?: boolean;
}

export interface Target {
  file: string;
  line: number;
  statement?: number;
  resource?: string;
}

function isBackupOrAuditBucket(bucket: BucketModel, options: AuditOptions): boolean {
  if (options.backup === true) return true;
  if (options.purpose && /backup|audit/i.test(options.purpose)) return true;
  if (bucket.purpose && /backup|audit/i.test(bucket.purpose)) return true;
  if (/backup|audit/i.test(bucket.name)) return true;
  for (const [key, value] of Object.entries(bucket.tags)) {
    if (/purpose|use|classif|type|cadence/i.test(key) && /backup|audit/i.test(value)) return true;
  }
  return false;
}

export function audit(input: unknown, options: AuditOptions = {}): Report {
  const parsed = parseS3Input(input, {
    filename: options.filename,
    bucket: options.bucket,
    purpose: options.purpose,
  });
  const { policies, buckets, notes, filename } = parsed;
  const findings: Finding[] = [];

  function flag(ruleId: RuleId, detail: string, target: Target): void {
    const info = rules[ruleId];
    findings.push({
      rule: ruleId,
      id: ruleId,
      severity: info.severity,
      title: info.title,
      message: detail,
      fix: info.fix,
      file: target.file,
      line: Math.max(1, target.line || 1),
      ...(target.statement !== undefined ? { statement: target.statement } : {}),
      ...(target.resource !== undefined ? { resource: target.resource } : {}),
    });
  }

  for (const context of policies) {
    const { policy, lines, file, resource } = context;
    const guards = policyGuards(policy.Statement);
    let insecureLine: number | undefined;
    let unencryptedLine: number | undefined;
    for (const [index, statement] of policy.Statement.entries()) {
      if (statement.Effect !== 'Allow') continue;
      const line = lines[index] ?? 1;
      const sid = statement.Sid ? `"${statement.Sid}" ` : '';
      const wildcard = isWildcardPrincipal(statement.Principal);
      const restricting = wildcard && hasRestrictingCondition(statement);
      const read =
        statementHasAction(statement, 's3:GetObject') ||
        statementHasAction(statement, 's3:ListBucket');
      const write =
        statementHasAction(statement, 's3:PutObject') ||
        statementHasAction(statement, 's3:DeleteObject') ||
        statementHasAction(statement, 's3:PutBucketPolicy');
      if (wildcard && read && !restricting)
        flag(
          'S3001',
          `Allow statement ${sid}grants read/list access to Principal "*" without a restricting Condition.`,
          { file, line, statement: index, resource },
        );
      if (wildcard && write && !restricting)
        flag(
          'S3002',
          `Allow statement ${sid}grants public write, delete or policy-control actions to Principal "*" without a restricting Condition.`,
          { file, line, statement: index, resource },
        );
      const wildcardActions = list(statement.Action).filter(
        (action) =>
          typeof action === 'string' &&
          ['*', 's3:*'].includes(action.trim().toLowerCase()),
      );
      if (wildcardActions.length)
        flag(
          'S3011',
          `Allow statement ${sid}uses wildcard action ${wildcardActions.join(', ')} instead of explicit S3 operations.`,
          { file, line, statement: index, resource },
        );
      const accounts = accountPrincipals(statement);
      if (accounts.length && !hasRestrictingCondition(statement, 'account')) {
        const external = options.accountId
          ? accounts.filter((account) => account !== options.accountId)
          : accounts;
        if (external.length)
          flag(
            'S3009',
            `Allow statement ${sid}grants access to external AWS account(s) ${external.join(', ')} without aws:PrincipalOrgID or aws:SourceAccount.`,
            { file, line, statement: index, resource },
          );
      }
      if (insecureLine === undefined && !coversGrant(guards.transport, statement))
        insecureLine = line;
      if (unencryptedLine === undefined && statementHasAction(statement, 's3:PutObject') &&
          !coversGrant(guards.upload, statement, true))
        unencryptedLine = line;
    }
    if (insecureLine !== undefined)
      flag(
        'S3003',
        'The allowed access is not fully covered by a Deny for aws:SecureTransport == false.',
        { file, line: insecureLine, resource },
      );
    if (unencryptedLine !== undefined)
      flag(
        'S3013',
        'Bucket policy allows s3:PutObject without a Deny requiring s3:x-amz-server-side-encryption.',
        { file, line: unencryptedLine, resource },
      );
  }

  for (const bucket of buckets) {
    const target: Target = {
      file: bucket.file,
      line: bucket.line,
      ...(bucket.resource ? { resource: bucket.resource } : {}),
    };
    const pab = bucket.publicAccessBlock;
    if (!pab.present) {
      flag(
        'S3004',
        'Bucket has no Public Access Block; block_public_acls, ignore_public_acls, block_public_policy and restrict_public_buckets are all missing.',
        target,
      );
    } else {
      const missing: string[] = [];
      if (!pab.blockPublicAcls) missing.push('block_public_acls');
      if (!pab.ignorePublicAcls) missing.push('ignore_public_acls');
      if (!pab.blockPublicPolicy) missing.push('block_public_policy');
      if (!pab.restrictPublicBuckets) missing.push('restrict_public_buckets');
      if (missing.length)
        flag(
          'S3004',
          `Public Access Block is partial; enable ${missing.join(', ')}.`,
          target,
        );
    }
    const publicAcls = bucket.acls.filter(isPublicCannedAcl);
    if (publicAcls.length)
      flag(
        'S3005',
        `Bucket uses public canned ACL ${[...new Set(publicAcls)].join(', ')}.`,
        target,
      );
    const algorithm = bucket.encryption.algorithm?.trim().toLowerCase();
    const validAlgorithms = ['aes256', 'aws:kms', 'aws:kms:dsse'];
    if (!bucket.encryption.present)
      flag(
        'S3006',
        'Bucket has no default server-side encryption configuration (SSE-KMS or AES256).',
        target,
      );
    else if (!algorithm || !validAlgorithms.includes(algorithm))
      flag(
        'S3006',
        `Bucket default encryption algorithm ${algorithm ? `"${algorithm}"` : '(unset)'} is not SSE-KMS or AES256.`,
        target,
      );
    if (!bucket.versioning.enabled)
      flag('S3007', 'Bucket versioning is not enabled, weakening recovery from overwrite or ransomware.', target);
    if (isBackupOrAuditBucket(bucket, options) && !bucket.versioning.mfaDelete && !bucket.objectLock.enabled)
      flag(
        'S3008',
        'Backup or audit bucket has neither MFA Delete nor Object Lock enabled.',
        target,
      );
    if (!bucket.logging.enabled)
      flag('S3010', 'S3 server access logging is not configured for the bucket.', target);
    const permissiveCors = bucket.cors.some(
      (rule) =>
        rule.allowedOrigins.some((origin) => origin.trim() === '*') &&
        rule.allowedMethods.some((method) => ['PUT', 'DELETE'].includes(method.toUpperCase())),
    );
    if (permissiveCors)
      flag(
        'S3012',
        'CORS rule allows AllowedOrigins "*" together with PUT or DELETE methods.',
        target,
      );
    if (!bucket.lifecycle.abortIncompleteMultipartUpload)
      flag(
        'S3014',
        'No lifecycle rule aborts incomplete multipart uploads after a bounded number of days.',
        target,
      );
  }

  findings.sort(
    (a, b) =>
      levels.indexOf(a.severity) - levels.indexOf(b.severity) ||
      a.rule.localeCompare(b.rule) ||
      a.file.localeCompare(b.file) ||
      a.line - b.line ||
      (a.statement ?? 0) - (b.statement ?? 0),
  );

  const summary: Summary = {
    total: findings.length,
    critical: findings.filter((f) => f.severity === 'critical').length,
    high: findings.filter((f) => f.severity === 'high').length,
    medium: findings.filter((f) => f.severity === 'medium').length,
    low: findings.filter((f) => f.severity === 'low').length,
    errors: findings.filter((f) => f.severity === 'critical' || f.severity === 'high').length,
    warnings: findings.filter((f) => f.severity === 'medium' || f.severity === 'low').length,
  };
  const byRule: Partial<Record<RuleId, number>> = {};
  for (const finding of findings)
    byRule[finding.rule] = (byRule[finding.rule] ?? 0) + 1;

  const firstPolicy = policies[0]?.policy;
  const bucketName =
    options.bucket ??
    buckets[0]?.name ??
    (firstPolicy ? extractBucketFromPolicy(firstPolicy) : undefined) ??
    'example-bucket';
  const hardened = generateHardened(firstPolicy ?? { bucket: bucketName }, { bucket: bucketName });
  const allNotes = [...new Set([...notes, ...hardened.notes])];

  return {
    product: 's3guard',
    filename,
    generatedAt: new Date().toISOString(),
    findings,
    summary,
    byRule,
    ...(firstPolicy ? { policy: firstPolicy } : {}),
    policies: policies.length,
    buckets: buckets.map((bucket) => bucket.name),
    hardenedPolicy: hardened.policy,
    hardenedTerraform: hardened.terraform,
    hardened: {
      policy: hardened.policy,
      terraform: hardened.terraform,
      notes: hardened.notes,
    },
    rewrite: hardened.policy,
    notes: allNotes,
    passed: findings.length === 0,
  };
}

export function fails(findings: Finding[], threshold: Level): boolean {
  if (threshold === 'none') return false;
  const index = levels.indexOf(threshold);
  return findings.some((finding) => levels.indexOf(finding.severity) <= index);
}

export function failsReport(report: Report, threshold: Level): boolean {
  return fails(report.findings, threshold);
}

export {
  formats,
  format,
  render,
  renderMarkdown,
  csvField,
  toCSV,
  exportAuditCSV,
  exportFindingsCSV,
  findingsCSV,
  exportCSV,
  csvEscape,
  buildAuditPDFString,
  buildAuditPDF,
  exportAuditPDF,
  svgEscape,
  renderBadgeSVG,
  exportBadgeSVG,
} from './export.ts';
export type { Format, PdfOptions } from './export.ts';
