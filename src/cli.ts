#!/usr/bin/env bun
import { readFileSync, writeFileSync } from 'node:fs';
import { basename, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  audit,
  fails,
  levels,
  rules,
  RULE_IDS,
  type AuditOptions,
  type Level,
} from './engine/index.ts';
import { formats, format } from './engine/export.ts';
import { serveMcp } from './mcp.ts';

const usage = `s3guard check <bucket-policy.json|main.tf|template.yaml|-> [--format ${formats.join('|')}] [--fail-on ${levels.join('|')}] [--terraform file] [--cloudformation file] [--account-id 123456789012] [--bucket name] [--purpose backup|audit] [--backup] [-o report] [--summary file.md]
s3guard rules
s3guard mcp`;

export interface CliIo {
  out(line: string): void;
  err(line: string): void;
}

function readText(path: string, label: string): string {
  const data = readFileSync(path === '-' ? 0 : path);
  if (data.byteLength > 5_000_000) throw new Error(`${label} exceeds 5 MB`);
  return data.toString('utf8');
}

function parseFlags(args: string[]): { positional: string[]; flags: Map<string, string | true> } {
  const positional: string[] = [];
  const flags = new Map<string, string | true>();
  const valueFlags = new Set([
    '--format',
    '--fail-on',
    '--terraform',
    '--tf',
    '--cloudformation',
    '--cfn',
    '--account-id',
    '--bucket',
    '--purpose',
    '--filename',
    '-o',
    '--output',
    '--summary',
  ]);
  const boolFlags = new Set(['--backup', '--help', '-h']);
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === '--') {
      positional.push(...args.slice(i + 1));
      break;
    }
    if (arg.startsWith('-') && arg !== '-') {
      if (boolFlags.has(arg)) {
        flags.set(arg, true);
        continue;
      }
      if (!valueFlags.has(arg) || i + 1 >= args.length || flags.has(arg))
        throw new Error(usage);
      flags.set(arg, args[++i]);
      continue;
    }
    positional.push(arg);
  }
  return { positional, flags };
}

function looksLikeTerraform(text: string): boolean {
  return /\baws_s3_bucket\b/.test(text) || /^\s*resource\s+"/m.test(text);
}

function looksLikeCloudFormation(text: string): boolean {
  return /AWS::S3::Bucket|AWSTemplateFormatVersion/.test(text);
}

function run(argv: string[], io: CliIo): number {
  const [command, ...rest] = argv;
  if (!command || command === '--help' || command === '-h') {
    io.out(usage);
    return command ? 0 : 2;
  }
  if (command === '--version') {
    io.out('1.0.0');
    return 0;
  }
  if (command === 'mcp') {
    void serveMcp();
    return 0;
  }
  if (command === 'rules') {
    for (const id of RULE_IDS) {
      const rule = rules[id];
      io.out(`${rule.id} ${rule.severity.toUpperCase()} ${rule.title} — ${rule.summary}`);
    }
    return 0;
  }
  if (command !== 'check') {
    io.err(`Unknown command: ${command}`);
    io.err(usage);
    return 2;
  }
  const { positional, flags } = parseFlags(rest);
  if (flags.has('--help') || flags.has('-h')) {
    io.out(usage);
    return 0;
  }
  const path = positional[0];
  if (!path || positional.length > 1) throw new Error(usage);
  const requestedFormat = (flags.get('--format') as string | undefined) ?? 'text';
  if (!(formats as readonly string[]).includes(requestedFormat))
    throw new Error(`Unknown format: ${requestedFormat}`);
  const threshold = ((flags.get('--fail-on') as string | undefined) ?? 'high') as Level;
  if (!(levels as readonly string[]).includes(threshold))
    throw new Error(`Unknown fail-on threshold: ${String(threshold)}`);

  let mainText: string;
  try {
    mainText = readText(path, 'Input file');
  } catch (error) {
    throw new Error(
      error instanceof Error && 'code' in error
        ? `Could not read ${path === '-' ? 'stdin' : path}`
        : error instanceof Error
          ? error.message
          : 'Could not read input',
    );
  }
  const tfFlag = (flags.get('--terraform') ?? flags.get('--tf')) as string | undefined;
  const cfnFlag = (flags.get('--cloudformation') ?? flags.get('--cfn')) as string | undefined;
  const filenameFlag = flags.get('--filename') as string | undefined;
  const filename = filenameFlag?.trim() || (path === '-' ? 'stdin.json' : basename(path));

  let input: unknown;
  if (tfFlag || cfnFlag) {
    const bundle: Record<string, unknown> = {};
    if (looksLikeTerraform(mainText)) bundle.terraform = mainText;
    else if (looksLikeCloudFormation(mainText)) bundle.cloudformation = mainText;
    else if (mainText.trim()) bundle.policy = mainText;
    if (tfFlag) bundle.terraform = readText(tfFlag, 'Terraform file');
    if (cfnFlag) bundle.cloudformation = readText(cfnFlag, 'CloudFormation file');
    input = bundle;
  } else {
    input = mainText;
  }

  const options: AuditOptions = { filename };
  if (flags.has('--account-id')) options.accountId = String(flags.get('--account-id'));
  if (flags.has('--bucket')) options.bucket = String(flags.get('--bucket'));
  if (flags.has('--purpose')) options.purpose = String(flags.get('--purpose'));
  if (flags.has('--backup')) options.backup = true;

  const report = audit(input, options);
  const result = format(report, requestedFormat as (typeof formats)[number], filename);
  const outputPath = (flags.get('-o') ?? flags.get('--output')) as string | undefined;
  if (outputPath) writeFileSync(outputPath, result + '\n');
  else io.out(result);
  const summaryPath = flags.get('--summary') as string | undefined;
  if (summaryPath) writeFileSync(summaryPath, format(report, 'markdown', filename) + '\n');
  return fails(report.findings, threshold) ? 1 : 0;
}

export function runCli(
  argv: string[],
  io: CliIo = { out: (line) => console.log(line), err: (line) => console.error(line) },
): number {
  try {
    return run(argv, io);
  } catch (error) {
    io.err(
      `s3guard: ${error instanceof Error ? error.message.replace(/[\r\n]+/g, ' ') : 'Command failed'}`,
    );
    return 2;
  }
}

const isMain = (() => {
  try {
    return Boolean(process.argv[1]) && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
})();

if (isMain) {
  if (process.argv[2] === 'mcp') {
    await serveMcp();
  } else {
    process.exitCode = runCli(process.argv.slice(2));
  }
}
