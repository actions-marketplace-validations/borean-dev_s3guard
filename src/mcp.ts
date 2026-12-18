import { createInterface } from 'node:readline';
import { once } from 'node:events';
import { pathToFileURL } from 'node:url';
import {
  audit,
  generateHardened,
  PolicyError,
  type AuditOptions,
} from './engine/index.ts';
import { record } from './engine/parser.ts';

export const MCP_PROTOCOL_VERSION = '2024-11-05';
const protocols = ['2024-11-05', '2025-03-26', '2025-06-18', '2025-11-25'];

export const TOOLS = [
  {
    name: 'audit_s3_policy',
    description:
      'Audit an AWS S3 bucket policy and/or Terraform/CloudFormation S3 configuration for public exposure, missing TLS, weak encryption and audit gaps without contacting AWS.',
    inputSchema: {
      type: 'object',
      properties: {
        policy: {
          description: 'AWS S3 bucket policy JSON object or string',
          oneOf: [{ type: 'object' }, { type: 'string' }],
        },
        terraform: {
          type: 'string',
          description: 'Terraform HCL containing aws_s3_bucket resources',
        },
        cloudformation: {
          description: 'CloudFormation YAML or JSON template containing AWS::S3::Bucket resources',
          oneOf: [{ type: 'object' }, { type: 'string' }],
        },
        bucket: { type: 'string', description: 'Optional bucket name filter' },
        accountId: { type: 'string', pattern: '^[0-9]{12}$' },
        purpose: { type: 'string', description: 'Optional bucket purpose such as backup or audit' },
        filename: { type: 'string', default: 'bucket-policy.json' },
      },
    },
  },
  {
    name: 'generate_hardened_s3_policy',
    description:
      'Generate an exact hardened S3 bucket policy and Terraform baseline with TLS enforcement, upload encryption denies, Public Access Block, versioning, logging and multipart lifecycle cleanup.',
    inputSchema: {
      type: 'object',
      properties: {
        bucket: { type: 'string', description: 'Bucket name for the hardened policy and Terraform' },
        policy: {
          description: 'Optional existing bucket policy JSON to sanitise',
          oneOf: [{ type: 'object' }, { type: 'string' }],
        },
        principal: { type: 'string', description: 'Optional principal for scoped access' },
        algorithm: { type: 'string', description: 'SSE algorithm such as AES256 or aws:kms' },
      },
    },
  },
];
const tools = TOOLS;

function object(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

export function rpc(line: string): Record<string, unknown> | undefined {
  let request: unknown;
  try {
    request = JSON.parse(line);
  } catch {
    return { jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } };
  }
  if (
    !object(request) ||
    request.jsonrpc !== '2.0' ||
    typeof request.method !== 'string' ||
    ('id' in request &&
      request.id !== null &&
      !['number', 'string'].includes(typeof request.id))
  ) {
    return { jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Invalid request' } };
  }
  if (!('id' in request)) return undefined;
  const id = request.id as string | number | null;
  const base = { jsonrpc: '2.0', id };
  const error = (code: number, message: string) => ({ ...base, error: { code, message } });
  const params = object(request.params) ? request.params : {};
  if (request.method === 'initialize') {
    const requested = params.protocolVersion;
    return {
      ...base,
      result: {
        protocolVersion:
          typeof requested === 'string' && protocols.includes(requested)
            ? requested
            : MCP_PROTOCOL_VERSION,
        capabilities: { tools: {} },
        serverInfo: { name: 's3guard', version: '1.0.0' },
      },
    };
  }
  if (request.method === 'ping') return { ...base, result: {} };
  if (request.method === 'tools/list') return { ...base, result: { tools } };
  if (request.method !== 'tools/call') return error(-32601, 'Method not found');
  const args = object(params.arguments) ? params.arguments : {};
  const name = params.name;
  if (name !== 'audit_s3_policy' && name !== 'generate_hardened_s3_policy')
    return error(-32602, 'Unknown tool');

  try {
    if (name === 'audit_s3_policy') {
      const policy = args.policy ?? args.bucketPolicy ?? args.bucket_policy;
      const terraform = args.terraform ?? args.tf;
      const cloudformation = args.cloudformation ?? args.cfn ?? args.template;
      const inputRaw = args.input ?? args.content ?? args.source;
      if (
        policy === undefined &&
        terraform === undefined &&
        cloudformation === undefined &&
        inputRaw === undefined
      )
        return error(-32602, 'Invalid tool or arguments');
      if (terraform !== undefined && typeof terraform !== 'string')
        return error(-32602, 'Invalid tool or arguments');
      let input: unknown;
      if (policy !== undefined || terraform !== undefined || cloudformation !== undefined) {
        const bundle: Record<string, unknown> = {};
        if (policy !== undefined) bundle.policy = policy;
        if (terraform !== undefined) bundle.terraform = terraform;
        if (cloudformation !== undefined) bundle.cloudformation = cloudformation;
        input = bundle;
      } else {
        input = inputRaw;
      }
      const options: AuditOptions = {};
      if (typeof args.filename === 'string' && args.filename.trim())
        options.filename = args.filename.trim();
      if (typeof args.bucket === 'string' && args.bucket.trim())
        options.bucket = args.bucket.trim();
      if (typeof args.accountId === 'string' && args.accountId.trim())
        options.accountId = args.accountId.trim();
      if (typeof args.purpose === 'string' && args.purpose.trim())
        options.purpose = args.purpose.trim();
      if (args.backup === true) options.backup = true;
      const output = audit(input, options);
      return { ...base, result: { content: [{ type: 'text', text: JSON.stringify(output) }] } };
    }
    const bucket = typeof args.bucket === 'string' ? args.bucket : undefined;
    const policy = args.policy ?? args.bucketPolicy ?? args.bucket_policy;
    const inputRaw = args.input ?? args.content ?? args.terraform ?? args.cloudformation;
    if (bucket === undefined && policy === undefined && inputRaw === undefined)
      return error(-32602, 'Invalid tool or arguments');
    const source = policy !== undefined ? policy : bucket !== undefined ? bucket : inputRaw;
    const bundle = generateHardened(source, {
      ...(bucket ? { bucket } : {}),
      ...(typeof args.algorithm === 'string' ? { algorithm: args.algorithm } : {}),
      ...(typeof args.principal === 'string' ? { principal: args.principal } : {}),
    });
    const value = {
      policy: bundle.policy,
      terraform: bundle.terraform,
      hardenedPolicy: bundle.policy,
      hardenedTerraform: bundle.terraform,
      bucket: bundle.bucket,
      notes: bundle.notes,
      Version: bundle.policy.Version,
      Statement: bundle.policy.Statement,
    };
    return { ...base, result: { content: [{ type: 'text', text: JSON.stringify(value) }] } };
  } catch (err) {
    return {
      ...base,
      result: {
        isError: true,
        content: [
          {
            type: 'text',
            text:
              err instanceof PolicyError || err instanceof Error
                ? err.message
                : 'Invalid arguments',
          },
        ],
      },
    };
  }
}

export function handleRpc(request: unknown): Record<string, unknown> | null {
  if (typeof request === 'string') return rpc(request) ?? null;
  if (request === null || typeof request !== 'object' || Array.isArray(request))
    return { jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Invalid request' } };
  return rpc(JSON.stringify(request)) ?? null;
}

export interface McpInput {
  setEncoding?(encoding: BufferEncoding): unknown;
  on(event: 'data', listener: (chunk: string | Uint8Array) => void): unknown;
  on(event: 'end', listener: () => void): unknown;
}
export interface McpOutput {
  write(chunk: string): unknown;
}

/**
 * Start newline-delimited JSON-RPC over arbitrary streams (used by stdio and
 * embedders). Kept platform-neutral: only standard stream callbacks are used.
 */
export function startMcpServer(input: McpInput, output: McpOutput): void {
  let buffer = '';
  const emit = (line: string) => {
    if (!line.trim()) return;
    const reply = rpc(line);
    if (reply) output.write(JSON.stringify(reply) + '\n');
  };
  const onData = (chunk: string | Uint8Array) => {
    buffer += typeof chunk === 'string' ? chunk : new TextDecoder().decode(chunk);
    let newline = buffer.indexOf('\n');
    while (newline !== -1) {
      emit(buffer.slice(0, newline));
      buffer = buffer.slice(newline + 1);
      newline = buffer.indexOf('\n');
    }
  };
  input.setEncoding?.('utf8');
  input.on('data', onData);
  input.on('end', () => {
    if (buffer.trim()) emit(buffer);
    buffer = '';
  });
}

export async function serveMcp(): Promise<void> {
  const lines = createInterface({ input: process.stdin, crlfDelay: Infinity });
  for await (const line of lines) {
    if (!line.trim()) continue;
    const reply = rpc(line);
    if (reply && !process.stdout.write(JSON.stringify(reply) + '\n'))
      await once(process.stdout, 'drain');
  }
}
export const mcp = serveMcp;

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href)
  await serveMcp();
