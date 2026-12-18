import type { Finding, Report } from './index.ts';
import { ruleList } from './rules.ts';

// ---------------------------------------------------------------------------
// Report formats
// ---------------------------------------------------------------------------

export const formats = [
  'text',
  'json',
  'rewrite',
  'markdown',
  'sarif',
  'github',
  'annotations',
] as const;
export type Format = (typeof formats)[number];

function escapeAnnotationProperty(value: string): string {
  return value
    .replaceAll('%', '%25')
    .replaceAll('\r', '%0D')
    .replaceAll('\n', '%0A')
    .replaceAll(':', '%3A')
    .replaceAll(',', '%2C');
}
function escapeAnnotationData(value: string): string {
  return value.replaceAll('%', '%25').replaceAll('\r', '%0D').replaceAll('\n', '%0A');
}
function escapeMarkdown(value: string): string {
  return value.replace(/[\\`*_{}\[\]<>#|]/g, '\\$&').replace(/\r?\n/g, ' ');
}
function markdownCell(value: string): string {
  return value.replaceAll('\\', '\\\\').replaceAll('|', '\\|').replace(/\r?\n/g, ' ');
}

function findingLine(finding: Finding): string {
  return `${finding.file}${finding.line ? `:${finding.line}` : ''} ${finding.rule} — ${finding.message}`;
}

export function renderMarkdown(report: Report): string {
  const status = report.findings.length ? 'FAIL' : 'PASS';
  const rows = report.findings.map(
    (finding) =>
      `- **${finding.rule} · ${finding.severity.toUpperCase()} · ${escapeMarkdown(finding.title)}** (${escapeMarkdown(finding.file)}:${finding.line}): ${escapeMarkdown(finding.message)} — ${escapeMarkdown(finding.fix)}`,
  );
  return [
    `### S3Guard: ${report.findings.length} finding${report.findings.length === 1 ? '' : 's'} in ${escapeMarkdown(report.filename)} (${status})`,
    '',
    `Critical **${report.summary.critical}** · High **${report.summary.high}** · Medium **${report.summary.medium}** · Low **${report.summary.low}** · Buckets: **${report.buckets.length || 1}**`,
    '',
    ...(rows.length ? rows : ['No S3 security findings.']),
    ...(report.notes.length ? ['', '### Notes', ...report.notes.map((note) => `- ${escapeMarkdown(note)}`)] : []),
    '',
    '### Hardened S3 bucket policy (review before use)',
    '',
    '```json',
    JSON.stringify(report.hardenedPolicy, null, 2).replaceAll('`', '\\u0060'),
    '```',
    '',
    '### Hardened Terraform baseline (review before use)',
    '',
    '```hcl',
    report.hardenedTerraform.replaceAll('`', '\\u0060'),
    '```',
    '',
  ].join('\n');
}

export function format(report: Report, kind: string = 'text', file?: string): string {
  const filename = file ?? report.filename;
  const summary = `S3Guard: ${report.findings.length} finding${report.findings.length === 1 ? '' : 's'} · ${filename} · ${report.findings.length ? 'FAIL' : 'PASS'}`;
  switch (kind) {
    case 'text':
      return [
        summary,
        ...report.findings.map(
          (finding) =>
            `${finding.severity.toUpperCase()} ${findingLine(finding)}\n  Fix: ${finding.fix}`,
        ),
        ...(report.findings.length ? [] : ['No S3 security findings.']),
      ].join('\n');
    case 'json':
      return JSON.stringify(report, null, 2);
    case 'rewrite':
      return JSON.stringify(report.hardenedPolicy, null, 2);
    case 'markdown':
      return renderMarkdown(report);
    case 'sarif': {
      const ruleIndex = new Map(ruleList.map((rule, index) => [rule.id, index]));
      return JSON.stringify(
        {
          $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
          version: '2.1.0',
          runs: [
            {
              tool: {
                driver: {
                  name: 'S3Guard',
                  version: '1.0.0',
                  semanticVersion: '1.0.0',
                  rules: ruleList.map((rule) => ({
                    id: rule.id,
                    name: rule.title.replace(/[^A-Za-z0-9]+/g, ''),
                    shortDescription: { text: rule.title },
                    fullDescription: { text: rule.summary },
                    help: { text: `${rule.why} ${rule.fix}` },
                    defaultConfiguration: {
                      level:
                        rule.severity === 'critical' || rule.severity === 'high'
                          ? 'error'
                          : 'warning',
                    },
                    properties: {
                      tags: ['s3guard', 'aws', 's3', 'security'],
                      'security-severity': {
                        critical: '9.5',
                        high: '8.0',
                        medium: '5.0',
                        low: '2.0',
                      }[rule.severity],
                    },
                  })),
                },
              },
              results: report.findings.map((finding) => ({
                ruleId: finding.rule,
                ruleIndex: ruleIndex.get(finding.rule) ?? 0,
                level:
                  finding.severity === 'critical' || finding.severity === 'high'
                    ? 'error'
                    : 'warning',
                message: { text: `${finding.message} ${finding.fix}` },
                locations: [
                  {
                    physicalLocation: {
                      artifactLocation: {
                        uri: finding.file.split('/').map(encodeURIComponent).join('/'),
                      },
                      region: { startLine: Math.max(1, finding.line ?? 1) },
                    },
                  },
                ],
                ...(finding.statement !== undefined
                  ? { properties: { statement: finding.statement } }
                  : {}),
              })),
            },
          ],
        },
        null,
        2,
      );
    }
    case 'github':
    case 'annotations':
      return report.findings
        .map(
          (finding) =>
            `::${finding.severity === 'critical' || finding.severity === 'high' ? 'error' : 'warning'} file=${escapeAnnotationProperty(finding.file)},line=${finding.line ?? 1},title=${finding.rule}::${escapeAnnotationData(`${finding.title}: ${finding.message} ${finding.fix}`)}`,
        )
        .join('\n');
    default:
      throw new Error('Unknown report format');
  }
}

export const render = format;

// ---------------------------------------------------------------------------
// CSV exports (formula-injection safe)
// ---------------------------------------------------------------------------

export function csvField(value: string): string {
  let s = String(value);
  if (/^(?:[\t\r\n]|[ \t]*[=+\-@])/.test(s)) s = `'${s}`;
  if (/[",\r\n]/.test(s)) s = `"${s.replaceAll('"', '""')}"`;
  return s;
}

export function toCSV(rows: (string | number)[][]): string {
  return `${rows.map((row) => row.map((cell) => csvField(String(cell))).join(',')).join('\r\n')}\r\n`;
}

export function exportAuditCSV(report: Report): string {
  const rows: (string | number)[][] = [
    ['rule', 'severity', 'file', 'line', 'statement', 'resource', 'title', 'message', 'fix'],
  ];
  for (const finding of report.findings) {
    rows.push([
      finding.rule,
      finding.severity,
      finding.file,
      finding.line,
      finding.statement ?? '',
      finding.resource ?? '',
      finding.title,
      finding.message,
      finding.fix,
    ]);
  }
  return toCSV(rows);
}
export const exportFindingsCSV = exportAuditCSV;
export const findingsCSV = exportAuditCSV;
export const exportCSV = exportAuditCSV;
export const csvEscape = csvField;

// ---------------------------------------------------------------------------
// Pure TypeScript %PDF-1.4 audit report
// ---------------------------------------------------------------------------

function asciiText(value: string): string {
  return value
    .replace(/[\u2013\u2014]/g, '-')
    .replace(/[\u2018\u2019]/g, "'")
    .replace(/[\u201C\u201D]/g, '"')
    .replace(/\u00a0/g, ' ')
    .replace(/\u2022/g, '*')
    .replace(/[^\x20-\x7E]/g, '?');
}

function escapePdf(value: string): string {
  return asciiText(value)
    .replace(/\\/g, '\\\\')
    .replace(/\(/g, '\\(')
    .replace(/\)/g, '\\)');
}

function wrapText(value: string, maxWidth: number, size: number): string[] {
  const clean = asciiText(value).replace(/\s+/g, ' ').trim();
  if (!clean) return [''];
  const maxChars = Math.max(4, Math.floor(maxWidth / (size * 0.5)));
  const words = clean.split(' ');
  const lines: string[] = [];
  let line = '';
  for (const word of words) {
    const candidate = line ? `${line} ${word}` : word;
    if (candidate.length <= maxChars) {
      line = candidate;
      continue;
    }
    if (line) lines.push(line);
    if (word.length <= maxChars) {
      line = word;
    } else {
      let rest = word;
      while (rest.length > maxChars) {
        lines.push(rest.slice(0, maxChars));
        rest = rest.slice(maxChars);
      }
      line = rest;
    }
  }
  if (line) lines.push(line);
  return lines.length ? lines : [''];
}

class PdfWriter {
  pages: string[][] = [[]];
  y = 752;
  title: string;
  get ops(): string[] {
    return this.pages[this.pages.length - 1];
  }
  constructor(title: string) {
    this.title = asciiText(title);
  }
  textAt(x: number, y: number, text: string, size = 9, bold = false): void {
    const font = bold ? 'F2' : 'F1';
    this.ops.push(
      `BT /${font} ${size} Tf 1 0 0 1 ${Math.round(x * 10) / 10} ${Math.round(y * 10) / 10} Tm (${escapePdf(text)}) Tj ET`,
    );
  }
  rightText(right: number, y: number, text: string, size = 9, bold = false): void {
    const width = asciiText(text).length * size * 0.5;
    this.textAt(right - width, y, text, size, bold);
  }
  rule(y: number): void {
    this.ops.push(`0.7 w 0.72 0.72 0.72 RG 40 ${y} m 555 ${y} l S`);
  }
  ensureSpace(height: number): void {
    if (this.y - height < 56) {
      this.pages.push([]);
      this.y = 786;
      this.textAt(40, 806, `${this.title} (continued)`, 9, true);
      this.rule(798);
    }
  }
  section(title: string): void {
    this.ensureSpace(34);
    this.textAt(40, this.y, title, 11, true);
    this.y -= 6;
    this.rule(this.y);
    this.y -= 14;
  }
  paragraph(text: string, size = 9, bold = false): void {
    const lines = wrapText(text, 515, size);
    this.ensureSpace(lines.length * (size + 3) + 4);
    for (const line of lines) {
      this.textAt(40, this.y, line, size, bold);
      this.y -= size + 3;
    }
    this.y -= 3;
  }
  /** Draw a wrapped heading with its value exactly once (never repeated on wrapped lines). */
  headingWithValue(title: string, value: string): void {
    const size = 10;
    const rightValue = asciiText(value);
    const rightWidth = rightValue.length * size * 0.5 + 2;
    const lines = wrapText(title, Math.max(80, 555 - 40 - rightWidth - 10), size);
    this.ensureSpace(lines.length * 13 + 4);
    for (let i = 0; i < lines.length; i++) {
      this.textAt(40, this.y, lines[i], size, true);
      if (i === 0) this.textAt(555 - rightWidth, this.y, rightValue, size, true);
      this.y -= 13;
    }
    this.y -= 3;
  }
}

export interface PdfOptions {
  brand?: string;
  generatedAt?: string;
  title?: string;
  workspace?: string;
}

/**
 * Build a pure TypeScript %PDF-1.4 audit report. Content is ASCII, every text
 * matrix uses the six-argument Tm operator, wrapped descriptions never repeat
 * their right-hand values, and xref byte offsets are exact.
 */
export function buildAuditPDFString(report: Report, options: PdfOptions = {}): string {
  const brand = asciiText(options.brand || 'S3Guard').slice(0, 60);
  const generatedAt = asciiText(options.generatedAt || new Date().toISOString().slice(0, 10)).slice(0, 40);
  const title = asciiText(options.title || 'S3Guard Bucket Security Audit Report');
  const pdf = new PdfWriter(title);
  pdf.textAt(40, 800, title, 18, true);
  pdf.rightText(555, 802, brand, 10, true);
  pdf.textAt(
    40,
    780,
    `Target ${asciiText(report.filename)} | ${report.summary.total} findings | ${report.summary.total ? 'FAIL' : 'PASS'}`,
    9,
  );
  if (options.workspace)
    pdf.textAt(40, 768, `Workspace ${asciiText(options.workspace).slice(0, 70)}`, 8.5);
  pdf.rightText(555, 780, `Generated ${generatedAt}`, 8);
  pdf.rule(760);
  pdf.y = 746;

  pdf.section('Summary');
  pdf.headingWithValue('Total findings', String(report.summary.total));
  pdf.headingWithValue('Critical', String(report.summary.critical));
  pdf.headingWithValue('High', String(report.summary.high));
  pdf.headingWithValue('Medium', String(report.summary.medium));
  pdf.headingWithValue('Low', String(report.summary.low));
  pdf.headingWithValue('Buckets checked', String(report.buckets.length || 1));
  pdf.paragraph(
    `This report evaluates S3 bucket policies and Terraform/CloudFormation S3 bucket configuration. Hardened policy and Terraform snippets are included in the JSON and Markdown formats.`,
    8.5,
  );

  pdf.section('Findings');
  if (!report.findings.length) {
    pdf.paragraph('No S3 security findings were recorded for this audit.', 9);
  } else {
    for (const finding of report.findings) {
      pdf.headingWithValue(
        `${finding.rule} - ${finding.title}${finding.resource ? ` (${finding.resource})` : ''}`,
        `L${finding.line}`,
      );
      pdf.paragraph(finding.message, 8.5);
      pdf.paragraph(`Fix: ${finding.fix}`, 8.5);
      pdf.paragraph(`File: ${finding.file} | Severity: ${finding.severity}`, 8);
    }
  }

  const pageCount = pdf.pages.length;
  pdf.pages.forEach((ops, index) => {
    const footer = `${brand} - ${title}`;
    ops.push(`BT /F1 8 Tf 1 0 0 1 40 30 Tm (${escapePdf(footer.slice(0, 92))}) Tj ET`);
    const pageLabel = `Page ${index + 1} of ${pageCount}`;
    const width = pageLabel.length * 4;
    ops.push(
      `BT /F1 8 Tf 1 0 0 1 ${Math.round((555 - width) * 10) / 10} 30 Tm (${escapePdf(pageLabel)}) Tj ET`,
    );
  });

  const streams = pdf.pages.map((ops) => ops.join('\n'));
  const totalObjects = 4 + streams.length * 2;
  const bodies: string[] = new Array(totalObjects + 1);
  const kids = streams.map((_, i) => `${5 + i * 2} 0 R`).join(' ');
  bodies[1] = '<< /Type /Catalog /Pages 2 0 R >>';
  bodies[2] = `<< /Type /Pages /Kids [${kids}] /Count ${streams.length} >>`;
  bodies[3] = '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>';
  bodies[4] = '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>';
  streams.forEach((stream, i) => {
    const pageNum = 5 + i * 2;
    const contentNum = pageNum + 1;
    bodies[pageNum] = `<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents ${contentNum} 0 R >>`;
    bodies[contentNum] = `<< /Length ${stream.length} >>\nstream\n${stream}\nendstream`;
  });

  let output = '%PDF-1.4\n';
  const offsets: number[] = [0];
  for (let i = 1; i <= totalObjects; i++) {
    offsets[i] = output.length;
    output += `${i} 0 obj\n${bodies[i]}\nendobj\n`;
  }
  const xrefOffset = output.length;
  output += `xref\n0 ${totalObjects + 1}\n0000000000 65535 f \n`;
  for (let i = 1; i <= totalObjects; i++)
    output += `${String(offsets[i]).padStart(10, '0')} 00000 n \n`;
  output += `trailer\n<< /Size ${totalObjects + 1} /Root 1 0 R >>\nstartxref\n${xrefOffset}\n%%EOF\n`;
  return output;
}

export function buildAuditPDF(report: Report, options: PdfOptions = {}): Uint8Array {
  return new TextEncoder().encode(buildAuditPDFString(report, options));
}
export const exportAuditPDF = buildAuditPDF;

// ---------------------------------------------------------------------------
// SVG badges (escaped)
// ---------------------------------------------------------------------------

export function svgEscape(value: string): string {
  return String(value)
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&apos;');
}

export function renderBadgeSVG(input: { label?: string; status?: string; detail?: string } = {}): string {
  const label = svgEscape((input.label || 's3guard').slice(0, 48));
  const rawStatus = (input.status || 'pass').toLowerCase();
  const passed =
    rawStatus === 'pass' || rawStatus === 'passed' || rawStatus === 'ok' || rawStatus === 'valid';
  const statusText = svgEscape((passed ? 'pass' : input.status || 'fail').slice(0, 32));
  const color = passed ? '#1f6f43' : '#b42318';
  const detail = input.detail ? ` aria-label="${svgEscape(input.detail.slice(0, 200))}"` : '';
  const labelWidth = Math.max(54, 12 + label.length * 7);
  const statusWidth = Math.max(46, 14 + statusText.length * 7);
  const total = labelWidth + statusWidth;
  return `<svg xmlns="http://www.w3.org/2000/svg" width="${total}" height="20" role="img"${detail}><title>${label}: ${statusText}</title><rect width="${labelWidth}" height="20" rx="3" fill="#24292f"/><rect x="${labelWidth}" width="${statusWidth}" height="20" rx="3" fill="${color}"/><g fill="#fff" font-family="Verdana,DejaVu Sans,sans-serif" font-size="11"><text x="${Math.round(labelWidth / 2)}" y="14" text-anchor="middle">${label}</text><text x="${labelWidth + Math.round(statusWidth / 2)}" y="14" text-anchor="middle">${statusText}</text></g></svg>`;
}
export const exportBadgeSVG = renderBadgeSVG;
