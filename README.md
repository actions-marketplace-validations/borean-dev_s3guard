# S3Guard

> Audit S3 bucket policies, Terraform, and CloudFormation in CI for public buckets and TLS gaps.

**Live Browser Tool, Rule Docs & Hosted Team Workspaces:** [https://s3guard.borean.dev](https://s3guard.borean.dev)

## Quick Start (CLI)

```bash
bun run src/cli.ts --help
```

## GitHub Action

```yaml
- uses: borean-dev/s3guard@v1
```

## Model Context Protocol (MCP) Server

Run natively over stdio under Node (`node` via the `.mcpb` Desktop Extension in Releases) or `bun run src/mcp.ts`:

- `audit_s3_policy`
- `generate_hardened_s3_policy`

## Zero Dependencies

Pure TypeScript engine and MCP stdio server — zero runtime npm dependencies.

## License

MIT — © 2026 [Borea](https://borean.dev)
