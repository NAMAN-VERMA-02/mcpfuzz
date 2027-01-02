// A plain server on the official TypeScript SDK 2.x. Usage: node js2.mjs [port]
import { createServer } from 'node:http';
import { localhostHostValidation, localhostOriginValidation, toNodeHandler } from '@modelcontextprotocol/node';
import { McpServer, createMcpHandler } from '@modelcontextprotocol/server';
import { serveStdio } from '@modelcontextprotocol/server/stdio';
import { z } from 'zod';

const create = () => {
  const server = new McpServer({ name: 'notes', version: '1.0.0' });
  server.registerTool('search', {
    title: 'Search', description: 'Find notes.', annotations: { readOnlyHint: true },
    inputSchema: z.object({
      query: z.string(), limit: z.number().int().min(1).max(50).default(10), tags: z.array(z.string()).optional(),
      kind: z.enum(['a', 'b']).nullable().optional(), where: z.record(z.string(), z.string()).optional(),
    }),
  }, async () => ({ content: [] }));
  return server;
};

const port = process.argv[2];
if (port) {
  const host = localhostHostValidation(), origin = localhostOriginValidation(), mcp = toNodeHandler(createMcpHandler(create));
  createServer((req, res) => host(req, res) && origin(req, res) && mcp(req, res)).listen(+port, '127.0.0.1');
} else {
  serveStdio(create);
}
