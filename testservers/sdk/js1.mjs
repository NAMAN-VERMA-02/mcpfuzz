// A plain server on the official TypeScript SDK 1.x. Usage: node js1.mjs [port]
import { createMcpExpressApp } from '@modelcontextprotocol/sdk/server/express.js';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { z } from 'zod';

const create = () => {
  const server = new McpServer({ name: 'notes', version: '1.0.0' });
  server.registerTool('search', {
    title: 'Search', description: 'Find notes.', annotations: { readOnlyHint: true },
    inputSchema: { query: z.string(), limit: z.number().int().min(1).max(50).default(10), tags: z.array(z.string()).optional(), kind: z.enum(['a', 'b']).nullable().optional() },
    outputSchema: { hits: z.array(z.string()) },
  }, async () => ({ content: [], structuredContent: { hits: [] } }));
  return server;
};

const port = process.argv[2];
if (port) {
  const app = createMcpExpressApp();
  app.post('/mcp', async (req, res) => {
    const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
    await create().connect(transport);
    await transport.handleRequest(req, res, req.body);
  });
  app.listen(+port, '127.0.0.1');
} else {
  await create().connect(new StdioServerTransport());
}
