# Changelog

## 0.3.0 (not released yet)

mcpfuzz is now for the person who builds an MCP server: one command, a plain answer, and a fix for every problem.

**New**
- `mcpfuzz` on its own finds the server from `package.json`, `pyproject.toml`, `requirements.txt` or `go.mod`. It asks before running it. In a monorepo it says where to look.
- `mcpfuzz node dist/index.js` and `mcpfuzz http://localhost:3000/mcp` need no flags. `mcpfuzz scan ...` still works.
- Client checks: schemas and parameter names that Claude or OpenAI refuse, and what the Claude directory asks for.
- Every problem comes with what was seen and how to fix it, and with a link to the official text or the API's own error where there is one.
- `--html report.html` writes a page you can share. Values of arguments and environment variables named like a secret are hidden in every report, also where the server prints them.
- `--json -` prints only the JSON. `--version`, `--start-timeout`. The command may also be one quoted text.
- An HTTP server started as if it spoke stdio is recognised, with the address to scan instead.
- An npm package with the binaries for Linux, macOS and Windows.

**Changed**
- A program that never speaks MCP is now `COULD_NOT_RUN` (exit 3) with the reason it printed. Before, it was `INCONCLUSIVE` (2), or even `FINDINGS` (1) when it printed text.
- Giving the command yourself is enough to run it on this machine. `--run-on-host` is only needed for a server mcpfuzz found itself, without a terminal to ask in. Active mode keeps every condition it had.
- A refusal with another error code than the spec asks for is `SUSPICIOUS`, no longer a `FINDING`, and so is a server that exits on `server/discover`. A server without tools can pass.
- The Action's `verdict` output is `COULD_NOT_RUN` instead of `ERROR`, the job summary says why, `command` takes quotes and `KEY=value`, and it waits for the server at `url` to come up.
- The JSON report has `area`, `fix` and `source` for each check, `startup_seconds` (0 when it is not known), and the new status `ADVICE`, which never changes the verdict.

**Fixed**
- A server that needs longer than `--timeout` to start could not be checked. Starting now has its own limit of 30 s.
- A correct server is started once instead of five times, also on the TypeScript SDK 2.x. Scanning a server that starts slowly takes about as long as starting it.
- Processes the server had started could survive the scan on Windows.
- A tool that refused every call, for example because another argument was out of range, passed the attack checks. It is now `INCONCLUSIVE`, and the other arguments are filled with values the schema allows.
- A server with an endless tool list could fill the memory.
- False findings on correct servers: HTTP servers that ask for a login or limit how often they are asked (now `INCONCLUSIVE`, and a limit is waited for), that end a session, or that close an event stream for the client to resume; every server on the Python SDK, because of error codes the SDK chooses (1.x always, 2.x over HTTP); servers without tools; servers that ping the client, which mcpfuzz refused to answer over stdio and ignored over HTTP; JSON-RPC batches; servers that load their tools only when asked for them; and HTTP servers that stop DNS rebinding with the `Host` header. mcpfuzz now really tries the rebinding request.
- A server that stays silent on `server/discover` was called slow, although the wait was mcpfuzz's own.
- An emoji, Hindi text with a joiner and Hebrew or Arabic text with a direction mark were called hidden text, and text hidden in variation selectors was not.
- Tuples, as `z.tuple` writes them, passed although the OpenAI API refuses them, and so did a server that sends batches to a protocol version without them.
- Invisible and control characters from `annotations` reached the JSON report.
