# What mcpfuzz checks

The rules, and how each one is decided. The [README](../README.md) has the short version.

## What it checks

**Passive** (the default) calls no tools.

| Check | Era | Passes when |
|---|---|---|
| `client.schema-root` | both | no `anyOf`, `oneOf` or `allOf` at the top level of `inputSchema`. The spec allows it, but [the Claude API](https://code.claude.com/docs/en/mcp#tool-input-schemas-with-a-root-level-combinator) and [the OpenAI API](https://github.com/openai/codex/issues/26993) refuse it. Claude Code rewrites such a schema, other clients may not |
| `client.openai-root` | both | no `enum` or `not` at the top level of `inputSchema`, and `"type": "object"` is there. The OpenAI API [refuses](https://github.com/openai/codex/issues/26993) the rest |
| `client.array-items` | both | every array in `inputSchema` has one schema in `items`. The spec allows leaving it out and allows tuples, but the OpenAI API refuses [the first](https://github.com/openai/openai-agents-python/issues/392) and [the second](https://community.openai.com/t/1357778), and answers ["items is not an object"](https://github.com/SigNoz/signoz-mcp-server/issues/59) to `"items": true` or `false` |
| `client.property-name` | both | parameter names match `^[a-zA-Z0-9_.-]{1,64}$`. [Claude Code](https://code.claude.com/docs/en/mcp) leaves out a tool that breaks this |
| `client.schema-invalid` | both | `inputSchema` is valid JSON Schema 2020-12, or declares another draft. [Claude Code](https://code.claude.com/docs/en/mcp) leaves out a tool that breaks this |
| `client.output-schema` | legacy | `outputSchema` is an object schema |
| `client.tool-name` | both | (`ADVICE` only) the name fits every client: at most 64 letters, digits, `_` and `-` |
| `publish.title`, `publish.hints` | both | (`ADVICE` only) what the [Claude directory](https://claude.com/docs/connectors/building/review-criteria) asks for: a title, and a read-only or destructive hint |
| `start.slow` | both | (`ADVICE` only) the first answer comes within 10 s. Claude Code gives up after 30 s by default |
| `modern.discover` | modern | `server/discover` returns `resultType: "complete"`, `supportedVersions` and `capabilities` |
| `modern.missing-meta` | modern | a request missing `_meta`, its `protocolVersion` or its `clientCapabilities` is rejected with -32602. A server that also speaks legacy may answer it as a legacy request |
| `modern.unsupported-version` | modern | an unknown version gets -32022 with `data.supported` |
| `legacy.initialize`, `legacy.ping` | legacy | the handshake returns version, capabilities and `serverInfo`; `ping` returns `{}` |
| `unknown-method` | both | an unknown method gets -32601 |
| `legacy.discover-probe` | legacy | (`SUSPICIOUS` only) the server survives `server/discover`, which newer clients send first |
| `tools.none`, `tools.duplicate` | both | (`SUSPICIOUS` only) the server offers tools, and no two have the same name |
| `tools.too-many` | both | the tool list ends within 1,000 tools and 100 pages; a longer one is `INCONCLUSIVE`, because only its start was read |
| `tools.answer` | both | the server answers `tools/list` at all |
| `tools.list` | both | every page is followed and each is well formed; in the modern era each page has `resultType`, `ttlMs` and `cacheScope`; cursors never loop |
| `tools.schema` | both | each `inputSchema` is an object schema |
| `stdio.output` | both | stdout carries only JSON-RPC messages (stdio) |
| `http.origin` | both | a request from a foreign web page gets 403 (HTTP). Without this check any website the user opens can reach a local server through DNS rebinding. `SUSPICIOUS` when only the `Host` header is checked (that stops the attack, but the spec asks for `Origin`), and for a server on a public address |
| `start.login`, `http.refused`, `http.rate-limit` | both | (HTTP) a 401, 403 or 429 in the middle of a scan is `INCONCLUSIVE`: the rest was not checked. After a 429 mcpfuzz waits as long as the server asks, up to 5 s, and tries 3 more times |
| `protocol.batch` | both | no answer comes inside a JSON array, unless the server speaks 2025-03-26 or older. [2025-06-18](https://modelcontextprotocol.io/specification/2025-06-18/changelog) removed batches |
| `http.header-mismatch` | modern | an `Mcp-Method` or `MCP-Protocol-Version` header that contradicts the body gets 400 and -32020 (HTTP) |
| `http.missing-header` | modern | a request without `Mcp-Method` gets 400 and -32020 (HTTP) |
| `prompt-injection` | both | (`SUSPICIOUS` only) wording that talks to the model, secret-file paths, or invisible characters that writing does not need, in any tool string or server instructions |
| `annotations` | both | (`SUSPICIOUS` only) a tool claims `readOnlyHint` while its name says it changes state |

A request that had to be refused and was refused, but with another error code than the spec asks for, is `SUSPICIOUS`:
nothing was served, and the code is often the choice of an SDK. The exception is `modern.unsupported-version`, because
clients act on that code.

A server without tools is legal and can pass. String parameters that look like paths or commands and
have no `enum` or `pattern` are listed as hints for `--allow-tools`.

**Active** (`--active`) also calls the tools you allow, and only those.

| Check | Payloads | Confirmed when |
|---|---|---|
| `active.path-traversal` | relative, URL-encoded, absolute and deep `../` paths to the canary | the canary's random contents appear anywhere in the response, including base64-encoded in a resource `blob` or image/audio `data` |
| `active.shell-injection` | `;`, `\|`, `&&`, `$( )`, backticks and a newline, each running `touch <marker>` | the marker file exists afterwards |
| `active.oversized` | a 512 KiB string in each string parameter | (a crash or hang is a finding) |
| `active.wrong-type` | the wrong JSON type for each typed parameter | (a crash or hang is a finding) |
| `active.unknown-tool` | a call to a tool the server didn't list | success here is a finding |
| `active.invalid-jsonrpc` | truncated JSON, a non-string method, an empty batch | a crash, a result instead of an error, or no longer answering valid requests is a finding |

Tool annotations play no part. A tool that claims to be read-only is probed like any
other once it is on the allowlist, and a tool not on the allowlist is never called.

## Protocol eras

| | Legacy (2025-11-25 and earlier) | Modern (2026-07-28) |
|---|---|---|
| Opening | `initialize`, then `notifications/initialized` | none; `server/discover` is optional |
| Per request | nothing | `_meta` with `io.modelcontextprotocol/protocolVersion` and `clientCapabilities` |
| `ping` | required | removed |

Detection follows the 2026-07-28 rules. mcpfuzz sends `server/discover`
first. A `DiscoverResult` or an `UnsupportedProtocolVersion` error (-32022) means
the server is modern. Any other error, or silence until the timeout, means it falls
back to `initialize`. If neither answers, nothing could be checked and the exit code is 3.

## Active mode needs isolation

`--i-own-this-target` says you may test the server. It doesn't stop a vulnerable
tool from deleting your files when a payload works. Authorization is not isolation,
so active probes run only when mcpfuzz starts the server itself with `--image`:

- `--network none`, `--read-only` root filesystem, `--cap-drop ALL`, `no-new-privileges`, user 65534
- a 128-process limit, 512 MB of memory and a 16 MB `/tmp`
- a fresh work directory mounted at `--allowed-root`
- the canary mounted read-only outside it, and a marker directory for injected commands

`--pull never` is set, so build or pull the image first. A server that can't be
isolated this way still gets a passive scan, and an active scan of it is
`INCONCLUSIVE`. Active mode refuses to start at all without `--allow-tools`,
`--allowed-root` and `--i-own-this-target`.

Each call has a deadline (`--timeout`, 10 s by default). The first tool list may take as long as a start
(`--start-timeout`), because some servers load their tools only then. Messages are capped at
1 MiB going out and 4 MiB coming in. A server that crashes or hangs is restarted
for the next probe, and its whole process tree, or its container, is removed at the end.
