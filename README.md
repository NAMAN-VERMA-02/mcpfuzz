# mcpfuzz

**Check your MCP server with one command.** Does it start? Will Claude and OpenAI accept its tools? Does it
follow the spec? Is it safe? You get a plain answer, what was seen, and how to fix it.

[![ci](https://github.com/NAMAN-VERMA-02/mcpfuzz/actions/workflows/ci.yml/badge.svg)](https://github.com/NAMAN-VERMA-02/mcpfuzz/actions/workflows/ci.yml)
[![release](https://img.shields.io/github/v/release/NAMAN-VERMA-02/mcpfuzz)](https://github.com/NAMAN-VERMA-02/mcpfuzz/releases)
[![license](https://img.shields.io/github/license/NAMAN-VERMA-02/mcpfuzz)](LICENSE)

![mcpfuzz in a terminal. The demo server has 3 problems to fix; the first is a tool whose schema Claude and OpenAI refuse, with what was seen, the fix and a link.](docs/terminal.svg)

## Start

In the folder of your server:

```bash
npx mcpfuzz
```

It finds the server from `package.json`, `pyproject.toml`, `requirements.txt` or `go.mod` and asks before running it.
Or say it yourself. Flags for mcpfuzz go before the command:

```bash
npx mcpfuzz node dist/index.js              # the command that starts your server
npx mcpfuzz uv run my-server                # any language
npx mcpfuzz http://localhost:3000/mcp       # a server that is already running
npx mcpfuzz --html report.html node dist/index.js
```

No account, no API key, and nothing is sent anywhere. A scan reads the tool list and calls no tools.
With Go: `go install github.com/NAMAN-VERMA-02/mcpfuzz/cmd/mcpfuzz@latest`. Binaries are on the
[releases page](https://github.com/NAMAN-VERMA-02/mcpfuzz/releases).

## What you find out

| Question | Examples of what it catches |
|---|---|
| **Does it start?** | a missing build, a crash with its reason, log lines on stdout that break the connection, a start so slow that clients give up |
| **Will Claude and OpenAI accept its tools?** | `anyOf` at the top level of a schema, an array without `items`, parameter names like `page[size]`, invalid JSON Schema, missing titles and hints for the Claude directory |
| **Is it safe?** | descriptions that give the model orders, a local HTTP server any web page can talk to, and with [real attacks](#try-real-attacks): reading files outside the folder and running shell commands |
| **Does it follow the spec?** | wrong error codes, broken paging, missing fields, in both the 2026-07-28 protocol and the older ones |

Each problem links to the official text behind it, or to the error the API itself gave. A few checks are our own, such
as a crash on a very long argument, and have no link. The full list is in [docs/checks.md](docs/checks.md).

![The HTML report: four questions with their answers, then each problem with what was seen, the proof, the fix and the source.](docs/report.png)

## In CI

```yaml
- uses: actions/checkout@v7
- run: npm ci && npm run build            # whatever builds your server
- uses: NAMAN-VERMA-02/mcpfuzz@v0
  with:
    command: node dist/index.js          # leave it out to let mcpfuzz find the server
    # url: http://localhost:3000/mcp     # instead, for a server you started over HTTP
    # start-timeout: 120s                # for servers that start slowly (default 60s)
    # fail-on: inconclusive              # also fail when something could not be checked
```

For an HTTP server, start it in the step before. mcpfuzz waits for it to come up, up to `start-timeout`:

```yaml
- run: node dist/http.js &
- uses: NAMAN-VERMA-02/mcpfuzz@v0
  with:
    url: http://localhost:3000/mcp
```

The report lands in the job summary. Outputs: `verdict`, `exit-code` and `report`, the path of the JSON report.

## The answer

| Verdict | Meaning | Exit code |
|---|---|---|
| `PASS` | everything was checked and no problem was found | 0 |
| `FINDINGS` | at least one problem was observed | 1 |
| `INCONCLUSIVE` | no problem was found, but something could not be checked | 2 |
| `COULD_NOT_RUN` | the server did not start or never spoke MCP, or the flags are wrong | 3 |

A problem counts only when it was **observed**: a wrong answer, a crash, a secret file that came back, a schema that
breaks a rule Claude or OpenAI are known to refuse. Wording and
names can be misleading, so they are listed under "look" and never fail a scan. The same goes for advice.

## Try real attacks

Attacks run only on a server that is yours and isolated in Docker, and only on tools you name:

```bash
mcpfuzz --active --image my-server-image --allow-tools read_file,run \
  --allowed-root /work --i-own-this-target -- node dist/index.js
```

A path traversal counts only when a random canary from outside `/work` comes back. A shell injection counts only when
the injected command really created a file. The container has no network, a read-only disk and no capabilities;
[docs/checks.md](docs/checks.md#active-mode-needs-isolation) has the details.

## How we know it works

[testservers/](testservers/internal/server/server.go) holds two servers that share their code and differ only at each
deliberate bug. CI attacks both in Docker, in both protocol generations: the broken one must get `FINDINGS` and the
fixed one `PASS`. If mcpfuzz could not tell them apart, no other answer would mean anything.

Most servers are built on an official SDK, and a false alarm there would hit everyone. So CI also scans a plain server
on each of these, over stdio and HTTP, and every one must get `PASS`: TypeScript SDK 1.x and 2.x, Python SDK 1.x and 2.x.

The five reference servers from `modelcontextprotocol/servers`, scanned with 0.3.0 on 2 January 2027 (tool lists only):

| Server | Version | Tools | Verdict | To look at |
|---|---|---|---|---|
| filesystem | 2.4.0 | 16 | `PASS` | |
| memory | 2.2.1 | 9 | `PASS` | |
| everything | 2.3.1 | 22 | `PASS` | a tool named like a change that says it only reads |
| fetch | 2026.11.18 | 1 | `PASS` | no tool titles; a slow start on a busy laptop |
| git | 2026.11.18 | 14 | `PASS` | no tool titles; a slow start on a busy laptop |

Earlier runs, with mcpfuzz's own mistakes, are in [results/](results/real-servers-2026-11.md).

## What it can't tell you

- **Whether your tools work.** mcpfuzz reads their definitions and does not call them. Use your own tests or the
  [MCP Inspector](https://github.com/modelcontextprotocol/inspector) for that.
- **What Claude or OpenAI answer today.** It knows their published rules and known error messages. It does not call them.
- **PASS is not a security certificate.** It means these checks found nothing. SSRF, SQL injection, logic bugs and
  nested parameters are not tested.
- **The wording rules are a short list.** Text that gets past them can still be malicious.
- **A report can still hold a secret.** Values named like one (`--api-key x`, `DB_PASS`) and well-known tokens are
  hidden, `-k x` is not. Pass secrets by environment variable, and read a report before you share it.
- **Over HTTP no attacks run**, and servers that need a login and the old HTTP+SSE transport are not supported yet.
- **Without `--image` your server runs on your computer with your rights**, as it does when you start it yourself.

Scan only servers you own or are authorised to test. See the [threat model](THREAT_MODEL.md).

## Contributing

A new check is usually one entry with a good example, a bad example and a link:
[CONTRIBUTING.md](CONTRIBUTING.md#add-a-check). Or start with a
[good first issue](https://github.com/NAMAN-VERMA-02/mcpfuzz/labels/good%20first%20issue).
[TESTING.md](TESTING.md) says what each test proves.
