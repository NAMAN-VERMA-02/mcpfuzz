# Testing

```bash
go test ./...                     # everything, one to two minutes
go test -race -count=1 ./...      # what CI runs on Linux
bash scripts/e2e.sh               # needs Docker: both test servers, both eras, isolated
```

## What proves what
| Area | Files | Proves |
|---|---|---|
| The scanner can tell good from bad | `scripts/e2e.sh`, CI job `e2e` | In Docker, with the real isolation flags: the vulnerable server gets FINDINGS (exit 1) with a confirmed path traversal and shell injection, and the fixed server gets PASS (exit 0), in the legacy and the modern era. An active scan of a target that isn't isolated gets INCONCLUSIVE (exit 2). If this fails, no other verdict is trustworthy. |
| The same, without Docker | `internal/scan/scan_test.go` `TestSuiteTellsControlsApart` | The probe and canary logic gives the same split on the host, using a stand-in sandbox in a temp directory. The shell-injection assertion is skipped where there is no `sh`. |
| The same, over HTTP | `internal/scan/http_test.go` `TestHTTPTellsControlsApart` | in both eras the fixed server passes over Streamable HTTP, sessions and event streams included, and the vulnerable one is caught on Origin, header and status-code bugs |
| HTTP stays where it was pointed | `TestHTTPNeverFollowsARedirect`, `TestHTTPActiveIsNeverRun`, `TestRemoteURLNeedsTheOwnerFlag` | redirects are not followed, attack payloads are never sent over HTTP, and an address on another machine needs `--i-own-this-target` |
| No false findings | `scripts/sdk-servers.sh`, CI job `sdks` | a plain server on the official TypeScript and Python SDKs, old and new, gets PASS over stdio and HTTP |
| The same, for unusual servers | `TestCorrectServersPass`, `TestRefusalWithAnotherCodeIsNoFinding`, `TestHostCheckAlsoStopsRebinding`, `TestCorrectHTTPServers` | pings to the client, batches, a rate limit, no tools, a strict handshake and other legal behaviour get PASS; a login half way is INCONCLUSIVE |
| Era rules | `TestModernOnlyServerRejectsMissingMeta`, `TestSlowDualEraServerIsScannedAsModern` | modern servers must reject a request missing `_meta` with -32602 and an unknown version with -32022; how fast a server starts does not change what is checked |
| Never PASS on what didn't run | `TestServerThatNeverStartsCouldNotRun`, `TestToolThatRefusesEveryCallIsInconclusive`, `TestActiveRefusedWithoutIsolation`, `TestVerdict` | a server that never speaks MCP is COULD_NOT_RUN with the reason it printed; a tool that refuses every call and an unisolated active scan are INCONCLUSIVE; no probe touches an unisolated target; an empty run is not a pass; SUSPICIOUS never changes the verdict |
| Secrets stay out of reports | `TestReportHidesSecretsInTheCommand`, `TestReportHidesSecretsTheServerPrints`, `TestReportHidesSecretsInToolDefinitions` | values named like a secret and well-known tokens are hidden in the command, in what the server prints and in its tool definitions |
| Client rules | `TestClientRules`, `TestSchemaError`, `TestArrayWithoutItems`, `TestEveryCheckHasARule` | every rule catches its own bad example and passes every good one; every check has a title, a fix and an area |
| Slow is not broken | `TestSlowStartIsNotAHang`, `TestSilenceOnTheProbeIsNotASlowStart`, `TestToolsThatLoadOnFirstUseAreNotAHang`, `TestCorrectServerIsStartedOnce`, `TestMetaProbesDoNotTaintLaterChecks`, `TestARefusalThatSwitchesTheServerToLegacyTaintsNothing` | starting slowly is not a hang, and no check is judged on a connection that changed era |
| A start that fails is explained | `TestHTTPServerStartedOverStdio`, `TestStartTimeoutIsTheWholeWait`, `TestConnectionErrorIsNamed` | an HTTP server started over stdio is named, with its address, and the wait ends at `--start-timeout` |
| One command | `cmd/mcpfuzz/main_test.go` | the command, the address and the found server all work, both demo servers get the right exit code, and the HTML and JSON reports agree with it |
| Observed conformance problems | `TestHangIsAFinding`, `TestBatchInANewerProtocolIsAFinding`, `TestWrongIDIsAFinding`, `TestJSONLogLinesAreJunkAndScanContinues` | hangs, mismatched ids and log lines on stdout are findings |
| Hostile server output | `TestCleanEscapesControlCharacters`, `internal/rpc/client_test.go` | escape codes and bidi characters are neutralised; oversized responses are refused; oversized requests are never sent; a server that stops reading stdin can't block the scanner; an endless tool list is cut off; the HTML report escapes everything (`TestHTMLReportEscapesTheServer`) |
| Isolation settings | `TestDockerArgsIsolate`, `TestValidRoot` | the container gets no network, a read-only root, no capabilities and a read-only canary; `--allowed-root` can't overlap the canary |
| Running needs consent | `cmd/mcpfuzz/main_test.go` | a server mcpfuzz found itself runs only after a yes; `--active` without `--allow-tools`, `--allowed-root` or `--i-own-this-target` exits 3 |
| Wording heuristics | `TestInjectionWording` | known tool-poisoning phrasings are flagged; ordinary descriptions are not |

CI (`.github/workflows/ci.yml`): gofmt, `go vet`, `go test -race` on Linux, plain
`go test` on Windows, govulncheck, the Docker e2e job, the SDK servers, and the action and the npm package on Linux, macOS and Windows. Actions are pinned by SHA.

## Gaps
- Real servers have had passive scans only (`scripts/real-servers.sh`); active mode has only run against the two test servers in this repo.
- No fuzz tests of the scanner's own response parsing.
- The Go, Rust and other SDKs are not scanned in CI yet.
- The prompt-injection rules are tested against a handful of phrasings, not a corpus.
- Colours and the question before running a found server are tested without a real terminal.
