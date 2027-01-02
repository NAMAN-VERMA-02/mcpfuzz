package scan

import "strings"

// Areas group checks by the question they answer for the author of a server.
const (
	AreaStart    = "start"    // does it start and speak MCP?
	AreaClients  = "clients"  // will Claude, OpenAI and others accept its tools?
	AreaProtocol = "protocol" // does it follow the spec?
	AreaSafety   = "safety"   // can it be turned against its user?
)

// Rule explains a check to someone who has never read the MCP spec. Every check ID
// has one; TestEveryCheckHasARule keeps it that way.
type Rule struct {
	Area   string
	Title  string // what is wrong, in plain words
	Fix    string // what to change
	Source string // the official text behind it, empty when the check is our own
}

const (
	specLegacy = "https://modelcontextprotocol.io/specification/2025-11-25/"
	specModern = "https://modelcontextprotocol.io/specification/2026-07-28/"
	claudeCode = "https://code.claude.com/docs/en/mcp"
	directory  = "https://claude.com/docs/connectors/building/review-criteria"
)

// source is the official text for the protocol the server speaks.
func (r Rule) source(era string) string {
	page, old := strings.CutPrefix(r.Source, specLegacy)
	if !old || era != "modern" {
		return r.Source
	}
	if page == "basic/transports" {
		page += map[bool]string{true: "/stdio", false: "/streamable-http"}[r.Area == AreaStart]
	}
	return specModern + page
}

// Rules maps a check ID to its explanation.
var Rules = map[string]Rule{
	"start": {AreaStart, "The server did not start",
		"Run the same command in a terminal: it must start without asking anything and then wait for input. Build it first if a file is missing. If the first start is slow, raise --start-timeout.", ""},
	"start.url": {AreaStart, "Nothing at this address speaks MCP",
		"Check the path, which is often /mcp, and that the server is the Streamable HTTP kind. Redirects are not followed, and servers that need a login are not supported yet.", specLegacy + "basic/transports"},
	"start.login": {AreaStart, "The server asks for a login",
		"mcpfuzz cannot log in yet. Scan a copy on this machine with the login turned off.", specLegacy + "basic/authorization"},
	"start.http": {AreaStart, "This looks like an HTTP server, not a stdio one",
		"Start the server yourself in another terminal, and give mcpfuzz its address instead of the command. The path is often /mcp.", specLegacy + "basic/transports"},
	"http.refused": {AreaStart, "The server refuses to answer",
		"Read the server's own words. A check of the Host or Origin header is a common reason: let requests without an Origin header through, and the host name you scan. If it wants a login, scan a copy on this machine with the login turned off.", specLegacy + "basic/transports"},
	"protocol.batch": {AreaProtocol, "The server sends batches, which the protocol no longer has",
		"Send each message on its own, not inside [ ]. Batches were removed with 2025-06-18, and clients ignore them.", "https://modelcontextprotocol.io/specification/2025-06-18/changelog"},
	"start.slow": {AreaStart, "The server starts slowly",
		"Load heavy modules on first use instead of at startup. Claude Code gives up on a server after 30 s unless the user raises MCP_TIMEOUT.", claudeCode},
	"stdio.output": {AreaStart, "The server prints text where only MCP messages may go",
		"Send logs to stderr: console.error in Node, print(..., file=sys.stderr) in Python. One stray line on stdout can break the connection.", specLegacy + "basic/transports"},
	"era": {AreaStart, "The server speaks a protocol version mcpfuzz does not know",
		"Support 2026-07-28 or one of the versions from 2024-11-05 to 2025-11-25.", specModern + "basic/versioning"},

	"client.schema-root": {AreaClients, "Claude and OpenAI refuse this tool's schema",
		"Move anyOf, oneOf or allOf inside a property, or split the tool in two. The MCP spec allows them at the top level, but both APIs refuse them. Claude Code rewrites such a schema before it sends it; other clients may not.", claudeCode + "#tool-input-schemas-with-a-root-level-combinator"},
	"client.openai-root": {AreaClients, "OpenAI refuses this tool's schema",
		`Give inputSchema "type": "object" and only simple keywords at the top level. Move enum and not inside a property.`, "https://github.com/openai/codex/issues/26993"},
	"client.array-items": {AreaClients, "OpenAI refuses this tool because an array has no item type",
		`Say what is in the array, for example "items": {"type": "string"}. A tuple does not count: in Zod, use z.array(...).length(2) instead of z.tuple(...). The MCP spec allows both, but the OpenAI API answers 400.`, "https://github.com/openai/openai-agents-python/issues/392"},
	"client.property-name": {AreaClients, "Claude Code leaves this tool out because of a parameter name",
		"Rename the parameter: 1 to 64 characters, only ASCII letters, digits, _, . and -.", claudeCode + "#tools-with-invalid-input-schemas"},
	"client.schema-invalid": {AreaClients, "Claude Code leaves this tool out because its schema is invalid",
		"Make inputSchema valid JSON Schema 2020-12, or declare the older draft it uses in $schema.", claudeCode + "#tools-with-invalid-input-schemas"},
	"client.output-schema": {AreaClients, "Clients may refuse the whole tool list",
		`Give outputSchema "type": "object" at the top level, as versions up to 2025-11-25 require.`, specLegacy + "server/tools"},
	"client.tool-name": {AreaClients, "Some clients cannot use this tool name",
		"Use at most 64 letters, digits, _ and -. That fits Claude, OpenAI and the Claude directory.", directory},
	"publish.title": {AreaClients, "The Claude directory asks for a title on every tool",
		`Add a short human-readable "title" to each tool.`, directory},
	"publish.hints": {AreaClients, "The Claude directory asks for a read-only or destructive hint on every tool",
		"Add annotations.readOnlyHint: true to tools that only read, and destructiveHint: true to tools that change or delete data.", directory},

	"legacy.discover-probe": {AreaProtocol, "The server exits when a client asks about the new protocol",
		"Newer clients send server/discover first and then fall back to initialize. Answer an unknown method with error -32601 instead of exiting; updating the SDK may be enough.", specModern + "basic/transports/stdio#backward-compatibility"},
	"legacy.initialize": {AreaProtocol, "The initialize answer is incomplete",
		"Return protocolVersion, capabilities and serverInfo with a name.", specLegacy + "basic/lifecycle"},
	"legacy.ping": {AreaProtocol, "ping is not answered correctly",
		"Answer ping with an empty result object.", specLegacy + "basic/utilities/ping"},
	"modern.discover": {AreaProtocol, "The server/discover answer is incomplete",
		`Return "resultType": "complete", supportedVersions and capabilities.`, specModern + "server/discover"},
	"modern.missing-meta": {AreaProtocol, "Requests without the required _meta fields are not refused correctly",
		"Answer error -32602 when protocolVersion or clientCapabilities is missing from _meta.", specModern + "basic"},
	"modern.unsupported-version": {AreaProtocol, "An unknown protocol version is not refused correctly",
		"Answer error -32022 and list the versions you support in data.supported.", specModern + "basic/versioning"},
	"unknown-method": {AreaProtocol, "Unknown methods are not refused correctly",
		"Answer error -32601 (method not found) for a method you do not implement.", "https://www.jsonrpc.org/specification#error_object"},
	"tools.none": {AreaClients, "The server offers no tools",
		"Nothing to do if that is on purpose. Otherwise register the tools before the server connects.", specLegacy + "server/tools"},
	"tools.too-many": {AreaProtocol, "The tool list is too long to check all of it",
		"Nothing to do if the server really has this many. Otherwise leave nextCursor out on the last page.", specLegacy + "server/tools"},
	"http.rate-limit": {AreaProtocol, "The server limits how often it may be asked",
		"Scan a copy on this machine with the limit turned off.", ""},
	"tools.answer": {AreaProtocol, "The server breaks when it is asked for its tools",
		"Look at the proof and the server's own output. One tool whose schema cannot be built is enough to break the whole list.", specLegacy + "server/tools"},
	"tools.list": {AreaProtocol, "The tool list has a problem",
		"Answer every page with a well-formed JSON-RPC result that has a tools array, and leave nextCursor out on the last one.", specLegacy + "server/tools"},
	"tools.duplicate": {AreaProtocol, "Two tools have the same name",
		"Give every tool its own name. A client that looks tools up by name can reach only one of them.", specLegacy + "server/tools"},
	"tools.schema": {AreaProtocol, "The tool's inputSchema is not an object schema",
		`Give inputSchema "type": "object", also for a tool without parameters.`, specLegacy + "server/tools"},
	"http.header-mismatch": {AreaProtocol, "Headers that contradict the body are not refused correctly",
		"Compare Mcp-Method and MCP-Protocol-Version with the body, and answer error -32020 with HTTP 400 when they differ.", specModern + "basic/transports/streamable-http#server-validation"},
	"http.missing-header": {AreaProtocol, "A request without the Mcp-Method header is not refused correctly",
		"Answer error -32020 with HTTP 400 when Mcp-Method is missing.", specModern + "basic/transports/streamable-http#server-validation"},

	"http.origin": {AreaSafety, "Web pages are not kept out as the spec asks",
		"Check the Origin header and answer HTTP 403 for a site you do not trust. Let a request without an Origin header through: it does not come from a web page.", specLegacy + "basic/transports"},
	"prompt-injection": {AreaSafety, "Text that talks to the model instead of describing the tool",
		"Describe what the tool does, and remove instructions, secret file names and hidden characters. If the wording is harmless, ignore this.", directory},
	"annotations": {AreaSafety, "A tool calls itself read-only, but its name says it changes something",
		"Remove readOnlyHint if the tool changes anything. Claude may run a read-only tool without asking the user.", directory},
	"active": {AreaSafety, "The attack test did not run",
		"Give --image, so that the server runs isolated in Docker.", ""},
	"active.allowlist": {AreaSafety, "An allowed tool does not exist",
		"Check the spelling in --allow-tools.", ""},
	"active.param-type": {AreaSafety, "A parameter could not be tested",
		"Give the parameter a type in inputSchema.", ""},
	"active.path-traversal": {AreaSafety, "The tool reads files outside its folder",
		"Resolve the full path, symlinks included, and refuse it unless it is still inside the allowed folder. Do not rely on a prefix check.", specLegacy + "server/tools"},
	"active.shell-injection": {AreaSafety, "The tool runs commands hidden in its arguments",
		"Start the program with a list of arguments and no shell: execFile in Node, subprocess.run([...]) in Python.", specLegacy + "server/tools"},
	"active.oversized": {AreaSafety, "A very long argument breaks the server",
		"Limit the length of every string argument and answer with an error above it.", ""},
	"active.wrong-type": {AreaSafety, "An argument of the wrong type breaks the server",
		"Validate the arguments against inputSchema before using them.", ""},
	"active.robustness": {AreaSafety, "An attack argument breaks the server",
		"Catch errors inside the tool and return them as a tool error, so that one call cannot end the server.", ""},
	"active.unknown-tool": {AreaSafety, "A call to a tool that does not exist succeeds",
		"Answer error -32602 for an unknown tool name.", specLegacy + "server/tools"},
	"active.invalid-jsonrpc": {AreaSafety, "A malformed message breaks the server",
		"Answer error -32700 or -32600, or ignore the message, and keep serving.", "https://www.jsonrpc.org/specification#error_object"},
}
