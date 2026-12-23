# Contributing to mcpfuzz

Pick an issue labelled [`good first issue`](https://github.com/NAMAN-VERMA-02/mcpfuzz/labels/good%20first%20issue),
leave a comment that you are taking it, and start. You don't have to wait for a reply.
Something broke when you tried the tool? An issue saying what you ran and what you saw is just as useful as code.

## Setup

You need Go 1.26 or newer. Docker is needed only for active scans.

```bash
git clone https://github.com/NAMAN-VERMA-02/mcpfuzz
cd mcpfuzz
go test ./...
bash scripts/e2e.sh            # needs Docker; CI runs it for you if you don't have it
gofmt -l . && go vet ./...     # both should print nothing
```

[TESTING.md](TESTING.md) says what each test proves. `testservers/` holds two servers that differ only at each
deliberate bug, so a new check should catch one and pass the other.

## Rules

- **Wording and names can only be `SUSPICIOUS`.** A `FINDING` needs proof that was observed, such as a canary that came back.
- **Scan only servers you own or run locally.** If you find a real bug in someone else's server, tell its maintainers
  first and keep it out of public issues here.
- One topic per pull request, with a test that fails without your change.
- Ask in the issue before adding a dependency.
- AI tools are fine. Say so in the pull request, and be ready to explain every line.

GitHub holds the checks on your first pull request until I approve them, so run the tests locally first.
