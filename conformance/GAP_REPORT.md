# Requirement gap report

`make gap-report` lists the BCP 14 rules in [tempoxyz/mpp-specs](https://github.com/tempoxyz/mpp-specs) and which ones vectors, flows, pair scenarios and server verification cases cover. It writes `gap-report.json` and `gap-report.md`, and exits non-zero without writing either when the specs path has no `specs/**/*.md` drafts.

```bash
make gap-report                             # clone the SPECS_REF branch of mpp-specs into a temp dir
make gap-report SPECS_PATH=../mpp-specs     # use a local checkout
make gap-report GAP_DRAFTS=                 # every draft on mpp-specs main
```

- `SPECS_REF` (default `main`) is the mpp-specs branch or tag to read requirement IDs from.
- `GAP_DRAFTS` (default `core,intent-charge,tempo-charge,stripe-charge`) limits the report to the drafts this suite tracks; empty reports every draft.
- `GAP_EXCLUDE` (default `requirements-exclusions.json`, `--exclude`) lists rules no vector can test, each with a one-line reason: optional behavior, advice with no observable result, and rules for method specifications. They move from the uncovered list to an excluded one. The report warns about an excluded ID that a claim covers or that names no rule.
- `GAP_FAIL_UNDER` (`--fail-under`, repeatable) exits 1 when a draft covers fewer rules than a floor, such as `core=64`, or less than a share of its testable rules (rules less excluded ones), such as `core=80%`. It exits 2 instead when an adapter's pinned SDK version cannot be read, since the claims that version gates would not be counted. These are the exit codes of `scripts/gap_report.py`; `make` reports either as exit 2, so call the script directly to tell them apart. CI's Requirement coverage job sets the core floor in `CORE_COVERAGE_FLOOR` in `.github/workflows/ci.yml`; raise it in the pull request that raises coverage.

- It renders each draft with [kramdown-rfc](https://github.com/cabo/kramdown-rfc) and reads the XML, so it needs kramdown-rfc at the version mpp-specs' `Gemfile.lock` pins (`gem install kramdown-rfc -v 1.7.39`). With several versions installed it picks the pinned one; without it, it fails before writing anything. To use another command, run `python scripts/gap_report.py --kramdown-rfc "docker run --rm -i ietf-spec-tools kramdown-rfc"` (mpp-specs' image), for example.
- A rule is a paragraph or list item in `specs/**/*.md` with an RFC 2119/8174 keyword in capitals, as kramdown-rfc renders it: only rendered sections, and no headings, code, comments, link URLs or tables. Its key is its ID, or `<draft>#<section>:<sha256 prefix>` of its rendered text until it has one. Table rows with keywords are counted, not extracted.
- Put a rule's ID in a `{: #req-<draft>-<nnn>}` IAL on the line right after it, or at the start of a list item (`- {: #req-core-001} Clients MUST ...`). The report warns about an ID that tags no rule: one on a heading, list, table, code block or span, one at the end of a text line (kramdown-rfc prints it as text), and one another IAL replaces.
- A vector scenario or flow case claims rules with `"requirements": ["req-core-001"]`. List the IDs a new scenario checks there.
- A server verification case claims rules the same way; its claims count for adapters that declare `server.verify`. A pair scenario lists its claims under the side of the pair whose SDK decides them, each with the steps that decide them and, optionally, the snapshot fields that do:

  ```json
  "requirements": {
    "server": [{ "ids": ["req-core-088"], "steps": ["unpaid"], "fields": ["cacheControl"] }],
    "client": [{ "ids": ["req-core-036"], "steps": ["pay"] }]
  }
  ```

  The pair runner checks each adapter against the TypeScript reference, so a server claim counts for an adapter that declares `http.server`, against the TypeScript client, and a client claim for one that declares the pair client operations, against the TypeScript server. An `expectedFailures` entry for that pair that covers a claimed step, or a claimed field of it, keeps the claim from counting for that adapter (an entry with `sdkVersions` only while the installed versions match). Client claims go on `pay` steps, or on `request` steps whose credential the client builds. Claim only what the SDK on that side decides, never what the runner's own requests, the stand-in charge method or the fixed scenario data decide.
- An adapter manifest claims drafts with `"profile": ["core", "tempo-charge"]`. The report shows coverage per claimed draft, counting only claims the runners run against that adapter: vector scenarios that match its capabilities (every operation the scenario's tests call), `adapters` and `sdkVersions` (evaluated with `vector_runner.py`'s version logic, which skips a whole file for an adapter whose version it cannot resolve or whose constraint does not parse), and every flow case except `server_only` ones and the discovery, JSON-RPC and `no_payment` cases that send raw HTTP without the adapter, with `client_flow` cases only for adapters that advertise `http.payment_request`.
- The report flags requirement IDs no spec defines, duplicate IDs and IDs with another draft's prefix (rules carrying them never count as covered), claims no SDK can pass (their file has an invalid scenario, they call a command with no adapter operation, their pair scenario has no snapshot, or an expected failure covers them for every adapter), and adapters whose pinned SDK version it cannot resolve. It reads those versions from the adapters' lockfiles (`package-lock.json`, `Cargo.lock`, `uv.lock`, `go.mod`, `Gemfile.lock`, `build.gradle`), the files the conformance jobs install from, so it needs no SDK toolchain.

## Audit mandatory requirements

From the conformance directory, with the same renderer as the gap report:

```bash
uv run --locked python scripts/mandatory.py --specs ../mpp-specs --json /tmp/mandatory.json
```

This audit covers only core HTTP Payment Authentication, the charge intent,
Tempo charge, Tempo session, Stripe charge and MCP transport. It requires
all six drafts and ignores other drafts, including their IDs on shared fixtures.
The JSON lists these drafts alongside the totals. The audit includes mandatory prose and table rows, even without a
requirement ID. It reports paragraphs or rows, not individual assertions.
A row containing several obligations needs evidence for each one during review.
The output records the spec commit and the tests and adapters behind each claim.

- **claimed** means a runnable test cites the rule, not that it passed or that all SDKs implement it.
- **exempt** requires an individual reason why the requirement cannot be tested.
- **open** means neither. Missing adapter support and skipped scenarios are not exemptions.

Prefer requirement IDs in fixtures. For untagged rules, map the exact vector
file and scenario to the generated keys in `mandatory.json`. Additional Tempo scenarios can carry their mappings in `mandatory-tempo.json` alongside it. Check the actual
assertions before adding a mapping. Untagged prose keys include the rendered
section so a change to a list, definition or inline markup requires review.
Editing a table, an enclosing heading or
its introductory prose invalidates the row keys. Recheck
the affected assertions before updating those keys. The audit does not import the gap report's
exclusion list. It rejects stale keys and overlapping claims and exemptions,
and exits nonzero for open rules or warnings. It does not change CI.
