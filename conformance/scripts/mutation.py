"""Mutate each SDK's payment-decision code and run the shared suites against it.

The weekly Mutation workflow checks out an SDK at its adapter's pinned version,
points the adapter at that checkout (use_local_sdk.py), and runs this script.
It changes one operator at a time in the files mutants/targets.json lists
(comparisons, boolean operators, boolean literals and negations), rebuilds the
adapter, and runs the suites the unmutated SDK passes: vectors (with a local
Tempo node), pairs, flows, server verification and the charge checks. A suite
that fails kills the mutant. A mutant no suite kills survives: the shared
suites cannot tell that SDK from a broken one, so it becomes a new scenario.
Mutants that do not build are not counted.

Survivors go to the job summary and the JSON report. Replay one mutant with
--mutant <id> (an id from the report).
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import random
import re
import signal
import subprocess
import sys
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Literal

CONFORMANCE_DIR = Path(__file__).resolve().parents[1]
TARGETS = CONFORMANCE_DIR / "mutants" / "targets.json"

Language = Literal["typescript", "python", "go", "rust"]
"""The language of a target file, from its extension."""

Outcome = Literal["killed", "survived", "invalid"]
"""What the suites made of one mutant: invalid ones did not build."""

# The flag that makes vector_runner.py and flow_runner.py report each check as JSON.
JSON = ["--output", "json"]

EXTENSIONS: dict[str, Language] = {".ts": "typescript", ".py": "python", ".go": "go", ".rs": "rust"}

# (operator name, pattern, replacement). Patterns match whole tokens with the
# spaces around them, so generics, arrows and shifts are left alone.
COMMON: list[tuple[str, str, str]] = [
    ("eq-to-ne", r" == ", " != "),
    ("ne-to-eq", r" != ", " == "),
    ("le-to-lt", r" <= ", " < "),
    ("ge-to-gt", r" >= ", " > "),
    ("lt-to-le", r" < ", " <= "),
    ("gt-to-ge", r" > ", " >= "),
]
C_LIKE: list[tuple[str, str, str]] = [
    ("and-to-or", r" && ", " || "),
    ("or-to-and", r" \|\| ", " && "),
    ("true-to-false", r"\btrue\b", "false"),
    ("false-to-true", r"\bfalse\b", "true"),
    ("drop-not", r"(?<=\bif )!(?=[\w(])", ""),
]
OPERATORS: dict[Language, list[tuple[str, str, str]]] = {
    "typescript": [
        ("seq-to-sne", r" === ", " !== "),
        ("sne-to-seq", r" !== ", " === "),
        *[op for op in COMMON if op[0] not in ("eq-to-ne", "ne-to-eq")],
        *C_LIKE,
        ("drop-not", r"(?<=\bif \()!(?=[\w(])", ""),
    ],
    "go": [*COMMON, *C_LIKE],
    "rust": [
        *COMMON,
        *C_LIKE,
        ("some-to-none", r"\.is_some\(\)", ".is_none()"),
        ("none-to-some", r"\.is_none\(\)", ".is_some()"),
        ("ok-to-err", r"\.is_ok\(\)", ".is_err()"),
        ("err-to-ok", r"\.is_err\(\)", ".is_ok()"),
    ],
    "python": [
        *COMMON,
        ("and-to-or", r" and ", " or "),
        ("or-to-and", r" or ", " and "),
        ("true-to-false", r"\bTrue\b", "False"),
        ("false-to-true", r"\bFalse\b", "True"),
        ("drop-not", r"(?<=\bif )not ", ""),
        ("is-to-is-not", r" is None\b", " is not None"),
        ("is-not-to-is", r" is not None\b", " is None"),
    ],
}
STRING = {
    "python": re.compile(r"""("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')"""),
    "typescript": re.compile(r"""("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`)"""),
    "go": re.compile(r"""("(?:\\.|[^"\\])*"|`[^`]*`)"""),
    "rust": re.compile(r"""("(?:\\.|[^"\\])*")"""),
}


@dataclass(frozen=True)
class Mutant:
    """One operator change on one line of one file."""

    file: str
    line: int
    column: int
    operator: str
    original: str
    mutated: str

    @property
    def id(self) -> str:
        return f"{self.file}:{self.line}:{self.column}:{self.operator}"


def masked(line: str, language: Language) -> str:
    """The line with string literal contents blanked, so operators inside strings are never mutated."""
    return STRING[language].sub(lambda m: m.group(0)[0] + " " * (len(m.group(0)) - 2) + m.group(0)[-1], line)


def code_lines(text: str, language: Language) -> list[tuple[int, str]]:
    """The (number, line) pairs of code, without comments, docstrings or Rust test modules."""
    out: list[tuple[int, str]] = []
    in_block = False
    in_doc: str | None = None
    # split("\n") numbers lines as apply() does; splitlines() also splits on \r, \f and others.
    for number, line in enumerate(text.split("\n"), 1):
        stripped = line.strip()
        if language == "rust" and line.startswith("#[cfg(test)]"):
            # A top-level test module sits at the end of the file in mpp-rs.
            break
        if language == "python":
            if in_doc is not None:
                if in_doc in stripped:
                    in_doc = None
                continue
            for quote in ('"""', "'''"):
                if stripped.startswith(quote) or stripped.startswith("r" + quote):
                    if stripped.count(quote) == 1:
                        in_doc = quote
                    break
            else:
                if not stripped.startswith("#"):
                    out.append((number, line.split("  #")[0]))
            continue
        if in_block:
            if "*/" in stripped:
                in_block = False
            continue
        if stripped.startswith("/*"):
            in_block = "*/" not in stripped
            continue
        if stripped.startswith("//"):
            continue
        code = line.split(" //")[0]
        opened = masked(code, language).find("/*")
        if opened != -1:
            # A block comment opened after code: keep the code before it.
            in_block = "*/" not in code[opened:]
            code = code[:opened]
        out.append((number, code))
    return out


def candidates(path: str, text: str, language: Language) -> list[Mutant]:
    """Every single-operator mutant of a file's code."""
    found: list[Mutant] = []
    for number, line in code_lines(text, language):
        visible = masked(line, language)
        for name, pattern, replacement in OPERATORS[language]:
            for match in re.finditer(pattern, visible):
                start, end = match.span()
                found.append(
                    Mutant(
                        file=path,
                        line=number,
                        column=start + 1,
                        operator=name,
                        original=line[start:end],
                        mutated=replacement,
                    )
                )
    return found


def apply(text: str, mutant: Mutant) -> str:
    """The text with the mutant's change made; raises if the line no longer matches."""
    lines = text.split("\n")
    line = lines[mutant.line - 1]
    start = mutant.column - 1
    if line[start : start + len(mutant.original)] != mutant.original:
        raise ValueError(f"{mutant.id} does not match the file")
    lines[mutant.line - 1] = line[:start] + mutant.mutated + line[start + len(mutant.original) :]
    return "\n".join(lines)


def build_command(adapter: str, sdk: Path) -> list[str]:
    """The command, run from conformance/, that rebuilds the adapter against the checkout."""
    if adapter == "typescript":
        return ["bash", "-c", f"cd {sdk} && pnpm build"]
    if adapter == "python":
        return ["bash", "-c", "cd adapters/python && uv sync --python 3.12 --reinstall-package pympp"]
    if adapter == "go":
        return ["bash", "-c", "cd adapters/go && GOTOOLCHAIN=auto go build -o adapter ."]
    return ["bash", "-c", "cd adapters/rust && cargo build --release"]


def suites(adapter: str) -> dict[str, list[str]]:
    """The shared suites the adapter can run, fastest first, each a command run from conformance/."""
    run = ["uv", "run", "--locked", "python"]
    manifest = json.loads((CONFORMANCE_DIR / "adapters" / adapter / "adapter.json").read_text())
    capabilities = set(manifest.get("capabilities", []))
    out = {
        "vectors": [*run, "scripts/vector_runner.py", "--adapter", adapter, "--tempo-node", "--jobs", "8", *JSON],
        "pairs": [*run, "scripts/pair_runner.py", "--client", adapter, "--server", adapter],
        "lifecycle": [*run, "scripts/charge_lifecycle.py", "--adapters", adapter, "--fixed-only", "--seed", "0"],
        "binding": [*run, "scripts/charge_binding.py", "--adapters", adapter, "--seed", "0"],
        "effects": [*run, "scripts/charge_effects.py", "--adapters", adapter],
        "flows": [*run, "scripts/flow_runner.py", "--adapter", adapter, *JSON],
    }
    if "http.server" not in capabilities:
        del out["pairs"], out["binding"]
    if "http.payment_request" not in capabilities:
        del out["lifecycle"]
    if "tempo.charge.http_node" not in capabilities:
        del out["effects"]
    if "server.verify" in capabilities:
        out["server-verify"] = [*run, "scripts/server_verify_runner.py", "--adapter", adapter]
    return out


def run(command: list[str], env: dict[str, str], timeout: float, capture: bool) -> tuple[int, str] | None:
    """The exit code and stdout of a command, or None on timeout.

    The command runs in its own process group, so a timeout also stops the
    servers and adapters it started, which would otherwise hold ports and keep
    answering for the next mutant.
    """
    process = subprocess.Popen(
        command,
        cwd=CONFORMANCE_DIR,
        env=env,
        stdout=subprocess.PIPE if capture else subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        text=True,
        start_new_session=True,
    )
    try:
        stdout, _ = process.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(process.pid, signal.SIGKILL)
        process.communicate()
        return None
    return process.returncode, stdout or ""


def passes(command: list[str], env: dict[str, str], timeout: float) -> bool:
    """Whether a command exits 0 within the timeout. Its output is dropped: it may hold SDK errors."""
    result = run(command, env, timeout, capture=False)
    return result is not None and result[0] == 0


def failed_checks(command: list[str], env: dict[str, str], timeout: float) -> set[str] | None:
    """The ids of the checks a JSON-reporting runner did not pass, or None when it reported nothing."""
    result = run(command, env, timeout, capture=True)
    if result is None:
        return None
    try:
        checks = json.loads(result[1])["checks"]
    except (ValueError, KeyError, TypeError):
        return None
    return {check["id"] for check in checks if check.get("status") not in ("SUCCESS", "SKIPPED")}


class Suite:
    """A shared suite and what the unmutated SDK did in it.

    A suite that reports its checks as JSON kills a mutant when a check the
    unmutated SDK passed fails. Any other suite runs only if the unmutated SDK
    passed it, and kills a mutant by failing.
    """

    def __init__(self, name: str, command: list[str], env: dict[str, str], timeout: float):
        self.name, self.command, self.env, self.timeout = name, command, env, timeout
        self.json = JSON[0] in command
        if self.json:
            self.baseline = failed_checks(command, env, timeout)
            self.usable = self.baseline is not None
        else:
            self.baseline = None
            self.usable = passes(command, env, timeout)

    def kills(self) -> bool:
        """Whether this suite tells the current build from the unmutated SDK."""
        if not self.json:
            return not passes(self.command, self.env, self.timeout)
        failed = failed_checks(self.command, self.env, self.timeout)
        return failed is None or bool(failed - (self.baseline or set()))


@dataclass
class Result:
    """One mutant's outcome and the suite that killed it."""

    id: str
    file: str
    line: int
    operator: str
    original: str
    mutated: str
    source: str
    outcome: Outcome
    suite: str | None


def main() -> None:
    """Run the baseline, then mutants in seeded order until the budget runs out."""
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--adapter", required=True, choices=["typescript", "python", "go", "rust"])
    parser.add_argument("--sdk-path", required=True, type=Path)
    parser.add_argument("--version", default="", help="The SDK version under test, for the report")
    parser.add_argument("--seed", type=int, default=random.randrange(2**32))
    parser.add_argument("--budget", type=float, default=3600, help="Seconds for the baseline and mutants")
    parser.add_argument("--max-mutants", type=int, default=0, help="Stop after this many mutants (0: no limit)")
    parser.add_argument("--suite-timeout", type=float, default=900)
    parser.add_argument("--mutant", action="append", help="Run only this mutant id (repeatable)")
    parser.add_argument("--report", type=Path, default=Path("mutation-report.json"))
    args = parser.parse_args()
    sdk: Path = args.sdk_path.resolve()
    targets = json.loads(TARGETS.read_text())["sdks"][args.adapter]
    env = {**os.environ, "CONFORMANCE_PREBUILT": args.adapter}

    pool: list[Mutant] = []
    missing = [path for path in targets["files"] if not (sdk / path).is_file()]
    for path in targets["files"]:
        if path in missing:
            # The file moved at this version: report it and mutate the others.
            print(f"target missing at {args.version}: {path}", flush=True)
            continue
        language = EXTENSIONS[Path(path).suffix]
        pool += candidates(path, (sdk / path).read_text(encoding="utf-8"), language)
    random.Random(args.seed).shuffle(pool)
    if args.mutant:
        wanted = set(args.mutant)
        pool = [mutant for mutant in pool if mutant.id in wanted]
    print(f"mutation {args.adapter} {args.version} --seed {args.seed}: {len(pool)} candidate mutants", flush=True)

    from tempo_node import TempoNode

    node = None if os.environ.get("TEMPO_RPC_URL") else TempoNode()
    if node is not None:
        env["TEMPO_RPC_URL"] = node.url
    report: dict[str, object] = {
        "adapter": args.adapter,
        "repository": targets["repository"],
        "version": args.version,
        "seed": args.seed,
        "candidates": len(pool),
        "missing_targets": missing,
    }
    results: list[Result] = []
    # The budget counts from here, so the baseline's time comes out of it and the job's timeout holds.
    deadline = time.monotonic() + args.budget
    try:
        if not passes(build_command(args.adapter, sdk), env, args.suite_timeout):
            sys.exit("the unmutated SDK does not build")
        checked = [Suite(name, command, env, args.suite_timeout) for name, command in suites(args.adapter).items()]
        report["baseline"] = {
            suite.name: {"usable": suite.usable, "failing": sorted(suite.baseline or [])} for suite in checked
        }
        active = [suite for suite in checked if suite.usable]
        print(f"baseline: {report['baseline']}", flush=True)
        if not active:
            # Without a suite every mutant would survive, which says nothing.
            report["incomplete"] = "no suite passed on the unmutated SDK"
            sys.exit("incomplete: no suite passed on the unmutated SDK")
        for mutant in pool:
            if time.monotonic() > deadline or (args.max_mutants and len(results) >= args.max_mutants):
                break
            file = sdk / mutant.file
            original = file.read_text(encoding="utf-8")
            file.write_text(apply(original, mutant), encoding="utf-8")
            suite: str | None = None
            try:
                if not passes(build_command(args.adapter, sdk), env, args.suite_timeout):
                    outcome: Outcome = "invalid"
                else:
                    suite = next((suite.name for suite in active if suite.kills()), None)
                    outcome = "killed" if suite else "survived"
            finally:
                file.write_text(original, encoding="utf-8")
            source = original.split("\n")[mutant.line - 1].strip()[:200]
            results.append(
                Result(
                    mutant.id,
                    mutant.file,
                    mutant.line,
                    mutant.operator,
                    mutant.original.strip(),
                    mutant.mutated.strip(),
                    source,
                    outcome,
                    suite,
                )
            )
            print(f"{outcome} {mutant.id}" + (f" by {suite}" if suite else ""), flush=True)
        # Leave the adapter built from the unmutated checkout.
        passes(build_command(args.adapter, sdk), env, args.suite_timeout)
    finally:
        if node is not None:
            node.stop()
        report["mutants"] = [asdict(result) for result in results]
        args.report.write_text(json.dumps(report, indent=2) + "\n")
    counts = {outcome: sum(1 for r in results if r.outcome == outcome) for outcome in ("killed", "survived", "invalid")}
    print(f"tested {len(results)}: {counts}", flush=True)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as out:
            out.write(summarize(args.adapter, targets["repository"], args.version, args.seed, results, missing))
    if missing:
        sys.exit(f"targets missing at {args.version}: {', '.join(missing)}")


def summarize(
    adapter: str, repository: str, version: str, seed: int, results: list[Result], missing: list[str] | None = None
) -> str:
    """The run as Markdown: counts, then each surviving mutant with a link to its SDK line."""
    counts = {outcome: sum(1 for r in results if r.outcome == outcome) for outcome in ("killed", "survived", "invalid")}
    tag = f"mppx@{version}" if repository == "wevm/mppx" else f"v{version.removeprefix('v')}"
    lines = [
        f"## Mutation: {adapter} ({repository} {version}, seed {seed})",
        "",
        f"Tested {len(results)} mutants: {counts['killed']} killed, {counts['survived']} survived, "
        f"{counts['invalid']} did not build.",
        "",
    ]
    for path in missing or []:
        lines.append(f"- Target missing at this version, update mutants/targets.json: {chr(96)}{path}{chr(96)}")
    for result in results:
        if result.outcome == "survived":
            url = f"https://github.com/{repository}/blob/{tag}/{result.file}#L{result.line}"
            source = result.source.replace(chr(96), "'")
            lines.append(f"- [{result.id}]({url}): {result.original} → {result.mutated} in {chr(96)}{source}{chr(96)}")
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    main()
