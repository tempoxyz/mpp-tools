from __future__ import annotations

import contextlib
import json
import os
import queue
import signal
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import IO, Any

from jsonschema import Draft202012Validator, FormatChecker, RefResolver


SCRIPT_DIR = Path(__file__).parent
CONFORMANCE_DIR = SCRIPT_DIR.parent
ADAPTERS_DIR = CONFORMANCE_DIR / "adapters"
SCHEMAS_DIR = CONFORMANCE_DIR / "schemas"
OPERATIONS_PATH = CONFORMANCE_DIR / "operations.json"
VECTORS_DIR = CONFORMANCE_DIR / "vectors"
FLOW_CASES_PATH = CONFORMANCE_DIR / "flows" / "flows.json"
FLOW_RESULTS_PATH = CONFORMANCE_DIR / "flows" / "golden-results.json"
# A cold release build of the Rust adapter against a patched SDK checkout
# takes several minutes; CI builds adapters in an earlier step, so this only
# bounds a hung build.
DEFAULT_BUILD_TIMEOUT = 600.0
BUILD_TIMEOUT_ENV = "CONFORMANCE_BUILD_TIMEOUT"

COMMAND_TO_OPERATION = {
    "parse-www-authenticate": "challenge.parse",
    "format-www-authenticate": "challenge.format",
    "parse-authorization": "credential.parse",
    "format-authorization": "credential.format",
    "parse-receipt": "receipt.parse",
    "format-receipt": "receipt.format",
    "base64url-encode": "base64url.encode",
    "base64url-decode": "base64url.decode",
    "generate-challenge-id": "challenge.id",
    "verify-stripe-external-id-binding": "stripe.external_id_binding",
    "tempo-proof-typed-data": "tempo.proof.typed_data",
}


def load_json(path: Path) -> Any:
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def load_vector(path: Path) -> dict[str, Any]:
    vector = load_json(path)
    validate_value(vector, "vector.schema.json", str(path))
    validate_vector_scenarios(vector, str(path))
    return vector


def validate_vector_scenarios(vector: dict[str, Any], label: str) -> None:
    commands = vector["commands"]
    parse_command = commands.get("parse")
    format_command = commands.get("format")
    generate_command = commands.get("generate")
    operation = commands.get("operation")
    is_base64url = bool(
        (parse_command and parse_command.startswith("base64url-"))
        or (format_command and format_command.startswith("base64url-"))
    )
    input_field = "decoded" if is_base64url else "object"
    wire_field = "encoded" if is_base64url else "wire"

    for index, scenario in enumerate(vector["scenarios"]):
        scenario_label = f"{label} scenario {index} ({scenario['name']})"
        if operation:
            continue

        tests = scenario.get("tests", {})
        if generate_command:
            unsupported = set(tests) - {"generate"}
            if unsupported:
                names = ", ".join(sorted(unsupported))
                raise ValueError(f"{scenario_label} has unsupported tests: {names}")
            if "input" not in scenario:
                raise ValueError(f"{scenario_label} requires input")
            if "expected" not in scenario and "generate" not in tests:
                raise ValueError(f"{scenario_label} requires expected or tests.generate")
            continue

        supported_tests = set()
        if parse_command:
            supported_tests.add("parse")
        if format_command:
            supported_tests.add("format")
        if parse_command and format_command:
            supported_tests.add("roundtrip")
        selected_tests = set(tests)
        unsupported = selected_tests - supported_tests
        if unsupported:
            names = ", ".join(sorted(unsupported))
            raise ValueError(f"{scenario_label} has unsupported tests: {names}")
        if not selected_tests:
            raise ValueError(f"{scenario_label} has no tests supported by its commands")

        if "parse" in tests:
            if wire_field not in scenario:
                raise ValueError(f"{scenario_label} parse test requires {wire_field}")
            if tests["parse"] is True and input_field not in scenario:
                raise ValueError(
                    f"{scenario_label} successful parse test requires {input_field}"
                )
        if "format" in tests:
            if input_field not in scenario:
                raise ValueError(f"{scenario_label} format test requires {input_field}")
            if tests["format"] is True and wire_field not in scenario:
                raise ValueError(
                    f"{scenario_label} successful format test requires {wire_field}"
                )
        if "roundtrip" in tests and input_field not in scenario:
            raise ValueError(f"{scenario_label} roundtrip test requires {input_field}")


def load_flow_cases(path: Path = FLOW_CASES_PATH) -> list[dict[str, Any]]:
    document = load_json(path)
    validate_value(document, "flow-cases.schema.json", str(path))
    cases = document["cases"]
    seen_paths: set[str] = set()
    for flow_case in cases:
        case_path = flow_case["path"]
        if case_path in seen_paths:
            raise ValueError(f"{path} contains duplicate flow case path: {case_path}")
        seen_paths.add(case_path)
    return cases


def load_flow_results(path: Path = FLOW_RESULTS_PATH) -> list[dict[str, Any]]:
    document = load_json(path)
    validate_value(document, "flow-results.schema.json", str(path))
    return document["results"]


def write_flow_results(results: list[dict[str, Any]], path: Path = FLOW_RESULTS_PATH) -> None:
    document = {"results": results}
    validate_value(document, "flow-results.schema.json", str(path))
    path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")


def _schema_store() -> dict[str, Any]:
    store: dict[str, Any] = {}
    for path in SCHEMAS_DIR.glob("*.schema.json"):
        schema = load_json(path)
        store[path.name] = schema
        schema_id = schema.get("$id")
        if isinstance(schema_id, str):
            store[schema_id] = schema
    return store


SCHEMA_STORE = _schema_store()


def validate_value(value: Any, schema: dict[str, Any] | str, label: str) -> None:
    schema_obj = SCHEMA_STORE[schema] if isinstance(schema, str) else schema
    resolver = RefResolver.from_schema(schema_obj, store=SCHEMA_STORE)
    validator = Draft202012Validator(
        schema_obj,
        resolver=resolver,
        format_checker=FormatChecker(),
    )
    errors = sorted(validator.iter_errors(value), key=lambda error: list(error.path))
    if errors:
        error = errors[0]
        path = ".".join(str(part) for part in error.path)
        suffix = f" at {path}" if path else ""
        raise ValueError(f"{label} failed schema validation{suffix}: {error.message}")


def load_operations() -> dict[str, Any]:
    operations = load_json(OPERATIONS_PATH)
    validate_value(operations, "operation-registry.schema.json", "operations.json")
    return operations["operations"]


OPERATIONS = load_operations()


@dataclass
class AdapterConfig:
    name: str
    command: list[str]
    capabilities: list[str]
    build_command: list[str] | None = None
    serve_command: list[str] | None = None
    cwd: Path | None = None
    env: dict[str, str] | None = None
    manifest_path: Path | None = None


def discover_adapters() -> dict[str, AdapterConfig]:
    adapters: dict[str, AdapterConfig] = {}
    for manifest_path in sorted(ADAPTERS_DIR.glob("*/adapter.json")):
        manifest = load_json(manifest_path)
        validate_value(manifest, "adapter-manifest.schema.json", str(manifest_path))
        manifest_dir = manifest_path.parent
        cwd = manifest_dir / manifest.get("cwd", ".")
        adapter = AdapterConfig(
            name=manifest["name"],
            command=manifest["command"],
            build_command=manifest.get("build"),
            serve_command=manifest.get("serve"),
            cwd=cwd.resolve(),
            env=manifest.get("env"),
            capabilities=manifest["capabilities"],
            manifest_path=manifest_path,
        )
        adapters[adapter.name] = adapter
    return adapters


def build_timeout() -> float:
    value = os.environ.get(BUILD_TIMEOUT_ENV, "").strip()
    if not value:
        return DEFAULT_BUILD_TIMEOUT
    try:
        timeout = float(value)
    except ValueError:
        raise ValueError(f"{BUILD_TIMEOUT_ENV} must be a number of seconds, got {value!r}") from None
    if timeout <= 0:
        raise ValueError(f"{BUILD_TIMEOUT_ENV} must be positive, got {value!r}")
    return timeout


def build_adapter(adapter: AdapterConfig) -> str | None:
    if adapter.build_command is None:
        return None
    try:
        env = os.environ.copy()
        if adapter.env:
            env.update(adapter.env)
        result = subprocess.run(
            adapter.build_command,
            capture_output=True,
            text=True,
            timeout=build_timeout(),
            cwd=adapter.cwd,
            env=env,
        )
        if result.returncode == 0:
            return None
        return result.stderr.strip() or result.stdout.strip() or f"Build failed with exit code {result.returncode}"
    except Exception as exc:
        return str(exc)


def request_input_for_command(command: str, input_data: str) -> tuple[str, Any]:
    op = COMMAND_TO_OPERATION[command]
    if op in {"challenge.parse", "credential.parse", "receipt.parse"}:
        return op, {"header": input_data}
    if op in {
        "challenge.format",
        "credential.format",
        "receipt.format",
        "challenge.id",
        "stripe.external_id_binding",
        "tempo.proof.typed_data",
    }:
        return op, json.loads(input_data)
    if op in {"base64url.encode", "base64url.decode"}:
        return op, {"text": input_data}
    raise ValueError(f"Unsupported command: {command}")


def legacy_response_for_operation(op: str, response: dict[str, Any]) -> dict[str, Any]:
    if response.get("ok") is False:
        error = response.get("error") or {}
        return {
            "success": False,
            "error": error.get("message", ""),
            "error_type": error.get("type", "unknown_error"),
        }

    value = response.get("value")
    result = value
    if op in {"challenge.format", "credential.format", "receipt.format"} and isinstance(value, dict):
        result = value.get("header")
    elif op in {"base64url.encode", "base64url.decode"} and isinstance(value, dict):
        result = value.get("text")
    elif op == "challenge.id" and isinstance(value, dict):
        result = value.get("id")

    return {"success": True, "result": result}


class AdapterClient:
    def __init__(self, adapter: AdapterConfig, env: dict[str, str] | None = None):
        """env: extra environment variables for every adapter process, over the manifest's."""
        self.adapter = adapter
        self.env = dict(env or {})

    def call(
        self,
        op: str,
        input_value: Any,
        context: dict[str, Any] | None = None,
        timeout: float = 30,
        validate_input: bool = True,
    ) -> dict[str, Any]:
        if op not in self.adapter.capabilities:
            return {
                "ok": False,
                "error": {
                    "type": "unsupported_operation",
                    "message": f"{self.adapter.name} does not declare {op}",
                },
            }

        request: dict[str, Any] = {"schema": 1, "op": op, "input": input_value}
        if context:
            request["context"] = context
        request_schema = (
            "adapter-request.schema.json"
            if validate_input
            else "adapter-request-envelope.schema.json"
        )
        validate_value(request, request_schema, f"{self.adapter.name} request")

        stdout = self._exchange(request, timeout)
        if isinstance(stdout, dict):
            return stdout
        try:
            response = json.loads(stdout.strip())
        except json.JSONDecodeError as exc:
            return {
                "ok": False,
                "error": {
                    "type": "unknown_error",
                    "message": f"Invalid JSON output: {exc}",
                },
            }

        validate_value(response, "adapter-response.schema.json", f"{self.adapter.name} response")
        if response.get("ok") is True:
            success_ref = OPERATIONS[op]["successRef"]
            validate_value(response["value"], {"$ref": success_ref}, f"{self.adapter.name} {op} value")
        elif response.get("error", {}).get("type") not in OPERATIONS[op]["errorTypes"]:
            error_type = response.get("error", {}).get("type")
            message = response.get("error", {}).get("message", "")
            return {
                "ok": False,
                "error": {
                    "type": "unknown_error",
                    "message": f"{self.adapter.name} {op} returned undeclared error type {error_type}: {message}",
                },
            }
        return response

    def start(
        self,
        op: str,
        input_value: Any,
        context: dict[str, Any] | None = None,
        timeout: float = 60,
        stdout: IO[bytes] | None = None,
        stderr: IO[bytes] | None = None,
    ) -> tuple[dict[str, Any], subprocess.Popen[bytes] | None]:
        """Start a long-running operation such as http.server.

        The adapter writes one response line and keeps running until it is
        terminated. Returns the validated response and, when it is ok, the
        running process; stop it with stop_adapter_process(). The process
        writes stdout and stderr to the given binary files, or to anonymous
        temporary files, never to pipes, so nothing it or a child leaves
        running can block the runner; read them with read_output() after
        stopping it.
        """
        if op not in self.adapter.capabilities:
            return {
                "ok": False,
                "error": {
                    "type": "unsupported_operation",
                    "message": f"{self.adapter.name} does not declare {op}",
                },
            }, None

        request: dict[str, Any] = {"schema": 1, "op": op, "input": input_value}
        if context:
            request["context"] = context
        validate_value(request, "adapter-request.schema.json", f"{self.adapter.name} request")

        with contextlib.ExitStack() as stack:
            # The child keeps its own descriptors of the (already unlinked) files.
            stdout = stdout if stdout is not None else stack.enter_context(tempfile.TemporaryFile())
            stderr = stderr if stderr is not None else stack.enter_context(tempfile.TemporaryFile())
            process = subprocess.Popen(
                self.adapter.command,
                stdin=subprocess.PIPE,
                stdout=stdout,
                stderr=stderr,
                cwd=self.adapter.cwd,
                env=self._env(),
                start_new_session=True,
            )
            assert process.stdin is not None
            process.stdin.write(json.dumps(request).encode("utf-8"))
            process.stdin.close()

            line = _first_line(stdout, process, timeout)
            if not line.strip():
                stop_adapter_process(process)
                message = read_output(stderr).strip() or f"{self.adapter.name} {op} wrote no response"
                return {"ok": False, "error": {"type": "unknown_error", "message": message}}, None
            try:
                response = json.loads(line)
                validate_value(response, "adapter-response.schema.json", f"{self.adapter.name} response")
                if response.get("ok") is True:
                    success_ref = OPERATIONS[op]["successRef"]
                    validate_value(response["value"], {"$ref": success_ref}, f"{self.adapter.name} {op} value")
            except Exception as exc:
                stop_adapter_process(process)
                return {"ok": False, "error": {"type": "unknown_error", "message": str(exc)}}, None
        if response.get("ok") is not True:
            stop_adapter_process(process)
            return response, None
        return response, process

    def _env(self) -> dict[str, str]:
        env = os.environ.copy()
        if self.adapter.env:
            env.update(self.adapter.env)
        env.update(self.env)
        # Python adapters write each line as they print it, so a killed process loses none.
        env["PYTHONUNBUFFERED"] = "1"
        return env

    def _exchange(self, request: dict[str, Any], timeout: float) -> str | dict[str, Any]:
        """Run the adapter on one request: its stdout, or an error response."""
        try:
            result = subprocess.run(
                self.adapter.command,
                input=json.dumps(request),
                capture_output=True,
                text=True,
                timeout=timeout,
                cwd=self.adapter.cwd,
                env=self._env(),
            )
        except subprocess.TimeoutExpired:
            return {"ok": False, "error": {"type": "unknown_error", "message": "Timeout"}}
        except Exception as exc:
            return {"ok": False, "error": {"type": "unknown_error", "message": str(exc)}}

        if result.returncode != 0:
            message = result.stderr.strip() or result.stdout.strip() or f"Command failed with exit code {result.returncode}"
            return {"ok": False, "error": {"type": "unknown_error", "message": message}}
        return result.stdout

    def run_legacy_command(
        self,
        command: str,
        input_data: str,
        timeout: float = 30,
        validate_input: bool = True,
    ) -> dict[str, Any]:
        op, input_value = request_input_for_command(command, input_data)
        response = self.call(
            op,
            input_value,
            timeout=timeout,
            validate_input=validate_input,
        )
        return legacy_response_for_operation(op, response)


def _kill_process_group(process: subprocess.Popen[Any], timeout: float) -> None:
    """SIGTERM a session leader's process group, then SIGKILL what is left.

    Adapters may run their work in a child, such as uv run's Python, that
    would outlive a signal sent to the leader alone.
    """
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    try:
        process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        pass
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    process.wait()


def _first_line(file: IO[bytes], process: subprocess.Popen[bytes], timeout: float) -> str:
    """The first line a process writes to file, waiting until it ends the line, exits or times out."""
    deadline = time.monotonic() + timeout
    while True:
        exited = process.poll() is not None
        data = os.pread(file.fileno(), 1 << 20, 0)
        end = data.find(b"\n")
        if end >= 0 or exited or time.monotonic() >= deadline:
            return (data if end < 0 else data[: end + 1]).decode("utf-8", errors="replace")
        time.sleep(0.02)


def read_output(file: IO[bytes]) -> str:
    """Everything written to a file an adapter process wrote to, decoded with replacement characters."""
    chunks = []
    offset = 0
    while chunk := os.pread(file.fileno(), 1 << 20, offset):
        chunks.append(chunk)
        offset += len(chunk)
    return b"".join(chunks).decode("utf-8", errors="replace")


def stop_adapter_process(process: subprocess.Popen[Any], timeout: float = 5) -> None:
    """Terminate a process started by AdapterClient.start, with its process group.

    Waits at most timeout for it to exit after SIGTERM, then SIGKILLs the group;
    its output goes to files, so stopping never waits on a reader.
    """
    _kill_process_group(process, timeout)


class AdapterSession(AdapterClient):
    """An adapter client that keeps one adapter process alive across calls.

    Adapters whose manifest declares `serve` read one JSON request per line
    and answer each with one JSON response line. Others start a process per
    call, as AdapterClient does. A crashed or timed-out process is restarted
    on the next call. Use as a context manager, or call close().
    """

    def __init__(self, adapter: AdapterConfig):
        super().__init__(adapter)
        self._process: subprocess.Popen[str] | None = None
        self._lines: queue.Queue[str | None] = queue.Queue()
        self._reader: threading.Thread | None = None

    def __enter__(self) -> AdapterSession:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def close(self) -> None:
        self._stop(graceful=True)

    def _start(self) -> subprocess.Popen[str]:
        assert self.adapter.serve_command is not None
        process = subprocess.Popen(
            self.adapter.serve_command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            cwd=self.adapter.cwd,
            env=self._env(),
            # Its own process group, so _stop also reaches a child such as uv run's Python.
            start_new_session=True,
        )
        lines: queue.Queue[str | None] = queue.Queue()

        def read() -> None:
            assert process.stdout is not None
            try:
                for line in process.stdout:
                    lines.put(line)
            except (OSError, ValueError):
                pass
            lines.put(None)

        reader = threading.Thread(target=read, daemon=True)
        reader.start()
        self._process, self._lines, self._reader = process, lines, reader
        return process

    def _exchange(self, request: dict[str, Any], timeout: float) -> str | dict[str, Any]:
        if self.adapter.serve_command is None:
            return super()._exchange(request, timeout)
        process = self._process if self._process and self._process.poll() is None else self._start()
        try:
            assert process.stdin is not None
            process.stdin.write(json.dumps(request) + "\n")
            process.stdin.flush()
            line = self._lines.get(timeout=timeout)
        except queue.Empty:
            self._stop(graceful=False)
            return {"ok": False, "error": {"type": "unknown_error", "message": "Timeout"}}
        except (BrokenPipeError, OSError) as exc:
            self._stop(graceful=False)
            return {"ok": False, "error": {"type": "unknown_error", "message": f"Adapter process failed: {exc}"}}
        if line is None:
            code = process.wait()
            self._stop(graceful=False)
            return {"ok": False, "error": {"type": "unknown_error", "message": f"Adapter process exited with code {code}"}}
        return line

    def _stop(self, *, graceful: bool) -> None:
        """Stop the serve process and every process in its group, and close its pipes.

        graceful closes stdin first and gives the adapter 5 s to exit on its own.
        """
        process, self._process = self._process, None
        reader, self._reader = self._reader, None
        if process is None:
            return
        if process.stdin is not None:
            try:
                process.stdin.close()
            except OSError:
                pass
        if graceful:
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                pass
        _kill_process_group(process, timeout=1 if not graceful else 5)
        # The group is gone, so the reader sees EOF; let it finish before closing.
        if reader is not None:
            reader.join(timeout=1)
        if process.stdout is not None:
            process.stdout.close()
