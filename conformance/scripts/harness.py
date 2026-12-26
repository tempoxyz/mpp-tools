from __future__ import annotations

import contextlib
import json
import os
import queue
import selectors
import signal
import subprocess
import tempfile
import threading
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from jsonschema import Draft202012Validator, FormatChecker, RefResolver, ValidationError
from models import (
    AdapterContext,
    AdapterFailure,
    AdapterManifest,
    AdapterRequest,
    AdapterResponse,
    FlowCaseFile,
    FlowResultFile,
    JsonInput,
    JsonObject,
    Operation,
    OperationRegistry,
    VectorFile,
)
from pydantic import BaseModel, JsonValue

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


def _reject_duplicate_keys(pairs: list[tuple[str, JsonValue]]) -> JsonObject:
    # json.load keeps the last of two equal keys, so a second sdkVersions in a
    # scenario would silently replace the first. Fail instead.
    document: JsonObject = {}
    for key, value in pairs:
        if key in document:
            raise ValueError(f"duplicate JSON key: {key!r}")
        document[key] = value
    return document


def load_json(path: Path) -> Any:
    with path.open("r", encoding="utf-8") as handle:
        try:
            return json.load(handle, object_pairs_hook=_reject_duplicate_keys)
        except ValueError as exc:
            if isinstance(exc, json.JSONDecodeError):
                raise
            raise ValueError(f"{path}: {exc}") from exc


def load_model[M: BaseModel](path: Path, schema: str, model: type[M]) -> M:
    """Load a JSON file, validate it against schema (a file name in schemas/), and parse it into model."""
    document = load_json(path)
    validate_value(document, schema, str(path))
    return model.model_validate(document)


def load_vector_file(path: Path) -> VectorFile:
    """Load and validate a vector file, with the scenario rules the schema cannot express."""
    vector = load_json(path)
    validate_value(vector, "vector.schema.json", str(path))
    validate_vector_scenarios(vector, str(path))
    return VectorFile.model_validate(vector)


def validate_vector_scenarios(vector: dict[str, Any], label: str) -> None:
    commands = vector["commands"]
    parse_command = commands.get("parse")
    format_command = commands.get("format")
    generate_command = commands.get("generate")
    operation = commands.get("operation")
    is_base64url = bool(
        (parse_command and parse_command.startswith("base64url."))
        or (format_command and format_command.startswith("base64url."))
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
                raise ValueError(f"{scenario_label} successful parse test requires {input_field}")
        if "format" in tests:
            if input_field not in scenario:
                raise ValueError(f"{scenario_label} format test requires {input_field}")
            if tests["format"] is True and wire_field not in scenario:
                raise ValueError(f"{scenario_label} successful format test requires {wire_field}")
        if "roundtrip" in tests and input_field not in scenario:
            raise ValueError(f"{scenario_label} roundtrip test requires {input_field}")


def load_flow_case_file(path: Path = FLOW_CASES_PATH) -> FlowCaseFile:
    """Load and validate the flow cases, rejecting two cases with one path."""
    cases = load_model(path, "flow-cases.schema.json", FlowCaseFile)
    seen_paths: set[str] = set()
    for flow_case in cases.cases:
        if flow_case.path in seen_paths:
            raise ValueError(f"{path} contains duplicate flow case path: {flow_case.path}")
        seen_paths.add(flow_case.path)
    return cases


def load_flow_result_file(path: Path = FLOW_RESULTS_PATH) -> FlowResultFile:
    """Load and validate the golden flow results."""
    return load_model(path, "flow-results.schema.json", FlowResultFile)


def write_flow_results(results: Sequence[Mapping[str, object]], path: Path = FLOW_RESULTS_PATH) -> None:
    """Validate the flow results and write them as the golden file, keeping each result's key order."""
    document = {"results": results}
    validate_value(document, "flow-results.schema.json", str(path))
    path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")


# Schema documents stay untyped: tests and gap_report read them by arbitrary paths.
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


def schema_errors(value: object, schema: Mapping[str, JsonInput] | str) -> list[ValidationError]:
    """Every way value breaks schema (a schema, or a file name in schemas/), ordered by path."""
    schema_obj = SCHEMA_STORE[schema] if isinstance(schema, str) else schema
    resolver = RefResolver.from_schema(schema_obj, store=SCHEMA_STORE)
    validator = Draft202012Validator(
        schema_obj,
        resolver=resolver,
        format_checker=FormatChecker(),
    )
    return sorted(validator.iter_errors(value), key=lambda error: list(error.path))


def schema_error_message(error: ValidationError, label: str) -> str:
    """The message validate_value raises for error, naming the value label."""
    path = ".".join(str(part) for part in error.path)
    suffix = f" at {path}" if path else ""
    return f"{label} failed schema validation{suffix}: {error.message}"


def validate_value(value: object, schema: Mapping[str, JsonInput] | str, label: str) -> None:
    """Raise ValueError naming the first schema error in value, if it has any."""
    errors = schema_errors(value, schema)
    if errors:
        raise ValueError(schema_error_message(errors[0], label))


def load_operation_registry(path: Path = OPERATIONS_PATH) -> OperationRegistry:
    """Load and validate the operation registry."""
    document = load_json(path)
    validate_value(document, "operation-registry.schema.json", path.name)
    return OperationRegistry.model_validate(document)


OPERATION_REGISTRY = load_operation_registry()


def load_adapter_manifest(path: Path) -> AdapterManifest:
    """Load and validate one adapter manifest."""
    return load_model(path, "adapter-manifest.schema.json", AdapterManifest)


@dataclass(frozen=True, slots=True)
class AdapterConfig:
    """How to build and run one adapter, from its manifest."""

    name: str
    command: Sequence[str]
    capabilities: Sequence[Operation]
    build_command: Sequence[str] | None = None
    serve_command: Sequence[str] | None = None
    cwd: Path | None = None
    env: Mapping[str, str] | None = None
    manifest_path: Path | None = None


def discover_adapters() -> dict[str, AdapterConfig]:
    adapters: dict[str, AdapterConfig] = {}
    for manifest_path in sorted(ADAPTERS_DIR.glob("*/adapter.json")):
        manifest = load_adapter_manifest(manifest_path)
        manifest_dir = manifest_path.parent
        if manifest.name != manifest_dir.name:
            raise ValueError(f"{manifest_path}: expected adapter name {manifest_dir.name}, got {manifest.name}")
        cwd = manifest_dir / (manifest.cwd if manifest.cwd is not None else ".")
        adapter = AdapterConfig(
            name=manifest.name,
            command=manifest.command,
            build_command=manifest.build,
            serve_command=manifest.serve,
            cwd=cwd.resolve(),
            env=manifest.env,
            capabilities=manifest.capabilities,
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
    if adapter.build_command is None or adapter.name == os.environ.get("CONFORMANCE_PREBUILT"):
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


def vector_input(operation: str, value: JsonInput) -> JsonInput:
    """Wrap the compact wire or text field in the operation's input schema."""
    if operation.startswith("base64url."):
        return {"text": value}
    if operation.endswith(".parse"):
        return {"header": value}
    return value


class AdapterCaller(Protocol):
    """What a runner needs to send one operation to an adapter; AdapterClient implements it."""

    def call(
        self, op: str, input_value: JsonInput, *, context: AdapterContext | None = ..., timeout: float = ...
    ) -> AdapterResponse: ...


@dataclass(frozen=True, slots=True)
class PaymentStep:
    """One SDK request. Servers and assertions stay outside the client call."""

    name: str
    method: str = "GET"
    body: str | None = None
    headers: Mapping[str, str] | None = None
    payload: JsonInput = None
    source: JsonInput = None
    policy: JsonInput = None
    mode: str = "payment"

    def send(
        self, client: AdapterCaller, url: str, *, timeout: float, rpc_url: str | None = None, observe: bool = False
    ) -> AdapterResponse:
        request: dict[str, JsonInput] = {"url": url, "method": self.method, "body": self.body, "mode": self.mode}
        if self.policy is not None:
            request["policy"] = self.policy
        if rpc_url is not None:
            if self.mode not in ("push", "pull") or self.headers or self.payload is not None or self.source is not None:
                raise ValueError("node payments take a mode and no synthetic provider")
            request["rpcUrl"] = rpc_url
            return client.call("tempo.charge.http_node", request, timeout=timeout)
        payment: dict[str, JsonInput] = {"payload": self.payload}
        if self.source is not None:
            payment["source"] = self.source
        request.update(headers=dict(self.headers or {}), payment=payment)
        context: AdapterContext = {"caseName": self.name}
        if observe:
            request["observeCredentialCalls"] = True
            context["timeoutMs"] = 10000
        return client.call("http.payment_request", request, context=context, timeout=timeout)


class AdapterClient:
    def __init__(self, adapter: AdapterConfig, env: dict[str, str] | None = None):
        """env: extra environment variables for every adapter process, over the manifest's."""
        self.adapter = adapter
        self.env = dict(env or {})

    def call(
        self,
        op: str,
        input_value: JsonInput,
        context: AdapterContext | None = None,
        timeout: float = 30,
        validate_input: bool = True,
    ) -> AdapterResponse:
        operation = self._capability(op)
        if operation is None:
            return {
                "ok": False,
                "error": {
                    "type": "unsupported_operation",
                    "message": f"{self.adapter.name} does not declare {op}",
                },
            }

        request: AdapterRequest = {"schema": 1, "op": operation, "input": input_value}
        if context:
            request["context"] = context
        request_schema = "adapter-request.schema.json" if validate_input else "adapter-request-envelope.schema.json"
        validate_value(request, request_schema, f"{self.adapter.name} request")

        stdout = self._exchange(request, timeout)
        # _exchange returns stdout or an error response; ty cannot narrow a TypedDict by isinstance(dict).
        if not isinstance(stdout, str):
            return stdout
        try:
            response: AdapterResponse = json.loads(stdout.strip())
        except json.JSONDecodeError as exc:
            return {
                "ok": False,
                "error": {
                    "type": "unknown_error",
                    "message": f"Invalid JSON output: {exc}",
                },
            }

        validate_value(response, "adapter-response.schema.json", f"{self.adapter.name} response")
        spec = OPERATION_REGISTRY.operations[operation]
        # The schema made ok a boolean, so truthiness tells success from failure.
        if response["ok"]:
            validate_value(response["value"], {"$ref": spec.success_ref}, f"{self.adapter.name} {op} value")
        elif response["error"]["type"] not in spec.error_types:
            error_type = response["error"]["type"]
            message = response["error"]["message"]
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
        input_value: JsonInput,
        context: AdapterContext | None = None,
        timeout: float = 60,
    ) -> tuple[AdapterResponse, subprocess.Popen[str] | None]:
        """Start a long-running operation such as http.server.

        The adapter writes one response line and keeps running until it is
        terminated. Returns the validated response and, when it is ok, the
        running process; stop it with stop_adapter_process().
        """
        operation = self._capability(op)
        if operation is None:
            return {
                "ok": False,
                "error": {
                    "type": "unsupported_operation",
                    "message": f"{self.adapter.name} does not declare {op}",
                },
            }, None

        request: AdapterRequest = {"schema": 1, "op": operation, "input": input_value}
        if context:
            request["context"] = context
        validate_value(request, "adapter-request.schema.json", f"{self.adapter.name} request")

        # The child keeps its own descriptor of the (already unlinked) file.
        with tempfile.TemporaryFile(mode="w+") as stderr:
            process = subprocess.Popen(
                self.adapter.command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=stderr,
                text=True,
                cwd=self.adapter.cwd,
                env=self._env(),
                start_new_session=True,
            )
            assert process.stdin is not None and process.stdout is not None
            process.stdin.write(json.dumps(request))
            process.stdin.close()

            line = ""
            with selectors.DefaultSelector() as selector:
                selector.register(process.stdout, selectors.EVENT_READ)
                if selector.select(timeout=timeout):
                    line = process.stdout.readline()
            if not line.strip():
                stop_adapter_process(process)
                stderr.seek(0)
                message = stderr.read().strip() or f"{self.adapter.name} {op} wrote no response"
                return {"ok": False, "error": {"type": "unknown_error", "message": message}}, None
            try:
                response: AdapterResponse = json.loads(line)
                validate_value(response, "adapter-response.schema.json", f"{self.adapter.name} response")
                if response["ok"]:
                    success_ref = OPERATION_REGISTRY.operations[operation].success_ref
                    validate_value(response["value"], {"$ref": success_ref}, f"{self.adapter.name} {op} value")
            except Exception as exc:
                stop_adapter_process(process)
                return {"ok": False, "error": {"type": "unknown_error", "message": str(exc)}}, None
        if not response["ok"]:
            stop_adapter_process(process)
            return response, None
        return response, process

    def _capability(self, op: str) -> Operation | None:
        """The declared capability equal to op, typed as an operation, or None when the adapter lacks it."""
        return next((capability for capability in self.adapter.capabilities if capability == op), None)

    def _env(self) -> dict[str, str]:
        env = os.environ.copy()
        if self.adapter.env:
            env.update(self.adapter.env)
        env.update(self.env)
        return env

    def _exchange(self, request: AdapterRequest, timeout: float) -> str | AdapterFailure:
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
            message = (
                result.stderr.strip() or result.stdout.strip() or f"Command failed with exit code {result.returncode}"
            )
            return {"ok": False, "error": {"type": "unknown_error", "message": message}}
        return result.stdout


def _kill_process_group(process: subprocess.Popen[str], timeout: float) -> None:
    """SIGTERM a session leader's process group, then SIGKILL what is left.

    Adapters may run their work in a child, such as uv run's Python, that
    would outlive a signal sent to the leader alone.
    """
    with contextlib.suppress(ProcessLookupError):
        os.killpg(process.pid, signal.SIGTERM)
    with contextlib.suppress(subprocess.TimeoutExpired):
        process.wait(timeout=timeout)
    with contextlib.suppress(ProcessLookupError):
        os.killpg(process.pid, signal.SIGKILL)
    process.wait()


def stop_adapter_process(process: subprocess.Popen[str], timeout: float = 5) -> None:
    """Terminate a process started by AdapterClient.start, with its children."""
    _kill_process_group(process, timeout)
    if process.stdout is not None:
        process.stdout.close()


class AdapterSession(AdapterClient):
    """An adapter client that keeps one adapter process alive across calls.

    Adapters whose manifest declares `serve` read one JSON request per line
    and answer each with one JSON response line. Others start a process per
    call, as AdapterClient does. A crashed or timed-out process is restarted
    on the next call. Use as a context manager, or call close().
    """

    def __init__(self, adapter: AdapterConfig, *, quiet: bool = False):
        super().__init__(adapter)
        self._quiet = quiet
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
            stderr=subprocess.DEVNULL if self._quiet else None,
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

    def _exchange(self, request: AdapterRequest, timeout: float) -> str | AdapterFailure:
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
            return {
                "ok": False,
                "error": {"type": "unknown_error", "message": f"Adapter process exited with code {code}"},
            }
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
            with contextlib.suppress(OSError):
                process.stdin.close()
        if graceful:
            with contextlib.suppress(subprocess.TimeoutExpired):
                process.wait(timeout=5)
        _kill_process_group(process, timeout=1 if not graceful else 5)
        # The group is gone, so the reader sees EOF; let it finish before closing.
        if reader is not None:
            reader.join(timeout=1)
        if process.stdout is not None:
            process.stdout.close()
