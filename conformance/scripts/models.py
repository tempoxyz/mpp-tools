"""Typed models of the conformance fixture files and the adapter envelopes.

The JSON schemas in conformance/schemas stay the contract with adapters in
other languages, and loaders validate every document against them first. These
models give the validated documents Python types: they mirror each schema's
fields, types, enums and required/optional split, while value constraints
(patterns, lengths, ranges) and cross-field rules stay with the schemas.

Models are immutable, strict (no bool/int or str/number coercion) and reject
unknown fields. Attributes are snake_case; aliases keep the files' JSON keys,
and dumps use them. An optional field is None when absent; for fields the
schema also allows to be null, tell the two apart with model_fields_set.
Payloads the harness passes through to adapters or compares as a whole are
JsonValue or JsonObject: plain dicts that keep their key order, unlike a model
dump, which orders keys by field.
"""

from collections.abc import Callable, Mapping, Sequence
from typing import Annotated, Literal, NotRequired, TypedDict

from pydantic import AliasGenerator, BaseModel, BeforeValidator, ConfigDict, Field, JsonValue
from pydantic.alias_generators import to_camel

JsonObject = dict[str, JsonValue]
"""A JSON object whose members the harness does not interpret."""

type JsonInput = Mapping[str, JsonInput] | Sequence[JsonInput] | str | int | float | bool | None
"""A JSON value a caller builds; its read-only containers also take dicts and lists of narrower values."""

AdapterName = Literal["go", "java", "python", "ruby", "rust", "typescript"]
"""protocol.schema.json#/$defs/AdapterName: a directory under adapters/ with a manifest."""

Operation = Literal[
    "evm.charge.authorization",
    "discovery.pricing",
    "evm.charge.verification",
    "discovery.operations",
    "challenge.parse",
    "challenge.format",
    "credential.parse",
    "credential.format",
    "mcp.payment.sequence",
    "mcp.payment.race",
    "mcp.credential.format",
    "mcp.payment.choice",
    "receipt.parse",
    "receipt.format",
    "base64url.encode",
    "base64url.decode",
    "challenge.id",
    "server.verify",
    "tempo.fee_payer.cosign",
    "tempo.charge.validate_transaction",
    "tempo.subscription.activation",
    "tempo.session.need_voucher",
    "tempo.subscription.terms",
    "tempo.receipt.verify",
    "tempo.session.access_node",
    "tempo.session.settle_node",
    "tempo.session.top_up_node",
    "tempo.session.lifecycle_node",
    "tempo.session.open_node",
    "tempo.session.sequence",
    "tempo.receipt.verify_sequence",
    "tempo.proof.typed_data",
    "tempo.proof.verify",
    "http.payment_redirect",
    "http.payment_request",
    "http.server",
    "tempo.subscription.reuse",
    "tempo.subscription.renew_sequence",
    "stripe.external_id_binding",
    "stripe.charge.authorize",
    "stripe.charge.verify",
    "tempo.session.voucher_digest",
    "tempo.session.channel_id",
    "tempo.charge.credential",
    "tempo.charge.sponsored_node",
    "tempo.charge.credential_node",
    "tempo.charge.race_node",
    "tempo.charge.server_node",
    "tempo.charge.http_node",
]
"""protocol.schema.json#/$defs/Operation: an operation adapters implement."""

ErrorType = Literal[
    "parse_error",
    "format_error",
    "encoding_error",
    "generation_error",
    "verification_error",
    "http_error",
    "unsupported_operation",
    "unknown_error",
]
"""protocol.schema.json#/$defs/ErrorType: the error class of a failed adapter response."""

OperationCategory = Literal["vector", "flow", "server"]
"""Which runner exercises an operation."""

Comparison = Literal["exact", "semantic", "http"]
"""How a runner compares an operation's results."""

HttpMethod = Literal["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]
"""An HTTP method a flow case may send."""

HttpPaymentMode = Literal["payment", "plain", "invalid_payload", "mismatched_request", "invalid_challenge_id"]
"""protocol.schema.json#/$defs/HttpPaymentMode: how http.payment_request builds its request."""

TestKind = Literal["parse", "format", "roundtrip", "generate"]
"""A test a vector scenario selects under tests."""

PairStepKind = Literal["pay", "request", "restart"]
"""What a pair scenario step does: pay through the client adapter, send one request, or restart the server."""

PairTransport = Literal["loopback", "http", "https"]
"""How pair scenario steps reach the server."""

PairCounter = Literal["handled", "settled", "credentials", "challenged"]
"""A server counter a pair scenario records per step."""

ExposedSecret = Literal["credential", "secretKey"]
"""A secret a pair snapshot records a response as exposing."""

CredentialHeader = Literal["Authorization", "Payment-Authorization"]
"""The request header a pair step sends a built credential in."""


def _exactly(kind: type) -> Callable[[object], object]:
    """A before-validator rejecting values of any other type.

    Literal[True] accepts 1 and Literal[1] accepts True even in strict mode,
    since they compare equal; the schemas' consts do not.
    """

    def check(value: object) -> object:
        if type(value) is not kind:
            raise ValueError(f"expected a {kind.__name__}")
        return value

    return check


SchemaVersion = Annotated[Literal[1], BeforeValidator(_exactly(int))]
"""The const schema: 1 of the registry and manifests."""

TrueConst = Annotated[Literal[True], BeforeValidator(_exactly(bool))]
"""The JSON const true."""

FalseConst = Annotated[Literal[False], BeforeValidator(_exactly(bool))]
"""The JSON const false."""


class Model(BaseModel):
    """Base of the fixture models: immutable, strict and closed, like the schemas' objects."""

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        serialize_by_alias=True,
        strict=True,
        validate_by_alias=True,
        validate_by_name=True,
    )


class CamelModel(Model):
    """A fixture model whose JSON keys are the camelCase forms of its attributes."""

    model_config = ConfigDict(alias_generator=AliasGenerator(validation_alias=to_camel, serialization_alias=to_camel))


class OperationSpec(CamelModel):
    """One operation of operations.json: its runner, schemas, declared errors and comparison."""

    category: OperationCategory
    input_ref: str
    success_ref: str
    error_types: list[ErrorType]
    comparison: Comparison
    description: str


class OperationRegistry(Model):
    """operations.json (operation-registry.schema.json)."""

    schema_path: str | None = Field(default=None, alias="$schema")
    schema_version: SchemaVersion = Field(alias="schema")
    operations: dict[str, OperationSpec]


class AdapterManifest(Model):
    """adapters/<name>/adapter.json (adapter-manifest.schema.json)."""

    schema_path: str | None = Field(default=None, alias="$schema")
    schema_version: SchemaVersion = Field(alias="schema")
    name: str
    language: str
    command: list[str]
    serve: list[str] | None = None
    build: list[str] | None = None
    cwd: str | None = None
    """The adapter's directory relative to the manifest; "." when absent."""
    env: dict[str, str] | None = None
    profile: list[str] | None = None
    capabilities: list[Operation]


class ExpectedError(Model):
    """A vector test's expected failure: the adapter reports error_type."""

    success: FalseConst
    error_type: ErrorType


type TestExpectation = TrueConst | ExpectedError
"""A parse or generate test: true expects success."""

type FormatExpectation = TrueConst | Literal["exact"] | ExpectedError
"""A format test: true compares semantically, "exact" compares the wire byte for byte."""


class VectorTests(Model):
    """The tests a parse/format or generate vector scenario selects."""

    parse: TestExpectation | None = None
    format: FormatExpectation | None = None
    roundtrip: TrueConst | None = None
    generate: TestExpectation | None = None


class ExpandedWire(Model):
    """A long wire value spelled as prefix + repeat * count + suffix."""

    prefix: str
    repeat: str
    count: int
    suffix: str | None = None


class VectorCommands(Model):
    """What a vector file runs: parse/format commands, a generate command, or one operation."""

    parse: str | None = None
    format: str | None = None
    generate: str | None = None
    operation: Operation | None = None


class VectorScenario(Model):
    """One scenario of a vector file.

    object, input and expected hold any JSON value, null included: check
    model_fields_set to tell an absent one from null.
    """

    name: str
    description: str
    tags: list[str]
    adapters: list[AdapterName] | None = None
    sdk_versions: dict[AdapterName, str] | None = Field(default=None, alias="sdkVersions")
    max_duration_ms: int | None = Field(default=None, alias="maxDurationMs")
    max_duration_ms_by_adapter: dict[AdapterName, int] | None = Field(default=None, alias="maxDurationMsByAdapter")
    tests: VectorTests | None = None
    wire: str | ExpandedWire | None = None
    object: JsonValue = None
    decoded: str | None = None
    encoded: str | None = None
    input: JsonValue = None
    expected: JsonValue = None
    requirements: list[str] | None = None


class VectorFile(Model):
    """vectors/<name>.json (vector.schema.json)."""

    version: str
    description: str
    spec_ref: str
    commands: VectorCommands
    scenarios: list[VectorScenario]


class FlowProblemDetails(Model):
    """The problem details a flow case expects in an error response."""

    type: str
    title: str
    status: int


class ReceiptFixture(Model):
    """The receipt the compliance server returns for a flow case."""

    status: Literal["success", "failed"]
    reference: str


class HttpResponse(Model):
    """The http.payment_request result (protocol.schema.json#/$defs/HttpResponse)."""

    status: int
    headers: dict[str, str]
    body: str


class FlowCase(Model):
    """One case of flows/flows.json.

    source may be null: check model_fields_set to tell an absent one from null.
    """

    name: str
    path: str
    requirements: list[str] | None = None
    request: JsonObject | None = None
    payload: JsonObject | None = None
    receipt: ReceiptFixture | None = None
    expect_problem_details: FlowProblemDetails | None = None
    http_method: HttpMethod | None = None
    force_status: int | None = None
    redirect_to_port_offset: int | None = None
    expected_signature: str | None = None
    body: str | None = None
    headers: dict[str, str] | None = None
    source: JsonObject | str | None = None
    retry_body: str | None = None
    initial_query: str | None = None
    retry_query: str | None = None
    accept_payment: str | None = None
    idempotency_key: str | None = None
    expect_retry_after: str | None = None
    expect_error_type: str | None = None
    expect_error_message_contains: str | None = None
    expect_response_name: str | None = None
    challenge_path: str | None = None
    redirect_to: str | None = None
    mode: HttpPaymentMode | None = None
    bind_request_resource: bool | None = None
    check_cache_headers: bool | None = None
    check_expires: bool | None = None
    client_flow: bool | None = None
    server_probe: bool | None = None
    expect_rejection: bool | None = None
    concurrent_replay: bool | None = None
    digest_binding: bool | None = None
    discovery: bool | None = None
    expect_no_authorization: bool | None = None
    expect_payment_receipt: bool | None = None
    fail_verification: bool | None = None
    invalid_challenge_id: bool | None = None
    invalid_www_authenticate: bool | None = None
    json_rpc: bool | None = None
    mismatch_request: bool | None = None
    no_payment: bool | None = None
    omit_challenge_expires: bool | None = None
    omit_receipt: bool | None = None
    reject_authorization: bool | None = None
    server_only: bool | None = None
    skip_authorization: bool | None = None
    verify_body_preserved: bool | None = None


class FlowCaseFile(Model):
    """flows/flows.json (flow-cases.schema.json)."""

    version: str
    cases: list[FlowCase]


class FlowOutcome(Model):
    """How a flow case ended for one adapter."""

    ok: bool
    status: int
    error_type: str | None = None
    content_type: str | None = None
    skipped: bool | None = None
    requires: str | None = None


class FlowResultProblemDetails(Model):
    """The problem details a flow case's error response carried."""

    type: str
    title: str
    status: int
    detail: str | None = None


class FlowResult(Model):
    """One result of flows/golden-results.json.

    receipt, problem_details and accept_payment_observed may be null: check
    model_fields_set to tell an absent one from null. challenge, credential and
    receipt stay plain objects, so their key order survives.
    """

    name: str
    outcome: FlowOutcome
    challenge: JsonObject | None = None
    credential: JsonObject | None = None
    receipt: JsonObject | None = None
    problem_details: FlowResultProblemDetails | None = None
    concurrent_statuses: list[int] | None = None
    accept_payment_observed: str | None = None
    authorization_observed: bool | None = None
    body_preserved: bool | None = None
    discovery_valid: bool | None = None
    idempotency_key_observed: str | None = None
    initial_cache_control: str | None = None
    json_rpc_receipt: bool | None = None
    ok: bool | None = None
    payment_receipt_observed: bool | None = None
    receipt_on_error: bool | None = None
    response_name: str | None = None
    retry_after: str | None = None
    retry_cache_control: str | None = None
    side_effect_count: int | None = None


class FlowResultFile(Model):
    """flows/golden-results.json (flow-results.schema.json)."""

    results: list[FlowResult]


class PairServer(CamelModel):
    """The server adapter's configuration in a pair scenario; routes go to http.server as they are."""

    realm: str
    requires_auth: bool | None = None
    counters: bool | list[PairCounter] | None = None
    routes: list[JsonObject]


class HttpsOnly(CamelModel):
    """The sides of a pair whose SDK runs in HTTPS-only mode."""

    client: bool | None = None
    server: bool | None = None


class StepCredential(CamelModel):
    """A credential a request step builds for a challenge an earlier step received."""

    from_: str = Field(alias="from")
    offer: str | None = None
    mutate: JsonObject | None = None
    rebind: bool | None = None
    race: bool | None = None
    header: CredentialHeader | None = None


class PairStep(CamelModel):
    """One step of a pair scenario; policy goes to http.payment_request as it is."""

    name: str
    kind: PairStepKind
    path: str | None = None
    headers: dict[str, str] | None = None
    method: Literal["GET", "POST"] | None = None
    body: str | None = None
    signature: str | None = None
    policy: JsonObject | None = None
    authorization: str | None = None
    replay: str | None = None
    credential: StepCredential | None = None


class PairExpectedFailure(CamelModel):
    """A known difference of a client/server pair ("*" matches any adapter) on some steps."""

    client: AdapterName | Literal["*"]
    server: AdapterName | Literal["*"]
    steps: list[str]
    fields: list[str] | None = None
    sdk_versions: dict[AdapterName, str] | None = None
    reason: str


class RequirementClaim(CamelModel):
    """Requirement IDs that the snapshots of some steps decide."""

    ids: list[str]
    steps: list[str]
    fields: list[str] | None = None


class RequirementClaims(CamelModel):
    """A pair scenario's requirement claims, by the side whose SDK decides them."""

    client: list[RequirementClaim] | None = None
    server: list[RequirementClaim] | None = None


class PairScenario(CamelModel):
    """One scenario of pairs/scenarios.json."""

    name: str
    description: str
    server: PairServer
    transport: PairTransport | None = None
    https_only: HttpsOnly | None = None
    steps: list[PairStep]
    expected_failures: list[PairExpectedFailure] | None = None
    requirements: RequirementClaims | None = None


class PairScenarioFile(CamelModel):
    """pairs/scenarios.json (pair-scenarios.schema.json)."""

    schema_path: str | None = Field(default=None, alias="$schema")
    scenarios: list[PairScenario]


class PairSnapshotStep(CamelModel):
    """The normalized wire snapshot of one pair scenario step.

    body holds any JSON value, null included: check model_fields_set to tell
    an absent one from null.
    """

    name: str
    status: int | None = None
    error: str | None = None
    challenges: list[JsonObject] | None = None
    receipt: JsonObject | None = None
    cache_control: str | None = None
    content_type: str | None = None
    body: JsonValue = None
    handled: int | None = None
    settled: int | None = None
    credentials: int | None = None
    challenged: int | None = None
    exposed: list[ExposedSecret] | None = None


class PairSnapshotFile(CamelModel):
    """pairs/snapshots.json (pair-snapshots.schema.json): each scenario's step snapshots."""

    schema_path: str | None = Field(default=None, alias="$schema")
    scenarios: dict[str, list[PairSnapshotStep]]


class ServerVerificationCase(Model):
    """One server.verify case; input and expected are the operation's request and result as they are."""

    name: str
    description: str
    input: JsonObject
    expected: JsonObject
    requirements: list[str] | None = None
    sdk_versions: dict[AdapterName, str] | None = Field(default=None, alias="sdkVersions")


class ServerVerificationFile(Model):
    """server-verification/<name>.json (server-verification-cases.schema.json)."""

    cases: list[ServerVerificationCase]


class Exclusion(Model):
    """A requirement the suite does not test, with the one-line reason."""

    id: str
    reason: str


class RequirementsExclusions(Model):
    """requirements-exclusions.json, which has no schema: gap_report.load_exclusions checks it."""

    description: str | None = None
    exclusions: list[Exclusion]


class AdapterContext(TypedDict, total=False):
    """The optional context of an adapter request."""

    caseName: str
    vectorName: str
    timeoutMs: int


class AdapterRequest(TypedDict):
    """One request to an adapter (adapter-request-envelope.schema.json)."""

    schema: Literal[1]
    op: Operation
    input: JsonInput
    context: NotRequired[AdapterContext]


class AdapterError(TypedDict):
    """The error of a failed adapter response."""

    type: ErrorType
    message: str


class Effects(TypedDict):
    """Side effects an adapter observed in its SDK (adapter-response.schema.json)."""

    credentials: NotRequired[int]


class AdapterSuccess(TypedDict):
    """A successful adapter response; value matches the operation's successRef, always an object."""

    ok: Literal[True]
    value: JsonObject
    credentialCalls: NotRequired[int]
    effects: NotRequired[Effects]


class AdapterFailure(TypedDict):
    """A failed adapter response."""

    ok: Literal[False]
    error: AdapterError
    credentialCalls: NotRequired[int]
    effects: NotRequired[Effects]


type AdapterResponse = AdapterSuccess | AdapterFailure
"""One adapter response (adapter-response.schema.json); narrow on response["ok"]."""
