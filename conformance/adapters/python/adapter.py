#!/usr/bin/env python3
"""Python conformance adapter using the pympp SDK."""

import re
import contextlib
import dataclasses
import io
import sys
import json
import base64
import subprocess
import asyncio
import threading
from importlib.metadata import version as _package_version
from urllib.parse import urlsplit

from mpp import (
    Challenge,
    ChallengeEcho,
    Credential,
    Receipt,
    generate_challenge_id,
    parse_www_authenticate,
    parse_authorization,
    format_www_authenticate,
    format_authorization,
    parse_payment_receipt,
    format_payment_receipt,
)

MINIMUM_SECRET_KEY_BYTES = 32


def _engine_api() -> bool:
    """pympp >= 0.16 replaced Client and intent verification with the Mpp engine."""
    major, minor = (int(part) for part in _package_version("pympp").split(".")[:2])
    return (major, minor) >= (0, 16)


ENGINE_API = _engine_api()


def base64url_encode(data: str) -> str:
    """Encode a string to base64url without padding."""
    encoded = base64.urlsafe_b64encode(data.encode("utf-8")).decode("ascii")
    return encoded.rstrip("=")


def base64url_decode(data: str) -> str:
    """Decode a base64url string (with or without padding).

    Invalid input must be rejected, not repaired: silently dropping
    out-of-alphabet characters would accept wire values every other
    adapter refuses.
    """
    import re

    stripped = data.rstrip("=")
    if re.search(r"[^A-Za-z0-9_-]", stripped):
        raise ValueError("invalid base64url character")
    padding = 4 - (len(stripped) % 4)
    if padding != 4:
        stripped += "=" * padding
    decoded = base64.urlsafe_b64decode(stripped)
    return decoded.decode("utf-8")


def generate_conformance_challenge_id(
    *,
    secret_key: str,
    realm: str,
    method: str,
    intent: str,
    request,
    expires: str | None = None,
    digest: str | None = None,
    header: str | None = None,
    opaque: str | None = None,
) -> str:
    """Compute a challenge ID with pympp's own ``generate_challenge_id``.

    Vectors carry ``opaque`` in its wire form (base64url JCS JSON); pympp binds
    the decoded map and re-canonicalizes it, exactly as its server does when it
    authenticates an echoed challenge.
    """
    # pympp accepts any secret length, while mppx refuses keys shorter than
    # 32 bytes (error_weak_secret_key); this guard is the adapter's, not the SDK's.
    if len(secret_key.encode("utf-8")) < MINIMUM_SECRET_KEY_BYTES:
        raise ValueError(f"secretKey must be at least {MINIMUM_SECRET_KEY_BYTES} bytes")

    opaque_map = None
    if opaque:
        opaque_map = json.loads(base64url_decode(opaque))
        if not isinstance(opaque_map, dict):
            raise ValueError("opaque must encode a JSON object")
    return generate_challenge_id(
        secret_key=secret_key,
        realm=realm,
        method=method,
        intent=intent,
        request=request or {},
        expires=expires,
        digest=digest,
        opaque=opaque_map,
        header=header,
    )


def tempo_proof_typed_data(
    *, account: str, chain_id: int, challenge_id: str, realm: str
):
    return {
        "domain": {
            "name": "MPP",
            "version": "3",
            "chainId": chain_id,
        },
        "types": {
            "Proof": [
                {"name": "account", "type": "address"},
                {"name": "challengeId", "type": "string"},
                {"name": "realm", "type": "string"},
            ],
        },
        "primaryType": "Proof",
        "message": {
            "account": account,
            "challengeId": challenge_id,
            "realm": realm,
        },
    }


def challenge_to_dict(challenge: Challenge) -> dict:
    """Convert a Challenge to a JSON-serializable dict."""
    result = {
        "id": challenge.id,
        "realm": challenge.realm,
        "method": challenge.method,
        "intent": challenge.intent,
        "request": challenge.request,
    }
    if challenge.expires is not None:
        result["expires"] = challenge.expires
    if challenge.description is not None:
        result["description"] = challenge.description
    if challenge.digest is not None:
        result["digest"] = challenge.digest
    opaque = getattr(challenge, "opaque", None)
    if isinstance(opaque, dict):
        # Keep the issuer's wire value instead of sorting the decoded map again.
        opaque = challenge.to_echo().opaque
    if opaque is not None:
        result["opaque"] = opaque
    header = getattr(challenge, "header", None)
    if header is not None:
        result["header"] = header
    return result


def credential_to_dict(credential: Credential) -> dict:
    """Convert a Credential to a JSON-serializable dict."""
    challenge = credential.challenge
    # Decode the base64url request string back to an object. Use the
    # hardened base64url_decode() here too: raw urlsafe_b64decode()
    # silently drops out-of-alphabet characters instead of rejecting
    # them, which would let a malformed embedded `request` field pass
    # through this adapter while every other adapter rejects it.
    request_decoded = json.loads(base64url_decode(challenge.request))

    challenge_dict = {
        "id": challenge.id,
        "realm": challenge.realm,
        "method": challenge.method,
        "intent": challenge.intent,
        "request": request_decoded,
    }
    if challenge.expires is not None:
        challenge_dict["expires"] = challenge.expires
    if challenge.digest is not None:
        challenge_dict["digest"] = challenge.digest
    opaque = getattr(challenge, "opaque", None)
    if opaque is not None:
        challenge_dict["opaque"] = opaque
    header = getattr(challenge, "header", None)
    if header is not None:
        challenge_dict["header"] = header

    result = {
        "challenge": challenge_dict,
        "payload": credential.payload,
    }
    if credential.source is not None:
        result["source"] = credential.source
    return result


# Top-level receipt keys with named Receipt fields; any other key is a
# method-defined extension the SDK keeps in Receipt.extensions.
RECEIPT_BASE_FIELDS = {
    "status",
    "timestamp",
    "reference",
    "method",
    "externalId",
    "subscriptionId",
    "extra",
}


def receipt_to_dict(receipt: Receipt) -> dict:
    """Convert a Receipt to a JSON-serializable dict."""
    result = {
        "status": receipt.status,
        "timestamp": receipt.timestamp.isoformat().replace("+00:00", "Z"),
        "reference": receipt.reference,
    }
    if receipt.method:
        result["method"] = receipt.method
    if receipt.external_id is not None:
        result["externalId"] = receipt.external_id
    if receipt.subscription_id is not None:
        result["subscriptionId"] = receipt.subscription_id
    funding_currency = getattr(receipt, "funding_currency", None)
    if funding_currency is not None:
        result["fundingCurrency"] = funding_currency
    if receipt.extra is not None:
        result["extra"] = receipt.extra
    for key, value in (receipt.extensions or {}).items():
        result.setdefault(key, value)
    return result


def success(result):
    return {"success": True, "result": result}


def error(message: str, error_type: str = "unknown_error"):
    return {"success": False, "error": message, "error_type": error_type}


OP_TO_COMMAND = {
    "challenge.parse": "parse-www-authenticate",
    "challenge.format": "format-www-authenticate",
    "credential.parse": "parse-authorization",
    "credential.format": "format-authorization",
    "receipt.parse": "parse-receipt",
    "receipt.format": "format-receipt",
    "base64url.encode": "base64url-encode",
    "base64url.decode": "base64url-decode",
    "challenge.id": "generate-challenge-id",
    "tempo.receipt.verify": "verify-tempo-receipt",
    "tempo.receipt.verify_sequence": "verify-tempo-receipt-sequence",
    "tempo.proof.verify": "verify-tempo-proof",
    "tempo.proof.typed_data": "tempo-proof-typed-data",
    "tempo.charge.validate_transaction": "validate-tempo-charge-transaction",
    "stripe.external_id_binding": "verify-stripe-external-id-binding",
    "stripe.charge.verify": "verify-stripe-charge",
}


class FakeRpcResponse:
    def __init__(self, payload):
        self._payload = payload

    def raise_for_status(self):
        return None

    def json(self):
        return self._payload


CONFIGURABLE_ACCOUNT = "0xaacc000000000000000000000000000000000000"
ACCOUNT_KEYCHAIN = "0xaaaaaaaa00000000000000000000000000000000"
# AccountKeychain.getKey(address account, address keyId).
GET_KEY_SELECTOR = "0xbc298553"


class FakeRpcClient:
    """Serves eth_chainId and the calls a vector's fixture covers: for its own
    transactionHash only, the receipt fixture (eth_getTransactionByHash returns
    None, as the fixture has no transaction body), and, given access_keys,
    AccountKeychain.getKey from them (an unknown key reads as the zero key).
    Any other call is recorded in unexpected_call so a broken setup is not
    mistaken for a rejected credential."""

    def __init__(self, receipt=None, chain_id=4217, access_keys=None):
        self._receipt = receipt
        self._chain_id = chain_id
        self._access_keys = access_keys
        self.unexpected_call = None

    def _get_key(self, data: str):
        body = data[len(GET_KEY_SELECTOR):]
        if len(body) != 128:
            return None
        account, key_id = ("0x" + body[24:64]).lower(), ("0x" + body[88:128]).lower()
        entry = next(
            (
                key
                for key in self._access_keys
                if key["account"].lower() == account and key["accessKey"].lower() == key_id
            ),
            None,
        )
        words = [
            0,
            int(key_id, 16) if entry else 0,
            int(entry["expiry"]) if entry else 0,
            0,
            1 if entry and entry["revoked"] else 0,
        ]
        return "0x" + "".join(f"{word:064x}" for word in words)

    async def post(self, *args, **kwargs):
        call = kwargs.get("json")
        if not isinstance(call, dict):
            self.unexpected_call = self.unexpected_call or f"undecodable JSON-RPC request: {call!r}"
            return FakeRpcResponse(
                {"jsonrpc": "2.0", "error": {"code": -32700, "message": "parse error"}, "id": None}
            )
        call_id = call.get("id", 1)
        method = call.get("method")
        params = call.get("params") or []
        if method == "eth_chainId":
            return FakeRpcResponse({"jsonrpc": "2.0", "result": hex(self._chain_id), "id": call_id})
        if method == "eth_getTransactionReceipt" and self._receipt is not None:
            requested = params[0] if isinstance(params, list) and params else None
            fixture = str(self._receipt.get("transactionHash", ""))
            if isinstance(requested, str) and requested.lower() == fixture.lower():
                return FakeRpcResponse({"jsonrpc": "2.0", "result": self._receipt, "id": call_id})
            return FakeRpcResponse(
                {
                    "jsonrpc": "2.0",
                    "error": {"code": -32000, "message": "receipt not found for transaction hash"},
                    "id": call_id,
                }
            )
        if method == "eth_getTransactionByHash" and self._receipt is not None:
            return FakeRpcResponse({"jsonrpc": "2.0", "result": None, "id": call_id})
        if method == "eth_call" and self._access_keys is not None and isinstance(params, list) and params:
            tx = params[0] if isinstance(params[0], dict) else {}
            data = str(tx.get("data") or tx.get("input") or "").lower()
            to = str(tx.get("to", "")).lower()
            # getConfigCommitment(address): proof fixtures use unconfigured accounts.
            if to == CONFIGURABLE_ACCOUNT and re.fullmatch(r"0x5bd933590{24}[0-9a-f]{40}", data):
                return FakeRpcResponse({"jsonrpc": "2.0", "result": "0x" + "0" * 64, "id": call_id})
            if to == ACCOUNT_KEYCHAIN and data.startswith(GET_KEY_SELECTOR):
                result = self._get_key(data)
                if result is not None:
                    return FakeRpcResponse({"jsonrpc": "2.0", "result": result, "id": call_id})
        self.unexpected_call = self.unexpected_call or f"unexpected JSON-RPC method {method}"
        return FakeRpcResponse(
            {
                "jsonrpc": "2.0",
                "error": {"code": -32601, "message": f"unexpected method {method}"},
                "id": call_id,
            }
        )


def adapter_success(value):
    return {"ok": True, "value": value}


def adapter_error(message: str, error_type: str = "unknown_error"):
    return {"ok": False, "error": {"type": error_type, "message": message}}


class ConformancePaymentMethod:
    name = "tempo"

    def __init__(self, payload, source: str | None, calls):
        self.calls = calls
        self.payload = payload
        self.source = source

    async def create_credential(self, challenge: Challenge) -> Credential:
        self.calls.append(None)
        return Credential(
            challenge=challenge.to_echo(),
            payload=self.payload,
            source=self.source,
        )


def _engine_client_method(method: "ConformancePaymentMethod"):
    """Wrap the fixed-payload method as a pympp >= 0.16 ClientMethod."""
    from pydantic import BaseModel, ConfigDict

    from mpp.client import ClientMethod, Method

    class _Open(BaseModel):
        model_config = ConfigDict(extra="allow")

    async def create_credential(params) -> str:
        credential = await method.create_credential(params.challenge)
        return format_authorization(credential)

    return ClientMethod(
        method=Method(name="tempo", intent="charge", request_model=_Open, payload_model=_Open),
        create_credential=create_credential,
    )


def spending_authorize(policy: dict | None):
    """Map a pay step's client policy onto pympp's authorize hook, as the TypeScript golden
    adapter maps it onto mppx's spending options. It reads only the challenge's request and
    expiry, never its description. No policy sets no limit."""
    if not policy:
        return None
    from datetime import datetime, timezone

    max_amount = int(policy["maxAmount"]) if "maxAmount" in policy else None
    currencies = policy.get("currencies")
    recipients = policy.get("recipients")
    max_validity = policy.get("maxValiditySeconds")

    def authorize(plan, context) -> None:
        needed = plan.requirement
        if max_amount is not None and needed.amount > max_amount:
            raise ValueError("amount over the limit")
        if currencies is not None and needed.asset not in currencies:
            raise ValueError("currency not allowed")
        if recipients is not None and needed.recipient not in recipients:
            raise ValueError("recipient not allowed")
        if max_validity is not None:
            # A challenge without an expiry has an unbounded validity window.
            expires = context.challenge.expires
            if not expires:
                raise ValueError("validity window too long")
            at = datetime.fromisoformat(expires.replace("Z", "+00:00"))
            if at.timestamp() > datetime.now(timezone.utc).timestamp() + max_validity:
                raise ValueError("validity window too long")

    return authorize


def url_origin(url: str) -> str:
    """The origin of *url*, for clients to pay: pympp after 0.34 pays only allowed origins."""
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}"


async def run_http_payment_request(input_value: dict, calls: list[None]):
    mode = input_value.get("mode")
    if mode == "plain":
        methods = []
    elif mode in {"payment", "invalid_payload"}:
        payment = input_value.get("payment") or {}
        methods = [
            ConformancePaymentMethod(
                calls=calls,
                payload=payment.get("payload") or {},
                source=payment.get("source"),
            )
        ]
    else:
        raise ValueError(f"Unsupported http.payment_request mode: {mode}")

    request = {
        "headers": input_value.get("headers") or {},
        "content": input_value.get("body"),
        "follow_redirects": True,
    }
    if mode == "plain":
        # As the TypeScript golden adapter: a plain request is a bare HTTP client, not a
        # payment client with no methods (which raises on a 402, as mppx does).
        import httpx

        async with httpx.AsyncClient() as client:
            response = await client.request(input_value["method"], input_value["url"], **request)
    elif ENGINE_API:
        from mpp.client import Mpp

        authorize = spending_authorize(input_value.get("policy"))
        engine = Mpp(
            methods=[_engine_client_method(method) for method in methods],
            allowed_origins=[url_origin(input_value["url"])],
            **({"authorize": authorize} if authorize is not None else {}),
        )
        async with engine, engine.client() as client:
            response = await client.request(input_value["method"], input_value["url"], **request)
    else:
        from mpp.client import Client

        async with Client(methods=methods, allowed_origins=[url_origin(input_value["url"])]) as client:
            response = await client.request(input_value["method"], input_value["url"], **request)

    return {
        "status": response.status_code,
        "headers": dict(response.headers),
        "body": response.text,
    }


def command_input_for_request(op: str, input_value):
    if op.endswith(".parse"):
        return input_value["header"]
    if op.startswith("base64url."):
        return input_value["text"]
    return json.dumps(input_value)


def response_value_for_operation(op: str, result):
    if op.endswith(".format"):
        return {"header": result}
    if op.startswith("base64url."):
        return {"text": result}
    if op == "challenge.id":
        return {"id": result}
    return result


async def verify_with_fake_rpc(credential_data: dict, rpc: FakeRpcClient, store=None):
    """Verify a credential with pympp's server-side Tempo charge against a fake node.

    *store* is the charge's replay store; pass one to share it across verifications.
    """
    from mpp.methods.tempo.intents import ChargeIntent
    from mpp.store import MemoryStore
    if ENGINE_API:
        from mpp.errors import VerificationError
    else:
        from mpp.server.intent import VerificationError

    challenge_data = credential_data["challenge"]
    request_json = json.dumps(challenge_data["request"], separators=(",", ":"))
    request_b64 = base64url_encode(request_json)

    credential = Credential(
        challenge=ChallengeEcho(
            id=challenge_data["id"],
            realm=challenge_data.get("realm", ""),
            method=challenge_data["method"],
            intent=challenge_data["intent"],
            request=request_b64,
            expires=challenge_data.get("expires"),
            digest=challenge_data.get("digest"),
            # pympp 0.31 accepts hash and proof credentials only for a challenge with a nonce.
            **(
                {"opaque": challenge_data["opaque"]}
                if challenge_data.get("opaque") is not None
                else {}
            ),
        ),
        payload=credential_data["payload"],
        source=credential_data.get("source"),
    )

    # pympp after 0.34 settles nothing without an explicit replay store.
    intent = ChargeIntent(rpc_url="https://rpc.test", store=MemoryStore() if store is None else store)
    intent._http_client = rpc

    try:
        receipt = await intent.verify(credential, challenge_data["request"])
    except Exception as exc:
        # A call the fake RPC could not serve means the setup is broken, so
        # the outcome, even a rejection, says nothing about the SDK.
        if rpc.unexpected_call:
            return error(f"fake RPC received {rpc.unexpected_call}", "unknown_error")
        if isinstance(exc, VerificationError):
            return error(str(exc), "verification_error")
        raise
    if rpc.unexpected_call:
        return error(f"fake RPC received {rpc.unexpected_call}", "unknown_error")

    return success({"status": receipt.status, "reference": receipt.reference})


async def verify_tempo_receipt(input_value: dict, store=None):
    rpc = FakeRpcClient(input_value["receipt"], input_value.get("rpcChainId", 4217))
    return await verify_with_fake_rpc(input_value["credential"], rpc, store)


def _tempo_transaction_uint(value):
    """Resolve a vector's transaction integer: "max" is 2^256-1 and "now+N" is N seconds from now."""
    import time

    if value is None:
        return None
    if value == "max":
        return (1 << 256) - 1
    if isinstance(value, str) and value.startswith("now+"):
        return int(time.time()) + int(value[len("now+"):])
    if isinstance(value, str):
        return int(value, 0)
    return int(value)


async def validate_tempo_charge_transaction(input_value: dict):
    """Validate a sponsored transaction credential with pympp's Tempo charge before broadcast.

    The payer signs the vector's transaction awaiting a fee payer, and the charge,
    configured with the vector's fee payer, validates it without broadcasting.
    """
    from pytempo import Call, TempoTransaction
    from mpp.methods.tempo.account import TempoAccount
    from mpp.methods.tempo.fee_payer_envelope import encode_fee_payer_envelope
    from mpp.methods.tempo.intents import ChargeIntent
    from mpp.store import MemoryStore

    if ENGINE_API:
        from mpp.errors import VerificationError
    else:
        from mpp.server.intent import VerificationError

    tx_input = input_value["transaction"]
    tx = TempoTransaction.create(
        chain_id=int(tx_input["chainId"]),
        gas_limit=_tempo_transaction_uint(tx_input["gasLimit"]),
        max_fee_per_gas=_tempo_transaction_uint(tx_input["maxFeePerGas"]),
        max_priority_fee_per_gas=_tempo_transaction_uint(tx_input["maxPriorityFeePerGas"]),
        nonce=_tempo_transaction_uint(tx_input["nonce"]),
        nonce_key=_tempo_transaction_uint(tx_input["nonceKey"]),
        valid_before=_tempo_transaction_uint(tx_input.get("validBefore")),
        fee_token=tx_input.get("feeToken"),
        awaiting_fee_payer=True,
        calls=tuple(
            Call.create(
                to=call["to"],
                value=_tempo_transaction_uint(call.get("value", 0)),
                data=call.get("data", "0x"),
            )
            for call in tx_input["calls"]
        ),
    )
    signed = tx.sign(input_value["payerPrivateKey"])
    envelope = "0x" + encode_fee_payer_envelope(signed).hex()

    request = input_value["request"]
    challenge_data = input_value["challenge"]
    credential = Credential(
        challenge=ChallengeEcho(
            id=challenge_data["id"],
            realm=challenge_data.get("realm", ""),
            method=challenge_data["method"],
            intent=challenge_data["intent"],
            request=base64url_encode(json.dumps(request, separators=(",", ":"))),
            expires=challenge_data.get("expires"),
            digest=challenge_data.get("digest"),
        ),
        payload={"type": "transaction", "signature": envelope},
    )

    rpc = FakeRpcClient(chain_id=int(request.get("methodDetails", {}).get("chainId", 42431)))
    intent = ChargeIntent(
        rpc_url="https://rpc.test",
        fee_payer=TempoAccount.from_key(input_value["feePayerPrivateKey"]),
        fee_token=input_value.get("feeToken"),
        store=MemoryStore(),
    )
    intent._http_client = rpc

    try:
        validation = await intent.validate(credential, request)
    except Exception as exc:
        if rpc.unexpected_call:
            return error(f"fake RPC received {rpc.unexpected_call}", "unknown_error")
        if isinstance(exc, VerificationError):
            return error(str(exc), "verification_error")
        raise
    if rpc.unexpected_call:
        return error(f"fake RPC received {rpc.unexpected_call}", "unknown_error")

    return success(
        {
            "mode": validation.details["mode"],
            "payer": validation.payer.lower() if validation.payer else None,
        }
    )


async def verify_tempo_receipt_sequence(input_value: dict):
    """Verify hash credentials in order with one store, as one server keeps one
    accepted-transfer record across requests. A rejection is a step result; any
    other failure fails the whole run."""
    from mpp.store import MemoryStore

    store = MemoryStore()
    results = []
    for step in input_value["steps"]:
        outcome = await verify_tempo_receipt(step, store)
        if outcome["success"]:
            results.append({"ok": True, "value": outcome["result"]})
        elif outcome["error_type"] == "verification_error":
            results.append({"ok": False, "errorType": "verification_error"})
        else:
            return outcome
    return success({"results": results})


async def verify_tempo_proof(input_value: dict):
    rpc = FakeRpcClient(access_keys=input_value.get("accessKeys") or [])
    return await verify_with_fake_rpc(input_value["credential"], rpc)


class ConformanceStripePaymentIntents:
    """Serves payment_intents.create from the vector's paymentIntent fixture.

    pympp wraps any client exception in VerificationFailedError, so a call the
    stub cannot serve is recorded in faults: the adapter reports it as a setup
    error instead of letting it pass as a verification failure.
    """

    def __init__(self, input_value: dict):
        self._input = input_value
        self.faults: list[str] = []

    def create(self, *args, **kwargs):
        try:
            return self._create(*args, **kwargs)
        except Exception as exc:
            self.faults.append(f"{type(exc).__name__}: {exc}")
            raise

    def _create(self, params: dict, options: dict | None = None):
        if params.get("shared_payment_granted_token") != self._input["payload"].get("spt"):
            raise RuntimeError("Unexpected shared_payment_granted_token")
        payment_intent = self._input["paymentIntent"]
        headers = {"idempotent-replayed": "true"} if payment_intent.get("replayed") else {}

        class _LastResponse:
            pass

        class _PaymentIntent:
            pass

        last_response = _LastResponse()
        last_response.headers = headers
        result = _PaymentIntent()
        result.id = payment_intent["id"]
        result.status = payment_intent["status"]
        result.last_response = last_response
        return result


class ConformanceStripeClient:
    def __init__(self, input_value: dict):
        self.payment_intents = ConformanceStripePaymentIntents(input_value)


async def verify_stripe_external_id_binding(input_value: dict):
    """Verify a Stripe charge credential with pympp's server against a stubbed Stripe client."""
    from mpp.errors import InvalidChallengeError, PaymentError
    from mpp.methods.stripe import ChargeIntent
    from mpp.server.verify import verify_or_challenge
    from mpp.store import MemoryStore

    secret_key = "conformance-stripe-secret-32-bytes-min"
    realm = "conformance.local"
    expires = "2099-01-29T12:05:30Z"
    request = dict(input_value["request"])
    # As in the golden adapter, the server's Stripe networkId defaults to
    # "conformance" when the vector request does not name one.
    method_details = dict(request.get("methodDetails") or {})
    method_details.setdefault("networkId", "conformance")
    request["methodDetails"] = method_details

    challenge = Challenge.create(
        secret_key=secret_key,
        realm=realm,
        method="stripe",
        intent="charge",
        request=request,
        expires=expires,
    )
    credential = Credential(challenge=challenge.to_echo(), payload=input_value["payload"])
    stripe_client = ConformanceStripeClient(input_value)
    intent = ChargeIntent(client=stripe_client, store=MemoryStore())

    def stub_fault():
        faults = stripe_client.payment_intents.faults
        return error(f"Stripe stub fault: {faults[0]}", "unknown_error") if faults else None

    try:
        verified = await verify_or_challenge(
            authorization=credential.to_authorization(),
            intent=intent,
            request=request,
            realm=realm,
            secret_key=secret_key,
            method="stripe",
            expires=expires,
        )
    except Exception as exc:
        # A call the stub could not serve means the setup is broken, so the
        # outcome, even a rejection, says nothing about the SDK.
        if fault := stub_fault():
            return fault
        if isinstance(exc, PaymentError) and exc.type == InvalidChallengeError.type:
            return success({"ok": False, "errorType": "invalid_challenge"})
        if isinstance(exc, PaymentError):
            return success({"ok": False, "errorType": "verification_failed"})
        raise
    if fault := stub_fault():
        return fault
    if isinstance(verified, Challenge):
        return success({"ok": False, "errorType": "invalid_challenge"})

    _credential, receipt = verified
    receipt_payload = {
        "status": receipt.status,
        "method": receipt.method,
        "timestamp": "2026-01-29T12:00:30Z",
        "reference": receipt.reference,
    }
    if receipt.external_id is not None:
        receipt_payload["externalId"] = receipt.external_id
    return success({"ok": True, "receipt": receipt_payload})


def _stripe_form_value(value) -> str:
    """A PaymentIntent parameter as Stripe's form encoding sends it."""
    # Stripe's Python SDK sends booleans as "true"/"false", not Python's repr.
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def normalize_payment_intent_create(
    params: dict, options: dict, challenge_id: str, spt
) -> dict:
    """Normalize one PaymentIntent create as the golden adapter does.

    Only the compared parameters are kept; metadata and payment method types
    vary by SDK and are not compared.
    """
    call = {
        key: _stripe_form_value(params[key])
        for key in (
            "amount",
            "currency",
            "confirm",
            "shared_payment_granted_token",
            "application_fee_amount",
            "on_behalf_of",
            "transfer_group",
        )
        if params.get(key) is not None
    }
    transfer_data = params.get("transfer_data")
    if isinstance(transfer_data, dict):
        call["transfer_data"] = {
            key: _stripe_form_value(value)
            for key, value in transfer_data.items()
            if value is not None
        }
    if options.get("stripe_account") is not None:
        call["stripeAccount"] = options["stripe_account"]
    key = options.get("idempotency_key") or ""
    call["idempotencyKey"] = {
        "bindsChallengeId": bool(key) and challenge_id in key,
        "bindsSpt": bool(key) and isinstance(spt, str) and bool(spt) and spt in key,
    }
    return call


class RecordingStripePaymentIntents:
    """Stand-in Stripe PaymentIntents for stripe.charge.verify.

    Records every create and answers it with the vector's fixture, marking a
    create that repeats an earlier idempotency key as replayed, as Stripe does.
    pympp wraps client exceptions, so calls the stand-in cannot serve are kept
    in faults and reported as setup errors.
    """

    def __init__(self, payment_intent: dict):
        self._payment_intent = payment_intent
        self.calls: list[tuple[dict, dict]] = []
        self.faults: list[str] = []
        self._seen_keys: set[str] = set()
        self._lock = threading.Lock()

    def __getattr__(self, name: str):
        # pympp probes for create_async and falls back to create; anything else
        # is a Stripe call this stand-in does not serve.
        if name != "create_async" and not name.startswith("__"):
            self.faults.append(f"unexpected Stripe call payment_intents.{name}")
        raise AttributeError(name)

    def create(self, params: dict, options: dict | None = None):
        options = dict(options or {})
        # pympp runs synchronous Stripe clients on worker threads.
        with self._lock:
            self.calls.append((params, options))
            key = options.get("idempotency_key")
            repeated = key is not None and key in self._seen_keys
            if key is not None:
                self._seen_keys.add(key)
        replayed = bool(self._payment_intent.get("replayed")) or repeated

        class _LastResponse:
            pass

        class _PaymentIntent:
            pass

        last_response = _LastResponse()
        last_response.headers = {"idempotent-replayed": "true"} if replayed else {}
        result = _PaymentIntent()
        result.id = self._payment_intent["id"]
        result.status = self._payment_intent["status"]
        result.last_response = last_response
        return result


class RecordingStripeClient:
    def __init__(self, payment_intent: dict):
        self.payment_intents = RecordingStripePaymentIntents(payment_intent)

    def __getattr__(self, name: str):
        # pympp looks for client.v1 first; any other resource is an unserved call.
        if name != "v1" and not name.startswith("__"):
            self.payment_intents.faults.append(f"unexpected Stripe call {name}")
        raise AttributeError(name)


async def verify_stripe_charge(input_value: dict):
    """Verify a Stripe charge credential through pympp's server path (stripe.charge.verify).

    verify_or_challenge issues the route's challenge for a request without a
    credential; the credential answers it (or a re-signed or tampered copy) and is
    presented `attempts` times to the same intent and stand-in Stripe.
    """
    from mpp.errors import PaymentError
    from mpp.methods.stripe import ChargeIntent
    from mpp.methods.stripe.connect import ConnectSettlement, TransferData
    from mpp.server.verify import verify_or_challenge
    from mpp.store import MemoryStore

    secret_key = "conformance-stripe-secret-32-bytes-min"
    realm = "conformance.local"
    expires = "2099-01-29T12:05:30Z"
    request = dict(input_value["request"])
    # As in the golden adapter: networkId defaults to "conformance" and
    # paymentMethodTypes to ["card"]; amounts are already in base units.
    method_details = dict(request.get("methodDetails") or {})
    method_details.setdefault("networkId", "conformance")
    method_details.setdefault("paymentMethodTypes", ["card"])
    request["methodDetails"] = method_details

    settlement = None
    if (connect_input := input_value.get("connect")) is not None:
        # Passed as given, unvalidated, so invalid values reach pympp's own checks.
        transfer = connect_input.get("transferData")
        settlement = ConnectSettlement(
            stripe_account=connect_input.get("stripeAccount"),
            application_fee_amount=connect_input.get("applicationFeeAmount"),
            on_behalf_of=connect_input.get("onBehalfOf"),
            transfer_data=(
                TransferData(destination=transfer.get("destination"), amount=transfer.get("amount"))
                if transfer is not None
                else None
            ),
            transfer_group=connect_input.get("transferGroup"),
        )

    class ConnectChargeIntent(ChargeIntent):
        # verify_or_challenge calls verify(credential, request) only; the server's
        # Connect settlement is a verify argument, as pympp's stripe.charge passes it.
        async def verify(self, credential, request, payment_intent_options=None, connect=None):
            return await super().verify(credential, request, payment_intent_options, settlement)

    stripe_client = RecordingStripeClient(input_value["paymentIntent"])
    intent = ConnectChargeIntent(client=stripe_client, store=MemoryStore())
    route = dict(
        intent=intent,
        request=request,
        realm=realm,
        secret_key=secret_key,
        method="stripe",
        expires=expires,
    )

    def stub_fault():
        faults = stripe_client.payment_intents.faults
        return error(f"Stripe stub fault: {faults[0]}", "unknown_error") if faults else None

    issued = await verify_or_challenge(authorization=None, **route)
    if not isinstance(issued, Challenge):
        return error("route settled without a credential", "unknown_error")
    changes = input_value.get("challenge") or {}
    challenge = issued
    if any(key in changes for key in ("intent", "expires", "request")):
        # Re-sign with the server secret so the id is a valid HMAC; opaque
        # (the issuance nonce) and the other fields are kept.
        challenge = Challenge.create(
            secret_key=secret_key,
            realm=issued.realm,
            method=issued.method,
            intent=changes.get("intent", issued.intent),
            request=changes.get("request", issued.request),
            expires=changes.get("expires", issued.expires),
            digest=issued.digest,
            description=issued.description,
            meta=issued.opaque,
        )
    echo = challenge.to_echo()
    if "id" in changes:
        echo = dataclasses.replace(echo, id=changes["id"])
    authorization = Credential(challenge=echo, payload=input_value["payload"]).to_authorization()

    async def present():
        try:
            return await verify_or_challenge(authorization=authorization, **route)
        except PaymentError:
            return None

    if input_value.get("concurrent"):
        responses = list(await asyncio.gather(present(), present()))
        responses.sort(key=lambda value: value is None or isinstance(value, Challenge))
    else:
        responses = [await present() for _ in range(input_value.get("attempts", 1))]
    if fault := stub_fault():
        return fault
    results = []
    for verified in responses:
        if verified is None or isinstance(verified, Challenge):
            results.append({"ok": False})
            continue
        _credential, receipt = verified
        receipt_payload = {
            "status": receipt.status,
            "method": receipt.method,
            "timestamp": "2026-01-29T12:00:30Z",
            "reference": receipt.reference,
        }
        if receipt.external_id is not None:
            receipt_payload["externalId"] = receipt.external_id
        results.append({"ok": True, "receipt": receipt_payload})

    # A repeated create with the same parameters and idempotency key is one
    # PaymentIntent to Stripe.
    payment_intents: dict[str, dict] = {}
    for params, options in stripe_client.payment_intents.calls:
        call = normalize_payment_intent_create(
            params, options, echo.id, input_value["payload"].get("spt")
        )
        payment_intents.setdefault(
            json.dumps([call, options.get("idempotency_key")], sort_keys=True), call
        )
    output = {"results": results, "paymentIntents": list(payment_intents.values())}
    if input_value.get("issuedRequest"):
        # The charge request the route's challenge was issued with, as decoded.
        output["issuedRequest"] = issued.request
    return success(output)


# Problem types pympp's server reports, by the server.verify result errorType.
SERVER_ERROR_TYPES = {
    "malformed-credential": "malformed_credential",
    "invalid-challenge": "invalid_challenge",
    "payment-expired": "payment_expired",
    "verification-failed": "verification_failed",
}


def server_error_type(error: BaseException | None) -> str:
    from mpp.errors import PaymentError

    if not isinstance(error, PaymentError):
        return "unknown_error"
    return SERVER_ERROR_TYPES.get(error.type.rsplit("/", 1)[-1], "unknown_error")


class ConformanceServerIntent:
    """Settles every credential pympp's server lets through, or rejects it with
    ``verificationError``, so server.verify isolates the SDK's challenge checks."""

    def __init__(self, name: str, method: str, error_message: str | None):
        self.name = name
        self._method = method
        self._error_message = error_message

    async def verify(self, credential: Credential, request: dict) -> Receipt:
        from datetime import UTC, datetime

        from mpp.errors import VerificationFailedError

        if self._error_message:
            raise VerificationFailedError(self._error_message)
        return Receipt(
            status="success",
            timestamp=datetime(2026, 1, 29, 12, 0, 0, tzinfo=UTC),
            reference="conformance-receipt",
            method=self._method,
        )


def credential_from_dict(data: dict) -> Credential:
    """Build a Credential whose echo carries the request as base64url JSON."""
    challenge_data = data["challenge"]
    request_json = json.dumps(challenge_data.get("request", {}), separators=(",", ":"))
    echo_fields = {}
    if challenge_data.get("opaque") is not None:
        echo_fields["opaque"] = challenge_data["opaque"]
    return Credential(
        challenge=ChallengeEcho(
            id=challenge_data["id"],
            realm=challenge_data.get("realm", ""),
            method=challenge_data["method"],
            intent=challenge_data["intent"],
            request=base64url_encode(request_json),
            expires=challenge_data.get("expires"),
            digest=challenge_data.get("digest"),
            **echo_fields,
        ),
        payload=data.get("payload") or {},
        source=data.get("source"),
    )


async def run_server_verify(input_value: dict) -> dict:
    """Verify a credential the way pympp's server does for a paid route.

    ``verify_or_challenge`` is the verifier the Mpp engine's route handlers run for
    each offer (pympp >= 0.16) and the server entry point before it. A rejected
    credential comes back as a fresh challenge, with the reason on the
    ``payment.failed`` event; a failed settlement raises.
    """
    from mpp.events import PAYMENT_FAILED, EventDispatcher
    from mpp.server.verify import verify_or_challenge

    credential = credential_from_dict(input_value["credential"])
    failures: list[BaseException] = []
    events = EventDispatcher()
    events.on(PAYMENT_FAILED, lambda payload: failures.append(payload["error"]))
    intent = ConformanceServerIntent(
        input_value["intent"], input_value["method"], input_value.get("verificationError")
    )
    try:
        result = await verify_or_challenge(
            authorization=format_authorization(credential),
            intent=intent,
            request=input_value["request"],
            realm=input_value["realm"],
            secret_key=input_value["secretKey"],
            method=input_value["method"],
            expires=input_value.get("expires"),
            events=events,
        )
    except Exception as exc:
        return {"ok": False, "errorType": server_error_type(exc)}
    if isinstance(result, Challenge):
        return {
            "ok": False,
            "errorType": server_error_type(failures[-1] if failures else None),
        }
    _, receipt = result
    return {"ok": True, "receipt": receipt_to_dict(receipt)}


# Where http.server reports its counters; route paths cannot contain a dot.
COUNTERS_PATH = "/.counters"


def serve_http(input_value: dict) -> None:
    """Serve a payment-protected route set until terminated (http.server).

    Every offer uses a stand-in charge method whose payload is a fixed
    signature, so the pair runner exercises pympp's challenge issuance,
    credential parsing and binding checks without a chain. Like pympp's own
    charge methods, it settles each challenge once (a replay raises
    CredentialReplayedError), declines the signature 0xdecline, and returns a
    fixed receipt. Its validate hook only reads that state, so
    Mpp.validate_credential checks a credential without settling it; broadcast
    settles. Writes the adapter response, then serves until SIGTERM.
    """
    from datetime import UTC, datetime
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from typing import Literal

    from pydantic import BaseModel

    from mpp.errors import CredentialReplayedError, VerificationFailedError
    from mpp.methods import Method
    from mpp.server import Mpp, Request, Response, ServerMethod, Validation

    class ChargeRequest(BaseModel):
        amount: str
        currency: str
        recipient: str

    class ChargePayload(BaseModel):
        type: Literal["transaction"]
        signature: str

    settled: set[str] = set()
    # Guards the settlement check-and-record, so of concurrent requests with one
    # credential only the first settles.
    settle_lock = threading.Lock()
    # What the runner reads at countersUrl: paid resource responses the routes
    # produced (their side effects), settlements the stand-in method made,
    # route requests that carried a Payment credential, and 402s the routes sent.
    counters = {"handled": 0, "settled": 0, "credentials": 0, "challenged": 0}

    def signature_of(context) -> str:
        payload = context.credential.payload
        return payload["signature"] if isinstance(payload, dict) else payload.signature

    def conformance_method(name: str, intent: str) -> ServerMethod:
        async def validate(context) -> Validation:
            if signature_of(context) == "0xdecline":
                raise VerificationFailedError("payment declined")
            if context.credential.challenge.id in settled:
                raise CredentialReplayedError("credential already used")
            return Validation(
                credential=context.credential,
                details=None,
                intent=intent,
                request=context.request,
            )

        async def broadcast(context) -> Receipt:
            signature = signature_of(context)
            if signature == "0xdecline":
                raise VerificationFailedError("payment declined")
            with settle_lock:
                if context.credential.challenge.id in settled:
                    raise CredentialReplayedError("credential already used")
                settled.add(context.credential.challenge.id)
                counters["settled"] += 1
            return Receipt(
                status="success",
                timestamp=datetime(2026, 1, 1, tzinfo=UTC),
                reference=f"ref-{signature}",
                method=name,
            )

        return ServerMethod(
            method=Method(
                name=name,
                intent=intent,
                request_model=ChargeRequest,
                payload_model=ChargePayload,
            ),
            validate=validate,
            broadcast=broadcast,
        )

    routes = input_value["routes"]
    # One stand-in method per method/intent pair the routes offer.
    keys = list(
        dict.fromkeys((offer["method"], offer["intent"]) for route in routes for offer in route["offers"])
    )
    server = Mpp(
        methods=[conformance_method(name, intent) for name, intent in keys],
        realm=input_value["realm"],
        # The current secret signs new challenges; previous ones still verify old challenges.
        secret_key=[input_value["secretKey"], *input_value.get("previousSecretKeys", [])],
        requires_auth=bool(input_value.get("requiresAuth")),
    )

    def route_options(offer: dict, route: dict) -> dict:
        options = dict(offer["request"])
        for key in ("expires", "description", "meta"):
            if key in offer:
                options[key] = offer[key]
        # A digest route binds its challenges to the request body.
        if offer.get("digest", route.get("digest")):
            options["digest"] = True
        return options

    def bearer_verifier(auth: dict):
        """The route's other authentication, as a pympp identity verifier: pympp runs it
        before it issues a challenge or reads the Payment credential."""
        from mpp import identity

        async def verify(request):
            header = request.headers.get("authorization")
            if not header:
                return identity.missing(headers={"WWW-Authenticate": "Bearer"})
            if auth.get("deniedToken") is not None and header == f"Bearer {auth['deniedToken']}":
                return identity.forbidden("token not allowed")
            if header != f"Bearer {auth['token']}":
                return identity.invalid(
                    "invalid token", headers={"WWW-Authenticate": 'Bearer error="invalid_token"'}
                )
            return identity.Valid(auth["token"])

        return identity.Verifier(verify=verify, authorization=True)

    handlers = {}
    for route in routes:
        extra = {"identity": [bearer_verifier(route["bearerAuth"])]} if "bearerAuth" in route else {}
        entries = [
            (f"{offer['method']}/{offer['intent']}", {**route_options(offer, route), **extra})
            for offer in route["offers"]
        ]
        if len(entries) == 1:
            handler = server[entries[0][0]](**entries[0][1])
        else:
            handler = server.compose(*entries)
        handlers[route["path"]] = (handler, route)

    # Paid requests each route's policy has denied, and each route has answered as gone, so far.
    denials: dict[str, int] = {}
    gone: dict[str, int] = {}
    credential_header = (
        "payment-authorization" if input_value.get("requiresAuth") else "authorization"
    )
    # One event loop serves every request; the server's threads hand their
    # requests to it, so concurrent requests interleave in the SDK.
    loop = asyncio.new_event_loop()
    threading.Thread(target=loop.run_forever, daemon=True).start()

    async def validates(request: Request, offer: dict) -> bool:
        """Whether pympp accepts the request's Payment credential without settling it."""
        header = request.headers.get(credential_header)
        if header is None or not header.lower().startswith("payment "):
            return False
        try:
            await server.validate_credential(
                header,
                request=offer["request"],
                meta=offer.get("meta"),
                http_request=request,
            )
        except Exception:
            return False
        return True

    async def respond(method: str, url: str, headers, body: bytes | None) -> Response:
        path = urlsplit(url).path
        if path == COUNTERS_PATH:
            return Response.json(dict(counters))
        entry = handlers.get(path)
        if entry is None:
            return Response(status=404, body="not found")
        handler, route = entry
        request = Request(method, url, headers=headers, body=body)
        header = request.headers.get(credential_header)
        if header is not None and header.lower().startswith("payment "):
            counters["credentials"] += 1
        # The resource is missing after the payment verified: pympp validates the
        # credential without settling it, and the route answers 404 with no
        # challenge, so the same credential pays once the resource is back.
        limit = route.get("gonePaidRequests", 0)
        if (
            gone.get(path, 0) < limit
            and any([await validates(request, offer) for offer in route["offers"]])
            # Checked again after the awaits and recorded with none between, so
            # concurrent copies of one credential take at most `limit` slots.
            and gone.get(path, 0) < limit
        ):
            gone[path] = gone.get(path, 0) + 1
            return Response(
                status=404,
                headers={"Content-Type": "application/problem+json"},
                body=json.dumps(
                    {
                        "type": "about:blank",
                        "title": "Not Found",
                        "status": 404,
                        "detail": "resource not found",
                    }
                ),
            )
        result = await handler(request)
        if result.status != 200:
            if result.challenge.status == 402:
                counters["challenged"] += 1
            return result.challenge
        # The resource's own policy denies the first paid requests after the
        # payment verified: a 403 with no challenge and no receipt.
        if denials.get(route["path"], 0) < route.get("deniedPaidRequests", 0):
            denials[route["path"]] = denials.get(route["path"], 0) + 1
            return Response(
                status=403,
                headers={"Content-Type": "application/problem+json"},
                body=json.dumps(
                    {
                        "type": "about:blank",
                        "title": "Forbidden",
                        "status": 403,
                        "detail": "payment verified; access denied by policy",
                    }
                ),
            )
        counters["handled"] += 1
        echoed = {name: request.headers.get(name) for name in route.get("echoHeaders", [])}
        return result.with_receipt(Response.json({"ok": True, "path": route["path"], **echoed}))

    class Handler(BaseHTTPRequestHandler):
        def handle_request(self) -> None:
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length) if length else None
            # The Host header names the origin the client used, as a proxy in front passes it through.
            host = self.headers.get("Host") or f"{self.server.server_address[0]}:{self.server.server_address[1]}"
            url = f"http://{host}{self.path}"
            try:
                response = asyncio.run_coroutine_threadsafe(
                    respond(self.command, url, list(self.headers.items()), body), loop
                ).result()
            except Exception as exc:
                # Surface a crash as a 500 the snapshot shows, not a dropped connection.
                print(f"http.server error: {exc!r}", file=sys.stderr)
                response = Response(status=500, body=str(exc))
            payload = response.body or b""
            self.send_response(response.status)
            for name, value in response.headers.multi_items():
                if name.lower() != "content-length":
                    self.send_header(name, value)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = handle_request

        def log_message(self, format, *args) -> None:
            return None

    httpd = ThreadingHTTPServer(("127.0.0.1", int(input_value.get("port") or 0)), Handler)
    host, port = httpd.server_address[:2]
    url = f"http://{host}:{port}"
    print(
        json.dumps(adapter_success({"url": url, "countersUrl": f"{url}{COUNTERS_PATH}"})),
        flush=True,
    )
    httpd.serve_forever()


def run_legacy_subprocess(command: str, input_data: str = ""):
    result = subprocess.run(
        [sys.executable, __file__, command],
        input=input_data,
        capture_output=True,
        text=True,
        timeout=60,
    )
    if result.returncode != 0:
        return error(result.stderr.strip() or result.stdout.strip(), "unknown_error")
    return json.loads(result.stdout)


def run_legacy_in_process(command: str, input_data: str = ""):
    output = io.StringIO()
    with contextlib.redirect_stdout(output):
        run_legacy_command(command, input_data)
    return json.loads(output.getvalue())


TEMPO_CHARGE_PAYER_KEY = (
    "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
)


async def create_tempo_charge_credential(input_value: dict):
    """Ask pympp's client Tempo charge for the credential it sends for a challenge.

    The client gets an httpx client whose every request fails, so a credential that
    needs the chain is reported as unsupported instead of reaching a network.
    """
    import httpx
    from mpp.methods.tempo import TempoAccount
    from mpp.methods.tempo import client as tempo
    from mpp.runtime import CredentialParams

    data = input_value["challenge"]
    challenge = Challenge(
        id=data["id"],
        method=data["method"],
        intent=data["intent"],
        request=data["request"],
        realm=data.get("realm", ""),
        digest=data.get("digest"),
        expires=data.get("expires"),
        description=data.get("description"),
    )
    # Hand the client the challenge as it arrives: parsed from WWW-Authenticate.
    challenge = Challenge.from_www_authenticate(
        format_www_authenticate(challenge, challenge.realm)
    )

    rpc_calls: list[str] = []

    def no_node(request: httpx.Request) -> httpx.Response:
        rpc_calls.append(request.url.host)
        raise httpx.ConnectError("no node", request=request)

    async with httpx.AsyncClient(transport=httpx.MockTransport(no_node)) as http_client:
        method = tempo.charge(
            account=TempoAccount.from_key(TEMPO_CHARGE_PAYER_KEY),
            http_client=http_client,
        )
        try:
            serialized = await method.create_credential(
                CredentialParams(challenge=challenge)
            )
        except Exception as exc:
            if rpc_calls:
                return adapter_error(
                    f"client needed the chain: {exc}", "unsupported_operation"
                )
            return adapter_error(str(exc), "generation_error")

    credential = Credential.from_authorization(serialized)
    if credential.challenge != challenge.to_echo():
        return adapter_error("Incorrect Tempo challenge echo", "generation_error")
    payload = dict(credential.payload)
    signature = payload.get("signature")
    if isinstance(signature, str) and len(signature) == 132:
        v = int(signature[-2:], 16)
        if v in (0, 1):
            payload["signature"] = signature[:-2] + f"{v + 27:02x}"
    value = {"payload": payload}
    source = credential.source
    if isinstance(source, str):
        prefix, sep, address = source.rpartition(":")
        if sep and len(address) == 42 and address.startswith("0x"):
            source = f"{prefix}:{address.lower()}"
        value["source"] = source
    return adapter_success(value)


async def create_tempo_charge_credential_node(input_value: dict):
    """Ask pympp's client Tempo charge for the credential it sends for a challenge,
    against the local Tempo node at ``rpcUrl``, which the runner decodes."""
    from mpp.methods.tempo import TempoAccount
    from mpp.methods.tempo import client as tempo
    from mpp.runtime import CredentialParams

    data = input_value["challenge"]
    challenge = Challenge(
        id=data["id"],
        method=data["method"],
        intent=data["intent"],
        request=data["request"],
        realm=data.get("realm", ""),
        digest=data.get("digest"),
        expires=data.get("expires"),
        description=data.get("description"),
    )
    challenge = Challenge.from_www_authenticate(
        format_www_authenticate(challenge, challenge.realm)
    )
    policy = input_value.get("policy") or {}
    options: dict = {}
    if "currencies" in policy:
        options["currencies"] = tuple(policy["currencies"])
    if "maxAtomicAmount" in policy:
        options["max_atomic_amount"] = policy["maxAtomicAmount"]
    if "recipients" in policy:
        options["expected_recipients"] = tuple(policy["recipients"])
    method = tempo.charge(
        account=TempoAccount.from_key(TEMPO_CHARGE_PAYER_KEY),
        rpc_url=input_value["rpcUrl"],
        **options,
    )
    try:
        serialized = await method.create_credential(CredentialParams(challenge=challenge))
    except Exception as exc:
        return adapter_error(str(exc), "generation_error")
    credential = Credential.from_authorization(serialized)
    if credential.challenge != challenge.to_echo():
        return adapter_error("Incorrect Tempo challenge echo", "generation_error")
    value = {"payload": dict(credential.payload)}
    source = credential.source
    if isinstance(source, str):
        prefix, sep, address = source.rpartition(":")
        if sep and len(address) == 42 and address.startswith("0x"):
            source = f"{prefix}:{address.lower()}"
        value["source"] = source
    return adapter_success(value)


async def tempo_charge_race_node(input_value: dict, *, external: bool = False):
    """Two pympp servers behind a load balancer share one MemoryStore: each has its
    own Tempo charge methods and Mpp engine with the same secret key and realm.
    Instance A issues the challenge, pympp's client Tempo charge pays it as the
    fixed payer on the local node at ``rpcUrl`` (in push mode it broadcasts the
    payment), and both routes get the same credential. POST, without a body digest,
    so neither route recovers a settled payment's receipt for a credential sent
    again (pympp does that for GET and HEAD, as mppx does)."""
    from mpp.methods.tempo import TempoAccount
    from mpp.methods.tempo import client as tempo_client
    from mpp.methods.tempo import server as tempo_server
    from mpp.runtime import CredentialParams
    from mpp.server import Mpp, Request, Response
    from mpp.store import MemoryStore

    store = MemoryStore()

    def instance():
        methods = tempo_server.charge(
            recipient=input_value["recipient"],
            chain_id=1337,
            rpc_url=input_value["rpcUrl"],
            currencies=["0x20c0000000000000000000000000000000000000"],
            store=store,
            supported_modes=[input_value["mode"]],
        )
        server = Mpp(
            methods=methods,
            realm="shop.example",
            secret_key="synthetic-conformance-local-test-only",
        )
        return server["tempo/charge"](amount="0.001")

    a, b = instance(), instance()
    url = "https://shop.example/paid"

    async def present(route, credential: str) -> dict:
        result = await route(Request("POST", url, headers={"Authorization": credential}))
        if result.status == 200:
            response = result.with_receipt(Response(200, body="ok"))
        else:
            response = result.challenge
        receipt = response.headers.get("payment-receipt")
        return {"status": response.status, "receipt": receipt if external else receipt is not None}

    try:
        if external and (auth := input_value.get("authorization")):
            first = await present(a, auth)
            if first["status"] != 200:
                return adapter_success({"first": first})
            return adapter_success({"first": first, "replay": await present(b, auth)})
        issued = await a(Request("POST", url))
        if external:
            return adapter_success({"status": issued.status, "challenge": issued.challenge.headers["www-authenticate"]})
        if issued.status != 402:
            return adapter_error("Expected a challenge", "verification_error")
        challenge = Challenge.from_www_authenticate(issued.challenge.headers["www-authenticate"])
        method = tempo_client.charge(
            account=TempoAccount.from_key(TEMPO_CHARGE_PAYER_KEY), rpc_url=input_value["rpcUrl"]
        )
        credential = await method.create_credential(CredentialParams(challenge=challenge))
        if input_value["order"] == "concurrent":
            results = list(await asyncio.gather(present(a, credential), present(b, credential)))
        else:
            results = [await present(a, credential), await present(b, credential)]
    except Exception as exc:
        return adapter_error(str(exc), "verification_error")
    return adapter_success({"results": sorted(results, key=lambda result: result["status"])})


async def tempo_charge_http_node(input_value: dict, calls: list[None]) -> dict:
    """Send one request through pympp's payment-aware client with its real client Tempo
    charge, against the local Tempo node behind the runner's counting proxy at ``rpcUrl``.
    *calls* gets one entry per credential the charge creates."""
    import dataclasses

    from mpp.client import Mpp
    from mpp.methods.tempo import TempoAccount
    from mpp.methods.tempo import client as tempo

    policy = input_value.get("policy") or {}
    options: dict = {}
    if "currencies" in policy:
        options["currencies"] = tuple(policy["currencies"])
    if "maxAtomicAmount" in policy:
        options["max_atomic_amount"] = policy["maxAtomicAmount"]
    if "recipients" in policy:
        options["expected_recipients"] = tuple(policy["recipients"])
    if "mode" in input_value:
        options["mode"] = input_value["mode"]
    method = tempo.charge(
        account=TempoAccount.from_key(TEMPO_CHARGE_PAYER_KEY),
        rpc_url=input_value["rpcUrl"],
        **options,
    )
    create = method.create_credential

    async def counted(params):
        credential = await create(params)
        calls.append(None)
        return credential

    engine = Mpp(
        methods=[dataclasses.replace(method, create_credential=counted)],
        allowed_origins=[url_origin(input_value["url"])],
    )
    async with engine, engine.client() as client:
        response = await client.request(
            input_value["method"], input_value["url"], content=input_value.get("body"), follow_redirects=True
        )
    return {"status": response.status_code, "headers": dict(response.headers), "body": response.text}


def run_adapter_request(request: dict, legacy=run_legacy_subprocess):
    op = request.get("op")
    input_value = request.get("input")
    if op == "mcp.credential.format":
        from mpp.extensions.mcp.types import MCPCredential

        try:
            return adapter_success(MCPCredential.from_dict(input_value).to_meta())
        except (KeyError, TypeError, ValueError):
            return adapter_error("Cannot encode MCP Credential", "format_error")
    if op == "evm.charge.verification":
        try:
            from evm_authorization import evm_verification

            return adapter_success(asyncio.run(evm_verification()))
        except Exception:
            return adapter_error("Unexpected EVM verification outcome", "verification_error")
    if op == "tempo.session.open_node":
        from session_sequence import session_open

        try:
            return adapter_success(asyncio.run(session_open(input_value, TEMPO_CHARGE_PAYER_KEY)))
        except Exception:
            return adapter_error("Cannot inspect session open", "verification_error")
    if op == "tempo.session.access_node":
        from session_sequence import session_access

        try:
            return adapter_success(asyncio.run(session_access(input_value, TEMPO_CHARGE_PAYER_KEY)))
        except Exception:
            return adapter_error("Cannot check channel caller roles", "verification_error")
    if op == "tempo.session.settle_node":
        from session_sequence import session_settle

        try:
            return adapter_success(asyncio.run(session_settle(input_value, TEMPO_CHARGE_PAYER_KEY)))
        except Exception:
            return adapter_error("Cannot simulate session settlement", "verification_error")
    if op == "tempo.session.top_up_node":
        from session_sequence import session_top_up

        try:
            return adapter_success(asyncio.run(session_top_up(input_value, TEMPO_CHARGE_PAYER_KEY)))
        except Exception:
            return adapter_error("Cannot verify session top-up", "verification_error")
    if op == "tempo.session.lifecycle_node":
        from session_sequence import session_lifecycle

        try:
            return adapter_success(asyncio.run(session_lifecycle(input_value, TEMPO_CHARGE_PAYER_KEY)))
        except Exception:
            return adapter_error("Cannot run session lifecycle", "verification_error")
    if op == "tempo.session.sequence":
        from session_sequence import session_sequence

        try:
            return adapter_success(asyncio.run(session_sequence(input_value)))
        except Exception:
            return adapter_error("Cannot run session sequence", "verification_error")
    if op == "tempo.charge.credential":
        return asyncio.run(create_tempo_charge_credential(input_value))
    if op == "tempo.charge.credential_node":
        return asyncio.run(create_tempo_charge_credential_node(input_value))
    if op in ("tempo.charge.race_node", "tempo.charge.server_node"):
        return asyncio.run(tempo_charge_race_node(input_value, external=op == "tempo.charge.server_node"))
    if op == "tempo.charge.http_node":
        if not ENGINE_API:
            return adapter_error("tempo.charge.http_node needs the pympp engine client", "unsupported_operation")
        created: list[None] = []
        try:
            response = adapter_success(asyncio.run(tempo_charge_http_node(input_value, created)))
        except Exception as exc:
            response = adapter_error(str(exc), "http_error")
        response["effects"] = {"credentials": len(created)}
        return response
    if op == "http.payment_request":
        calls: list[None] = []
        try:
            response = adapter_success(asyncio.run(run_http_payment_request(input_value, calls)))
        except Exception as exc:
            response = adapter_error(str(exc), "http_error")
        if input_value.get("observeCredentialCalls"):
            response["credentialCalls"] = len(calls)
        return response
    if op == "tempo.session.voucher_digest":
        from mpp.methods.tempo.session._voucher import voucher_digest

        try:
            return adapter_success(
                voucher_digest(
                    channel_id=input_value["channelId"],
                    cumulative_amount=int(input_value["cumulativeAmount"]),
                    chain_id=input_value["chainId"],
                    escrow=input_value["escrow"],
                )
            )
        except (KeyError, TypeError, ValueError):
            return adapter_error("Invalid voucher input", "format_error")
    if op == "tempo.session.channel_id":
        from mpp.methods.tempo.session._channel import compute_channel_id
        from mpp.methods.tempo.session._protocol import ChannelDescriptor

        try:
            descriptor = ChannelDescriptor(
                payer=input_value["payer"],
                payee=input_value["payee"],
                operator=input_value["operator"],
                token=input_value["token"],
                salt=input_value["salt"],
                authorized_signer=input_value["authorizedSigner"],
                expiring_nonce_hash=input_value["expiringNonceHash"],
            )
            return adapter_success(
                compute_channel_id(descriptor, chain_id=input_value["chainId"], escrow=input_value["escrow"])
            )
        except (ValueError, KeyError, TypeError):
            return adapter_error("Invalid channel descriptor", "format_error")
    if op == "server.verify":
        try:
            return adapter_success(asyncio.run(run_server_verify(input_value)))
        except Exception as exc:
            return adapter_error(str(exc), "verification_error")

    if op == "http.server":
        return adapter_error("http.server needs the pympp >= 0.16 engine", "unsupported_operation")

    command = OP_TO_COMMAND.get(op)
    if command is None:
        return adapter_error(f"Unknown operation: {op}", "unsupported_operation")
    result = legacy(command, command_input_for_request(op, input_value))
    if not result.get("success"):
        return adapter_error(result.get("error", ""), result.get("error_type", "unknown_error"))
    return adapter_success(response_value_for_operation(op, result.get("result")))


def serve():
    """Answer one JSON request per stdin line, for runners that keep the adapter alive."""
    for line in sys.stdin:
        if not line.strip():
            continue
        try:
            response = run_adapter_request(json.loads(line), legacy=run_legacy_in_process)
        except Exception as e:
            response = adapter_error(str(e))
        print(json.dumps(response), flush=True)


def main():
    if len(sys.argv) < 2:
        try:
            request = json.loads(sys.stdin.read())
            if request.get("op") == "http.server" and ENGINE_API:
                serve_http(request.get("input"))
                return
            print(json.dumps(run_adapter_request(request)))
        except Exception as e:
            print(json.dumps(adapter_error(str(e))))
        return

    if sys.argv[1] == "--serve":
        serve()
        return

    run_legacy_command(sys.argv[1], sys.stdin.read())


def run_legacy_command(command: str, input_data: str):
    """Run one legacy command and print its result."""
    input_data = input_data.strip()
    try:
        if command == "parse-www-authenticate":
            challenge = parse_www_authenticate(input_data)
            print(json.dumps(success(challenge_to_dict(challenge))))
        elif command == "parse-authorization":
            credential = parse_authorization(input_data)
            print(json.dumps(success(credential_to_dict(credential))))
        elif command == "parse-receipt":
            receipt = parse_payment_receipt(input_data)
            print(json.dumps(success(receipt_to_dict(receipt))))
        elif command == "format-www-authenticate":
            data = json.loads(input_data)
            if not data.get("id"):
                raise ValueError("id must not be empty")
            challenge = Challenge(
                id=data["id"],
                method=data["method"],
                intent=data["intent"],
                request=data["request"],
                realm=data.get("realm", ""),
                digest=data.get("digest"),
                expires=data.get("expires"),
                description=data.get("description"),
                # pympp's Challenge holds opaque decoded; the wire value is base64url JSON.
                **(
                    {"opaque": json.loads(base64url_decode(data["opaque"]))}
                    if data.get("opaque") is not None
                    else {}
                ),
                **({"header": data["header"]} if data.get("header") is not None else {}),
            )
            result = format_www_authenticate(challenge, data.get("realm", ""))
            print(json.dumps(success(result)))
        elif command == "format-authorization":
            data = json.loads(input_data)
            challenge_data = data.get("challenge", {})
            request_obj = challenge_data.get("request", {})
            request_json = json.dumps(request_obj, separators=(",", ":"))
            request_b64 = base64url_encode(request_json)
            echo = ChallengeEcho(
                id=challenge_data.get("id", ""),
                realm=challenge_data.get("realm", ""),
                method=challenge_data.get("method", ""),
                intent=challenge_data.get("intent", ""),
                request=request_b64,
                expires=challenge_data.get("expires"),
                digest=challenge_data.get("digest"),
                **{
                    key: challenge_data[key]
                    for key in ("opaque", "header")
                    if challenge_data.get(key) is not None
                },
            )
            credential = Credential(
                challenge=echo,
                payload=data.get("payload", {}),
                source=data.get("source"),
            )
            result = format_authorization(credential)
            print(json.dumps(success(result)))
        elif command == "format-receipt":
            data = json.loads(input_data)
            from datetime import datetime, UTC

            ts_str = data.get("timestamp", "")
            ts = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
            receipt = Receipt(
                status=data["status"],
                timestamp=ts,
                reference=data["reference"],
                method=data.get("method", ""),
                external_id=data.get("externalId"),
                subscription_id=data.get("subscriptionId"),
                extra=data.get("extra"),
                extensions={
                    key: value
                    for key, value in data.items()
                    if key not in RECEIPT_BASE_FIELDS
                }
                or None,
            )
            result = format_payment_receipt(receipt)
            print(json.dumps(success(result)))
        elif command == "base64url-encode":
            result = base64url_encode(input_data)
            print(json.dumps(success(result)))
        elif command == "base64url-decode":
            result = base64url_decode(input_data)
            print(json.dumps(success(result)))
        elif command == "generate-challenge-id":
            params = json.loads(input_data)
            result = generate_conformance_challenge_id(
                secret_key=params["secretKey"],
                realm=params.get("realm", ""),
                method=params.get("method", ""),
                intent=params.get("intent", ""),
                request=params.get("request", {}),
                expires=params.get("expires"),
                digest=params.get("digest"),
                header=params.get("header"),
                opaque=params.get("opaque"),
            )
            print(json.dumps(success(result)))
        elif command == "verify-tempo-receipt":
            params = json.loads(input_data)
            print(json.dumps(asyncio.run(verify_tempo_receipt(params))))
        elif command == "verify-tempo-receipt-sequence":
            params = json.loads(input_data)
            print(json.dumps(asyncio.run(verify_tempo_receipt_sequence(params))))
        elif command == "validate-tempo-charge-transaction":
            params = json.loads(input_data)
            print(json.dumps(asyncio.run(validate_tempo_charge_transaction(params))))
        elif command == "verify-tempo-proof":
            params = json.loads(input_data)
            print(json.dumps(asyncio.run(verify_tempo_proof(params))))
        elif command == "verify-stripe-external-id-binding":
            params = json.loads(input_data)
            print(json.dumps(asyncio.run(verify_stripe_external_id_binding(params))))
        elif command == "verify-stripe-charge":
            params = json.loads(input_data)
            print(json.dumps(asyncio.run(verify_stripe_charge(params))))
        elif command == "tempo-proof-typed-data":
            params = json.loads(input_data)
            result = tempo_proof_typed_data(
                account=params["account"],
                chain_id=params["chainId"],
                challenge_id=params["challengeId"],
                realm=params["realm"],
            )
            print(json.dumps(success(result)))
        else:
            print(json.dumps(error(f"Unknown command: {command}")))
    except Exception as e:
        if command.startswith("parse-"):
            error_type = "parse_error"
        elif command.startswith("format-"):
            error_type = "format_error"
        elif command.startswith("base64url-"):
            error_type = "encoding_error"
        elif command.startswith("generate-"):
            error_type = "generation_error"
        else:
            error_type = "unknown_error"
        print(json.dumps(error(str(e), error_type)))



if __name__ == "__main__":
    main()
