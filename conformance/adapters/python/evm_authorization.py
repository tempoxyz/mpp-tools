"""Exercise the native EVM payment route without a network or persistent key."""

import re
import secrets
import time
from dataclasses import replace
from typing import Any

from eth_account import Account
from mpp import parse_authorization, parse_payment_receipt, parse_www_authenticate
from mpp.methods.evm.client import AuthorizationConfig, CredentialParams, charge
from mpp.methods.evm.server import charge as seller
from mpp.server import Mpp, Request, Response
from mpp.store import MemoryStore

_TYPES = {
    "TransferWithAuthorization": [
        {"name": "from", "type": "address"},
        {"name": "to", "type": "address"},
        {"name": "value", "type": "uint256"},
        {"name": "validAfter", "type": "uint256"},
        {"name": "validBefore", "type": "uint256"},
        {"name": "nonce", "type": "bytes32"},
    ]
}


async def evm_verification() -> dict[str, list[str]]:
    """Keep the same route and original Credential through five refused payments."""
    token = "0x" + "11" * 20
    recipient = "0x" + "22" * 20
    domain: AuthorizationConfig = {"name": "Test USD", "version": "2"}
    calls = 0

    async def settle(*args: Any, **kwargs: Any) -> str:
        nonlocal calls
        calls += 1
        return "test-settlement"

    method = seller(
        currency=token,
        chain_id=8453,
        decimals=6,
        authorization=domain,
        recipient=recipient,
        settle=settle,
        store=MemoryStore(),
    )
    server = Mpp(methods=[method], realm="shop.example", secret_key=secrets.token_hex(32))
    route = server["evm/charge"](amount="1")

    def request(header: str | None = None) -> Request:
        return Request("GET", "https://shop.example/data", headers={"Authorization": header} if header else {})

    start = await route(request())
    if start.status != 402:
        raise ValueError("Expected initial Challenge")
    challenge = parse_www_authenticate(start.challenge.headers.get("www-authenticate") or "")
    terms = challenge.request
    if (
        challenge.method != "evm"
        or challenge.intent != "charge"
        or terms["amount"] != "1000000"
        or terms["currency"] != token
        or terms["recipient"] != recipient
        or terms["methodDetails"]["chainId"] != 8453
    ):
        raise ValueError("Unexpected EVM terms")
    signer = Account.create()
    client = charge(currency=token, chain_id=8453, decimals=6, authorization=domain, account=signer)
    header = await client.create_credential(CredentialParams(challenge=challenge))
    credential = parse_authorization(header)
    events = []
    now = int(time.time())
    original = credential.payload
    if (
        credential.challenge != challenge.to_echo()
        or original["type"] != "authorization"
        or original["from"].lower() != signer.address.lower()
        or original["to"] != recipient
        or original["value"] != terms["amount"]
        or not re.fullmatch(r"[0-9]+", original["validAfter"])
        or not re.fullmatch(r"[0-9]+", original["validBefore"])
        or not int(original["validAfter"]) < now < int(original["validBefore"])
        or not re.fullmatch(r"0x[0-9a-fA-F]{130}", original["signature"])
    ):
        raise ValueError("Unexpected EVM authorization")
    for name, delta in {
        "recipient": {"to": token},
        "amount": {"value": "1000001"},
        "future": {"validAfter": str(now + 60)},
        "expired": {"validBefore": str(now - 1)},
        "signer": {},
    }.items():
        payload = {**credential.payload, **delta}
        message = {k: payload[k] for k in ("from", "to", "nonce")}
        message.update({k: int(payload[k]) for k in ("value", "validAfter", "validBefore")})
        account = Account.create() if name == "signer" else signer
        signed = account.sign_typed_data(
            domain_data={**domain, "chainId": 8453, "verifyingContract": token},
            message_types=_TYPES,
            message_data=message,
        )
        payload["signature"] = "0x" + signed.signature.hex().removeprefix("0x")
        result = await route(request(replace(credential, payload=payload).to_authorization()))
        if result.status != 402 or result.challenge.headers.get("payment-receipt") is not None:
            raise ValueError("Expected refusal without Receipt")
        retry = parse_www_authenticate(result.challenge.headers.get("www-authenticate") or "")
        if retry.method != "evm" or retry.intent != "charge":
            raise ValueError("Expected EVM retry Challenge")
        events.append(f"{name}:402:{calls}")
    paid = await route(request(header))
    if paid.status != 200:
        raise ValueError("Expected recovery")
    response = paid.with_receipt(Response.json({"ok": True}))
    receipt = parse_payment_receipt(response.headers.get("payment-receipt") or "")
    if receipt.method != "evm" or receipt.status != "success" or receipt.reference != "test-settlement":
        raise ValueError("Invalid settlement Receipt")
    events.append(f"valid:200:{calls}")
    return {"events": events}
