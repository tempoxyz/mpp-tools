import asyncio
import base64
import json
import re
import secrets
from contextlib import asynccontextmanager
from dataclasses import replace
from inspect import signature

import httpx
from eth_account import Account
from mpp import Challenge, Credential, parse_www_authenticate
from mpp.methods.tempo import TempoAccount
from mpp.methods.tempo.session import _chain, _channel, _voucher
from mpp.methods.tempo.session import _protocol as protocol
from mpp.methods.tempo.session.client import SessionContext, session
from mpp.methods.tempo.session.server import _store as channel_store
from mpp.methods.tempo.session.server import _verification as verification
from mpp.methods.tempo.session.server import session as server_session
from mpp.runtime import CredentialParams, PaymentRuntime
from mpp.server import Mpp, Request, Response
from mpp.store import MemoryStore
from pydantic import ValidationError


def _session_problem(response: Response) -> str:
    if (
        response.status != 402
        or response.headers.get("payment-receipt") is not None
        or (response.headers.get("content-type") or "").split(";")[0] != "application/problem+json"
    ):
        raise ValueError("Expected HTTP payment problem without a Receipt")
    problem = json.loads(response.body)
    if problem.get("status") != response.status or not all(
        isinstance(problem.get(key), str) and problem[key].strip() for key in ("type", "title")
    ):
        raise ValueError("Expected Problem Details for the refused session action")
    return problem["type"]


def _high_s_twin(good: str) -> str:
    order = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
    s, v = int(good[66:130], 16), int(good[130:], 16)
    if len(good) != 132 or not 0 < s <= order // 2 or v not in (0, 1, 27, 28):
        raise ValueError("Expected canonical signature")
    flipped = 1 - v if v < 2 else 55 - v
    return good[:66] + f"{order - s:064x}{flipped:02x}"


async def session_sequence(data: dict) -> dict:
    """Run each action against one SDK channel and read back the stored accounting."""
    payer, other = Account.create(), Account.create()
    signer = Account.create() if data.get("delegated") else payer
    invalid_signer = payer if data.get("delegated") else other
    zero = "0x" + "00" * 20
    descriptor = protocol.ChannelDescriptor(
        payer=payer.address,
        payee=other.address,
        authorized_signer=signer.address if data.get("delegated") else zero,
        operator=zero,
        token="0x20c0000000000000000000006a37DA5C996874BE",
        salt="0x" + "11" * 32,
        expiring_nonce_hash="0x" + "22" * 32,
    )
    channel_id = _channel.compute_channel_id(descriptor, chain_id=42431)

    class WriteFailure(Exception):
        pass

    class LostAck(Exception):
        pass

    class SessionMemory(MemoryStore):
        fail_write = False
        lose_ack = False

        interleave = None

        # pympp before the AtomicStore interface writes channels through compare_and_set.
        async def compare_and_set(self, key, expected, value):
            # Force a stale compare-and-set after the competing operation commits.
            if self.interleave is not None and key == channel_id.lower():
                run, self.interleave = self.interleave, None
                await run()
                if await super().compare_and_set(key, expected, value):
                    raise RuntimeError("Stale session write succeeded")
                return False
            if self.fail_write and value is not None:
                raise WriteFailure
            committed = await super().compare_and_set(key, expected, value)
            if self.lose_ack and committed and value is not None:
                raise LostAck
            return committed

        # pympp with mppx's AtomicStore interface writes channels through update.
        if hasattr(MemoryStore, "update"):

            async def update(self, key, fn):
                # update is atomic, so the competing operation commits first and fn sees its write.
                if self.interleave is not None and key == channel_id.lower():
                    run, self.interleave = self.interleave, None
                    await run()
                wrote = False

                def apply(current):
                    nonlocal wrote
                    change = fn(current)
                    wrote = change.op == "set" and change.value is not None
                    if self.fail_write and wrote:
                        raise WriteFailure
                    return change

                result = await super().update(key, apply)
                if self.lose_ack and wrote:
                    raise LostAck
                return result

    memory = SessionMemory()
    store = channel_store.from_store(memory)
    await store.update_channel(
        channel_id,
        lambda _: channel_store.ChannelState(
            channel_id=channel_id,
            authorized_signer=signer.address,
            chain_id=42431,
            escrow_contract=protocol.ESCROW_ADDRESS,
            payer=payer.address,
            payee=other.address,
            token=descriptor.token,
            deposit=int(data["deposit"]),
            settled_on_chain=0,
            highest_voucher_amount=0,
            highest_voucher=None,
            spent=0,
            units=0,
            close_requested_at=0,
            finalized=False,
            created_at="2026-01-01T00:00:00Z",
            backend="precompile",
            descriptor=descriptor,
            operator=zero,
            salt=descriptor.salt,
            expiring_nonce_hash=descriptor.expiring_nonce_hash,
        ),
    )

    async def submit(amount, signer, close, high_s):
        sig = _voucher.sign_voucher(signer, channel_id=channel_id, cumulative_amount=amount, chain_id=42431)
        if high_s:
            sig = _high_s_twin(sig)
            digest = _voucher.voucher_digest(channel_id=channel_id, cumulative_amount=amount, chain_id=42431)
            if Account._recover_hash(digest, signature=sig).lower() != signer.address.lower():
                raise ValueError("Invalid high-s control")
        return await verification.verify_and_accept_voucher(
            store=store,
            challenge_id="test",
            channel=await store.get_channel(channel_id),
            voucher=protocol.SignedVoucher(channel_id=channel_id, cumulative_amount=amount, signature=sig),
            channel_state=_chain.ChannelState(deposit=int(data["deposit"]), settled=0, close_requested_at=close),
            chain_id=42431,
            escrow=protocol.ESCROW_ADDRESS,
            min_voucher_delta=int(data.get("minVoucherDelta", "1")),
        )

    def credit(identifier, terms):
        return channel_store.credit_channel(
            store, identifier, int(terms["amount"]), idempotency_key=terms["key"], units=1
        )

    async def interleaved_update(step):
        committed = {}

        async def voucher():
            receipt = await submit(int(step["cumulativeAmount"]), signer, 0, False)
            committed["accepted"] = receipt.accepted_cumulative

        async def debit():
            # Both operations must hit the same lowercase key in SessionMemory.
            upper = "0x" + channel_id[2:].upper()
            result = await channel_store.deduct_from_channel(store, upper, int(step["amount"]))
            committed["charged"] = result.ok and not result.replayed

        memory.interleave, outer = (voucher, debit) if step["action"] == "voucherDuringCharge" else (debit, voucher)
        await outer()
        if memory.interleave is not None or not committed["charged"]:
            raise RuntimeError("Incomplete session interleaving")
        return f"accepted:{committed['accepted']};charged:1"

    results = []
    for step in data["steps"]:
        action = step["action"]
        memory.fail_write = action in ("failCharge", "failVoucher")
        memory.lose_ack = action == "loseChargeAck"
        if action == "invalidPayloads":
            outcome = await _invalid_payloads(step.get("escrow"))
        elif action in ("recover", "negotiate"):
            outcome = await _recover(
                payer, await store.get_channel(channel_id), step.get("change"), negotiate=action == "negotiate"
            )
        elif action == "extensions":
            current = await store.get_channel(channel_id)
            if current is None or current.highest_voucher is None:
                raise RuntimeError("Expected a signed voucher")
            extension = {"futureField": {"amount": "999", "action": "close"}}
            request = protocol.SessionRequest.model_validate(
                {"amount": "1", "unitType": "item", "currency": descriptor.token, "decimals": 0, **extension}
            ).model_dump()
            if request["amount"] != "1" or request["unitType"] != "item" or request["currency"] != descriptor.token:
                raise RuntimeError("Changed session request")
            payload = {
                "action": "voucher",
                "channelId": channel_id,
                "cumulativeAmount": str(current.highest_voucher_amount),
                "signature": current.highest_voucher.signature,
                "descriptor": descriptor.to_wire(),
                **extension,
            }
            parsed = protocol.SessionPayload.model_validate(payload).root.to_wire()
            if any(parsed[key] != payload[key] for key in ("action", "channelId", "cumulativeAmount", "signature")):
                raise RuntimeError("Changed voucher")
            try:
                protocol.SessionPayload.model_validate({**payload, "action": "futureAction"})
            except ValidationError as exc:
                if exc.errors()[0]["type"] != "union_tag_invalid":
                    raise
            else:
                raise RuntimeError("Accepted an unknown action")
            receipt = protocol.create_session_receipt(
                challenge_id="test",
                channel_id=channel_id,
                accepted_cumulative=current.highest_voucher_amount,
                spent=current.spent,
                units=current.units,
            )
            encoded = (
                base64.urlsafe_b64encode(json.dumps({**receipt.to_wire(), **extension}).encode()).decode().rstrip("=")
            )
            if protocol.deserialize_session_receipt(encoded) != receipt:
                raise RuntimeError("Changed session Receipt")
            outcome = "extensionsIgnored;unknownActionRejected"
        elif action == "quoteClose":
            current = await store.get_channel(channel_id)
            if current is None:
                raise RuntimeError("Missing session channel")
            try:
                capture = channel_store.resolve_close_capture_amount(
                    spent=current.spent,
                    cumulative_amount=int(step["amount"]),
                    on_chain_settled=int(step["settled"]),
                    on_chain_deposit=int(step["deposit"]),
                )
                outcome = f"capture:{capture}"
            except (verification.VerificationFailedError, verification.AmountExceedsDepositError) as exc:
                outcome = type(exc).__name__
        elif action == "load":
            change = step.get("change")
            candidate = descriptor
            if change in ("salt", "expiringNonceHash"):
                field = "salt" if change == "salt" else "expiring_nonce_hash"
                candidate = replace(descriptor, **{field: "0x" + "33" * 32})
            elif change in ("operator", "authorizedSigner"):
                field = "operator" if change == "operator" else "authorized_signer"
                candidate = replace(descriptor, **{field: payer.address})
            elif change in ("payer", "payee", "token"):
                candidate = replace(descriptor, **{change: zero})
            try:
                await verification.load_precompile_channel(
                    store=store,
                    channel_id=channel_id,
                    descriptor=candidate,
                    chain_id=4217 if change == "chainId" else 42431,
                    escrow=other.address if change == "escrow" else protocol.ESCROW_ADDRESS,
                    validate_descriptor=True,
                )
                outcome = "loaded"
            except verification.VerificationFailedError as exc:
                outcome = type(exc).__name__
        elif action in ("voucherDuringCharge", "chargeDuringVoucher"):
            outcome = await interleaved_update(step)
        elif action in ("credit", "raceCredit"):
            try:
                upper = "0x" + channel_id[2:].upper()
                attempts = (
                    await asyncio.gather(credit(channel_id, step), credit(upper, step))
                    if action == "raceCredit"
                    else [await credit(channel_id, step)]
                )
                outcome = ";".join(sorted(r.status + (":replayed" if r.replayed else "") for r in attempts))
            except channel_store.IdempotencyKeyConflictError:
                outcome = "conflict"
        elif action in ("charge", "race", "failCharge", "loseChargeAck"):
            amount = int(step["amount"])
            try:
                attempts = await asyncio.gather(
                    *(
                        channel_store.deduct_from_channel(store, channel_id, amount, idempotency_key=step.get("key"))
                        for _ in range(2 if action == "race" else 1)
                    )
                )
                outcome = f"charged:{sum(r.ok and not r.replayed for r in attempts)}"
                if "key" in step:
                    outcome += f";replayed:{sum(r.ok and r.replayed for r in attempts)}"
            except channel_store.IdempotencyKeyConflictError:
                outcome = "conflict"
            except LostAck:
                store = channel_store.StoreChannelStore(memory)
                outcome = "ackLost"
            except WriteFailure:
                outcome = "writeFailed"
        else:
            try:
                receipt = await submit(
                    int(step["amount"]),
                    invalid_signer if action == "wrongSigner" else signer,
                    int(action == "closing"),
                    action == "highS",
                )
                outcome = f"accepted:{receipt.accepted_cumulative}"
            except WriteFailure:
                outcome = "writeFailed"
            except (
                verification.VerificationFailedError,
                verification.AmountExceedsDepositError,
                verification.InvalidSignatureError,
                channel_store.ChannelClosedError,
                channel_store.DeltaTooSmallError,
            ) as exc:
                outcome = type(exc).__name__
        state = await store.get_channel(channel_id)
        if state is None:
            raise RuntimeError("Missing session channel")
        results.append(
            dict(outcome=outcome, highest=str(state.highest_voucher_amount), spent=str(state.spent), units=state.units)
        )
    return {"results": results}


async def _recover(payer, state, change, *, negotiate):
    """Run one fresh client against a local channel-state RPC response."""
    if state is None or state.highest_voucher is None or state.descriptor is None:
        raise RuntimeError("Missing snapshot state")
    descriptor = state.descriptor
    amount = state.highest_voucher_amount + 1
    snapshot = {
        "channelId": state.channel_id,
        "chainId": state.chain_id,
        "escrow": state.escrow_contract,
        "descriptor": descriptor.to_wire(),
        "deposit": str(state.deposit),
        "settled": "0",
        "spent": str(state.spent),
        "acceptedCumulative": str(amount - 1),
        "requiredCumulative": str(amount),
        "highestVoucher": {
            "channelId": state.channel_id,
            "signature": state.highest_voucher.signature,
            "cumulativeAmount": str(amount - 1),
        },
    }
    if change == "salt":
        snapshot["descriptor"]["salt"] = "0x" + "33" * 32
    elif change == "channelId":
        snapshot["channelId"] = "0x" + "44" * 32
    elif change in ("chainId", "escrow"):
        snapshot["channelId"] = _channel.compute_channel_id(
            descriptor,
            chain_id=4217 if change == "chainId" else state.chain_id,
            escrow="0x" + "00" * 20 if change == "escrow" else state.escrow_contract,
        )
    challenge = Challenge(
        id="test",
        realm="example.com",
        method="tempo",
        intent="session",
        request={
            "amount": "1",
            "currency": descriptor.token,
            "recipient": descriptor.payee,
            "unitType": "item",
            "methodDetails": {
                "chainId": state.chain_id,
                "escrowContract": state.escrow_contract,
                "sessionSnapshot": snapshot,
            },
        },
    )
    settled = amount - 1 if change in ("exhausted", "exact", "closing") else 0
    balance = {"empty": 0, "exhausted": settled, "exact": amount, "closing": amount}.get(change, state.deposit)
    closing = int(change == "closing")
    reason = {
        "empty": "closed or not found",
        "closing": "pending close request",
        "exhausted": "exceeds on-chain channel deposit",
    }.get(change)
    reads = signs = 0

    class Buyer(TempoAccount):
        def sign_hash(self, msg_hash):
            nonlocal signs
            signs += 1
            return super().sign_hash(msg_hash)

    def rpc(request):
        nonlocal reads
        body = json.loads(request.content)
        if body["method"] == "eth_chainId":
            return httpx.Response(200, json={"id": body["id"], "jsonrpc": "2.0", "result": hex(state.chain_id)})
        call = body["params"][0]
        if (
            body["method"] == "eth_call"
            and call["to"].lower() == _chain.CONFIGURABLE_ACCOUNT_ADDRESS.lower()
            and call["data"].lower() == _chain.encode_get_config_commitment(payer.address).lower()
        ):
            # A primitive payer has no configurable account commitment.
            return httpx.Response(200, json={"id": body["id"], "jsonrpc": "2.0", "result": "0x" + "00" * 32})
        # getChannelState(bytes32) must target this exact channel.
        reads += 1
        if (
            body["method"] != "eth_call"
            or call["to"].lower() != state.escrow_contract.lower()
            or call["data"].lower() != "0xd18da8b1" + state.channel_id[2:].lower()
        ):
            raise RuntimeError("Unexpected channel read")
        return httpx.Response(
            200,
            json={"id": body["id"], "jsonrpc": "2.0", "result": "0x" + f"{settled:064x}{balance:064x}{closing:064x}"},
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(rpc)) as client:
        buyer = session(
            account=Buyer(payer),
            origin="https://example.com",
            allowed_chain_ids=[state.chain_id],
            http_client=client,
            rpc_url="https://rpc.example.com",
        )
        if negotiate:
            runtime = PaymentRuntime([buyer])

            def offer(version):
                details = {**challenge.request["methodDetails"], "sessionProtocol": version}
                return replace(challenge, id=version, request={**challenge.request, "methodDetails": details})

            unsupported = [offer("v1"), offer("v3")]
            if runtime.challenge_candidates(unsupported) or reads or signs:
                raise RuntimeError("Selected an unsupported protocol")
            selected, method = runtime.match_challenge([*unsupported, offer("v2")])
            credential = await runtime.create_credential(selected, method)
            if credential.challenge.id != "v2":
                raise RuntimeError("Wrong session protocol")
            header = credential.to_authorization()
        else:
            try:
                header = await buyer.create_credential(CredentialParams(challenge=challenge))
            except ValueError as exc:
                if (
                    not change
                    or (reason or "channelId does not match descriptor") not in str(exc)
                    or reads != int(reason is not None)
                    or signs
                ):
                    raise
                return "refused"
    if change and change != "exact":
        raise RuntimeError("Recovered unavailable channel")
    payload = Credential.from_authorization(header).payload
    _check_wire_payload(payload, "voucher", str(amount))
    if (
        reads != 1
        or signs != 1
        or payload["action"] != "voucher"
        or payload["channelId"] != state.channel_id
        or payload["cumulativeAmount"] != str(amount)
        or not _voucher.verify_voucher(
            state.escrow_contract,
            state.chain_id,
            protocol.SignedVoucher(
                channel_id=state.channel_id, cumulative_amount=amount, signature=payload["signature"]
            ),
            payer.address,
        )
    ):
        raise RuntimeError("Invalid recovered voucher")
    return f"recovered:{amount}"


async def _invalid_payloads(escrow: str | None) -> str:
    """Echo each fresh Challenge with a new malformed session payload."""
    account = TempoAccount(Account.create())
    currency = "0x20c0000000000000000000006a37DA5C996874BE"
    calls = 0

    def rpc(request):
        nonlocal calls
        calls += 1
        raise RuntimeError("Unexpected session RPC")

    async with httpx.AsyncClient(transport=httpx.MockTransport(rpc)) as client:
        method = server_session(
            escrow_contract=escrow,
            account=account,
            recipient=account.address,
            currency=currency,
            chain_id=42431,
            http_client=client,
            rpc_url="https://rpc.example.com",
            store=MemoryStore(),
        )
        server = Mpp(methods=[method], realm="example.com", secret_key=secrets.token_hex(32))
        route = server["tempo/session"](amount="0.000001", unitType="item")

        def request(header=None):
            return Request("GET", "https://example.com/paid", headers={"Authorization": header} if header else {})

        start = await route(request())
        if start.status != 402:
            raise ValueError("Expected session challenge")
        challenge = parse_www_authenticate(start.challenge.headers.get("www-authenticate") or "")
        details = challenge.request["methodDetails"]
        expected = escrow or "0x4d50500000000000000000000000000000000000"
        if (
            details.get("sessionProtocol") != "v2"
            or details.get("chainId") != 42431
            or details["escrowContract"].lower() != expected.lower()
        ):
            raise ValueError("Incorrect session challenge domain")
        seen = {challenge.id}
        for action in [None, "unknown", "voucher", "close", "topUp", "open"]:
            header = Credential(
                challenge=challenge.to_echo(), payload={"action": action} if action else {}
            ).to_authorization()
            result = await route(request(header))
            if result.status != 402:
                raise ValueError("Expected refusal")
            response = result.challenge
            if _session_problem(response) != "https://paymentauth.org/problems/invalid-payload":
                raise ValueError("Expected invalid payload problem")
            challenge = parse_www_authenticate(response.headers.get("www-authenticate") or "")
            if (
                challenge.id in seen
                or challenge.realm != "example.com"
                or challenge.method != "tempo"
                or challenge.intent != "session"
                or challenge.request["amount"] != "1"
                or challenge.request["currency"] != currency
                or challenge.request["recipient"] != account.address
                or calls
            ):
                raise ValueError("Expected a fresh challenge for the same terms before RPC")
            seen.add(challenge.id)
        return f"refused:{len(seen) - 1}"


@asynccontextmanager
async def _dev_session(data: dict, key: str):
    url = httpx.URL(data["rpcUrl"])
    if url.scheme != "http" or url.host not in ("localhost", "127.0.0.1", "::1"):
        raise ValueError("Expected loopback RPC")
    chain_id = 1337
    async with httpx.AsyncClient(trust_env=False, follow_redirects=False) as client:
        check = await client.post(url, json={"jsonrpc": "2.0", "method": "eth_chainId", "id": 1, "params": []})
        if check.json()["result"] != "0x539":
            raise ValueError("Expected dev chain")
        buyer = session(
            account=TempoAccount.from_key(key),
            rpc_url=str(url),
            http_client=client,
            allowed_chain_ids=[chain_id],
            auto_swap=False,
        )
        yield buyer, client, str(url)


async def session_open(data: dict, key: str) -> dict:
    """Inspect one session open without broadcasting or returning signed bytes."""
    import rlp
    from eth_utils import keccak

    chain_id = 1337
    async with _dev_session(data, key) as (buyer, _, _):
        details = {"chainId": chain_id, "sessionProtocol": "v2", "escrowContract": protocol.ESCROW_ADDRESS}
        for field in ("operator", "feePayer"):
            if field in data:
                details[field] = data[field]
        challenge = Challenge(
            id="test",
            realm="example.com",
            method="tempo",
            intent="session",
            request={
                "amount": "10",
                "currency": "0x20c0000000000000000000000000000000000000",
                "recipient": "0x" + "22" * 20,
                "unitType": "item",
                "suggestedDeposit": "100",
                "methodDetails": details,
            },
        )
        header = await buyer.create_credential(CredentialParams(challenge=challenge))
    payload = Credential.from_authorization(header).payload
    raw = bytes.fromhex(payload["transaction"].removeprefix("0x"))
    sponsored = data.get("feePayer", False)
    if payload["action"] != "open" or raw[0] != (0x78 if sponsored else 0x76):
        raise ValueError("Expected client open")
    fields = rlp.decode(raw[1:])
    if sponsored:
        # Recover the sender over the placeholder fields, not the sponsor envelope.
        signature = fields.pop()
        sender = Account.from_key(key).address.lower()
        if len(signature) != 65 or "0x" + fields[11].hex() != sender:
            raise ValueError("Expected sponsored open")
        fields[10], fields[11] = b"", bytes(1)
        digest = keccak(bytes([0x76]) + rlp.encode(fields))
        if Account._recover_hash(digest, signature=signature).lower() != sender:
            raise ValueError("Unexpected session sender")
    elif fields[11] != b"" or len(fields[10]) != 20:
        raise ValueError("Expected client-paid fees")
    if int.from_bytes(fields[0], "big") != chain_id:
        raise ValueError("Unexpected transaction")
    [(to, value, call)] = fields[4]
    # open(address,address,address,uint96,bytes32,address): operator is the second ABI word.
    if "0x" + to.hex() != protocol.ESCROW_ADDRESS.lower() or value or len(call) != 196 or call[:4].hex() != "edc53b00":
        raise ValueError("Expected channel open")
    descriptor = protocol.ChannelDescriptor.from_wire(payload["descriptor"])
    channel_id = _channel.compute_channel_id(descriptor, chain_id=chain_id, escrow=protocol.ESCROW_ADDRESS)
    return {
        "operator": descriptor.operator.lower(),
        "callOperator": "0x" + call[48:68].hex(),
        "feeToken": "0x" + fields[10].hex(),
        "channelBound": payload["channelId"] == channel_id,
    }


def _check_wire_payload(payload: dict, action: str, amount: str) -> None:
    """Require v2 wire fields before a successful route can mask missing values."""

    def encoded(value, *sizes: int) -> bool:
        return (
            isinstance(value, str)
            and re.fullmatch(r"0x(?:[a-fA-F0-9]{2})+", value) is not None
            and (not sizes or (len(value) - 2) // 2 in sizes)
        )

    descriptor = payload["descriptor"]
    if payload["action"] != action or not encoded(payload["channelId"], 32) or not isinstance(descriptor, dict):
        raise ValueError("Invalid v2 session identity")
    for field in ("payer", "payee", "token", "operator", "authorizedSigner"):
        if not encoded(descriptor.get(field), 20):
            raise ValueError("Invalid descriptor address")
    if not encoded(descriptor.get("salt"), 32) or not encoded(descriptor.get("expiringNonceHash"), 32):
        raise ValueError("Invalid descriptor hash")
    if action in ("open", "topUp") and (payload["type"] != "transaction" or not encoded(payload["transaction"])):
        raise ValueError("Invalid session transaction")
    if action == "topUp":
        if payload["additionalDeposit"] != amount:
            raise ValueError("Unexpected top-up amount")
    elif payload["cumulativeAmount"] != amount or not encoded(payload["signature"], 64, 65):
        raise ValueError("Unexpected voucher amount or invalid signature")


def _altered_channels(payload: dict) -> list[dict]:
    wrong_address = Account.create().address
    wrong_hash = "0x" + "ab" * 32
    changed = [
        {k: v for k, v in payload.items() if k != "descriptor"},
        {**payload, "channelId": wrong_hash},
    ]
    if payload["action"] == "open":
        changed.append({**payload, "authorizedSigner": wrong_address})
    for field in ("payer", "payee", "token", "operator", "authorizedSigner", "salt", "expiringNonceHash"):
        wrong = wrong_hash if field in ("salt", "expiringNonceHash") else wrong_address
        changed.append({**payload, "descriptor": {**payload["descriptor"], field: wrong}})
    return changed


@asynccontextmanager
async def _funded_session(data: dict, key: str, *, check_open: bool = False):
    async with _dev_session(data, key) as (buyer, client, url):
        payee = Account.create()
        recipient = TempoAccount(payee)
        method = server_session(
            account=recipient,
            recipient=recipient.address,
            chain_id=1337,
            currency="0x20c0000000000000000000000000000000000000",
            rpc_url=url,
            http_client=client,
            store=MemoryStore(),
        )
        server = Mpp(methods=[method], realm="example.com", secret_key=secrets.token_hex(32))
        route = server["tempo/session"](amount="0.00001", unitType="item", suggestedDeposit="0.0001")

        def request(header=None):
            return Request("GET", "https://example.com/paid", headers={"Authorization": header} if header else {})

        async def challenge():
            result = await route(request())
            if result.status != 402:
                raise ValueError("Expected a session challenge")
            return parse_www_authenticate(result.challenge.headers["www-authenticate"])

        first = await challenge()
        header = await buyer.create_credential(CredentialParams(challenge=first))
        decoded = Credential.from_authorization(header)
        if decoded.challenge != first.to_echo():
            raise ValueError("Expected the opening Challenge echo")
        payload = decoded.payload
        _check_wire_payload(payload, "open", "10")
        if check_open:
            for mutation in _altered_channels(payload):
                refused = await route(request(replace(decoded, payload=mutation).to_authorization()))
                if refused.status != 402:
                    raise ValueError("Expected session refusal")
                _session_problem(refused.challenge)
                state = await _chain.get_channel_state(url, payload["channelId"], client=client)
                if state.deposit != 0:
                    raise ValueError("Refused open funded the channel")
        result = await route(request(header))
        if payload["action"] != "open" or result.status != 200:
            raise ValueError("Expected a successful open")
        response = result.with_receipt(Response(body=b"paid content"))
        receipt = protocol.deserialize_session_receipt(response.headers["Payment-Receipt"])
        if (
            response.status != 200
            or response.body != b"paid content"
            or receipt.status != "success"
            or receipt.challenge_id != first.id
            or receipt.channel_id != payload["channelId"]
            or receipt.reference != payload["channelId"]
            or receipt.spent != "10"
            or receipt.accepted_cumulative != "10"
            or receipt.units != 1
        ):
            raise ValueError("Unexpected paid open response")
        if check_open:
            resume = server["tempo/session"](amount="0.000007", unitType="item", channelId=payload["channelId"])
            result = await resume(request())
            if result.status != 402 or "Payment-Receipt" in result.challenge.headers:
                raise ValueError("Expected recovery challenge")
            terms = parse_www_authenticate(result.challenge.headers["www-authenticate"]).request
            details = terms["methodDetails"]
            snapshot = details["sessionSnapshot"]
            if (
                terms["amount"] != "7"
                or terms["currency"] != first.request["currency"]
                or terms["recipient"] != recipient.address
                or details["chainId"] != 1337
                or details["escrowContract"] != protocol.ESCROW_ADDRESS
                or snapshot["chainId"] != 1337
                or snapshot["escrow"] != details["escrowContract"]
                or snapshot["channelId"] != payload["channelId"]
                or any(snapshot["descriptor"][k].lower() != v.lower() for k, v in payload["descriptor"].items())
                or snapshot["spent"] != "10"
                or snapshot["acceptedCumulative"] != "10"
                or snapshot["settled"] != "0"
                or snapshot["deposit"] != "100"
                or snapshot["requiredCumulative"] != "17"
            ):
                raise ValueError("Unexpected recovery terms or snapshot")

            opened = protocol.ChannelDescriptor.from_wire(payload["descriptor"])
            chain = await _chain.get_channel(url, opened, client=client)
            signer = chain.descriptor.authorized_signer
            if signer == "0x" + "00" * 20:
                signer = chain.descriptor.payer
            if chain.state.deposit != 100 or signer.lower() != Account.from_key(key).address.lower():
                raise ValueError("Unexpected on-chain voucher signer")

            async def voucher(amount: str, offer: Challenge):
                context = SessionContext(
                    action="voucher",
                    channel_id=payload["channelId"],
                    descriptor=opened,
                    cumulative_amount_raw=amount,
                )
                signed = await buyer.create_credential(CredentialParams(challenge=offer, context=context))
                _check_wire_payload(Credential.from_authorization(signed).payload, "voucher", amount)
                return signed

            offer = await challenge()
            signed = await voucher("50", offer)
            good = Credential.from_authorization(signed)
            # Keep the descriptor and amount fixed. The payee cannot sign for the payer.
            signature = _voucher.sign_voucher(
                payee, channel_id=payload["channelId"], cumulative_amount=50, chain_id=1337
            )
            wrong = replace(good, payload={**good.payload, "signature": signature})
            refused = await route(request(wrong.to_authorization()))
            if refused.status != 402:
                raise ValueError("Expected wrong signer rejection")
            _session_problem(refused.challenge)
            paid = await route(request(signed))
            if paid.status != 200:
                raise ValueError("Expected voucher acceptance")
            reply = paid.with_receipt(Response(body=b"paid content"))
            current = protocol.deserialize_session_receipt(reply.headers["Payment-Receipt"])
            if (
                reply.status != 200
                or current.status != "success"
                or current.channel_id != payload["channelId"]
                or current.challenge_id != offer.id
                or current.accepted_cumulative != "50"
                or current.spent != "20"
                or current.units != 2
            ):
                raise ValueError("Unexpected voucher receipt")
            # 49 still covers another item. Reject it because it is below 50.
            stale = await route(request(await voucher("49", await challenge())))
            if stale.status != 402:
                raise ValueError("Expected stale voucher rejection")
            _session_problem(stale.challenge)
        yield buyer, client, url, payload, route, request, challenge, first


async def session_top_up(data: dict, key: str) -> dict:
    """Check the top-up management response and read back each deposit on the dev chain."""
    import rlp
    from eth_utils import keccak

    async with _funded_session(data, key) as (buyer, client, url, payload, route, request, challenge, first):
        cid = payload["channelId"]

        async def deposit():
            return str((await _chain.get_channel_state(url, cid, client=client)).deposit)

        deposits = [await deposit()]
        fresh = await challenge()
        context = SessionContext(
            action="topUp",
            descriptor=protocol.ChannelDescriptor.from_wire(payload["descriptor"]),
            channel_id=cid,
            additional_deposit_raw="17",
        )
        top = await buyer.create_credential(CredentialParams(challenge=fresh, context=context))
        decoded = Credential.from_authorization(top)
        _check_wire_payload(decoded.payload, "topUp", "17")
        if decoded.payload["channelId"] != cid:
            raise ValueError("Wrong top-up channel")
        if fresh.id == first.id or decoded.challenge != fresh.to_echo():
            raise ValueError("Expected a fresh top-up Challenge echo")
        # Keep the signed transaction fixed, then retry the original after all refusals.
        for mutation in _altered_channels(decoded.payload):
            refused = await route(request(replace(decoded, payload=mutation).to_authorization()))
            if refused.status != 402:
                raise ValueError("Expected session refusal")
            _session_problem(refused.challenge)
            if await deposit() != deposits[0]:
                raise ValueError("Refused top-up changed the deposit")
        unknown = replace(decoded, challenge=replace(decoded.challenge, id="unknown")).to_authorization()
        refusal = await route(request(unknown))
        if refusal.status != 402:
            raise ValueError("Expected session refusal")
        _session_problem(refusal.challenge)
        replacement = parse_www_authenticate(refusal.challenge.headers["www-authenticate"])
        deposits.append(await deposit())
        result = await route(request(top))
        if result.status != 200:
            raise ValueError("Expected top-up acceptance")
        response = result.with_receipt(Response(body="protected content"))
        if response.status != 204 or response.body:
            raise ValueError("Expected an empty top-up response")
        receipt = protocol.deserialize_session_receipt(response.headers["Payment-Receipt"])
        if receipt.status != "success" or receipt.channel_id != cid or receipt.challenge_id != fresh.id:
            raise ValueError("Unexpected top-up receipt")
        deposits.append(await deposit())
        # Look up the exact bytes from each Credential, not a server-provided transaction ID.
        for wire in (payload, decoded.payload):
            raw = bytes.fromhex(wire["transaction"].removeprefix("0x"))
            fields = rlp.decode(raw[1:])
            tx_hash = "0x" + keccak(raw).hex()
            mined = await _chain._rpc(url, "eth_getTransactionReceipt", [tx_hash], client)
            if (
                raw[0] != 0x76
                or "0x" + fields[10].hex() != first.request["currency"]
                or fields[11] != b""
                or mined["status"] != "0x1"
                or mined["transactionHash"] != tx_hash
                or mined["from"].lower() != Account.from_key(key).address.lower()
                or int(mined["gasUsed"], 16) * int(mined["effectiveGasPrice"], 16) <= 0
            ):
                raise ValueError("Expected the client-paid transaction to execute unchanged")
        # Inspect a new sponsored offer locally. Never submit its signed envelope.
        offer = await challenge()
        offer.request["methodDetails"]["feePayer"] = True
        signed = await buyer.create_credential(CredentialParams(challenge=offer, context=context))
        sender_matches = _top_up_sender_matches(Credential.from_authorization(signed).payload, cid, key)
        if await deposit() != deposits[-1]:
            raise ValueError("Unexpected deposit change")
        reopened = await _cancel_pending_close(
            url, client, key, cid, protocol.ChannelDescriptor.from_wire(payload["descriptor"])
        )
        return {
            "reopenedDeposit": str(reopened),
            "deposits": deposits,
            "senderMatches": sender_matches,
            "status": response.status,
            "freshChallenge": replacement.id != fresh.id,
        }


def _top_up_sender_matches(payload: dict, cid: str, key: str) -> list[bool]:
    import rlp
    from eth_utils import keccak

    raw = bytes.fromhex(payload["transaction"].removeprefix("0x"))
    if (
        payload["action"] != "topUp"
        or payload["channelId"] != cid
        or payload["additionalDeposit"] != "17"
        or raw[0] != 0x78
    ):
        raise ValueError("Expected sponsored top-up")
    fields = rlp.decode(raw[1:])
    sender = Account.from_key(key).address.lower()
    signature = fields.pop()
    if len(signature) != 65 or int.from_bytes(fields[0], "big") != 1337 or "0x" + fields[11].hex() != sender:
        raise ValueError("Unexpected top-up sender or chain")
    [(to, value, call)] = fields[4]
    if (
        "0x" + to.hex() != protocol.ESCROW_ADDRESS.lower()
        or value
        or len(call) != 260
        or call[:4].hex() != "dc48471e"
        or int.from_bytes(call[-32:], "big") != 17
    ):
        raise ValueError("Unexpected top-up call")

    def matches(domain: int, token: bytes, payer: bytes) -> bool:
        inputs = fields.copy()
        inputs[10], inputs[11] = token, payer
        digest = keccak(bytes([domain]) + rlp.encode(inputs))
        return Account._recover_hash(digest, signature=signature).lower() == sender

    token = bytes.fromhex("20c0000000000000000000000000000000000000")
    return [
        matches(0x76, b"", bytes(1)),
        matches(0x78, b"", bytes(1)),
        matches(0x76, b"", b""),
        matches(0x76, token, bytes(1)),
    ]


async def _cancel_pending_close(url, client, key, cid, descriptor):
    """Use a separate payer-funded top-up during the close grace period."""
    from eth_utils import keccak

    account = TempoAccount.from_key(key)
    token = descriptor.token
    close = await _chain.request_close_on_chain(url, account, descriptor, fee_token=token, client=client)
    await _chain.wait_for_successful_receipt(url, close, client=client)
    pending = await _chain.get_channel_state(url, cid, client=client)
    if pending.close_requested_at <= 0 or pending.deposit != 117:
        raise ValueError("Expected pending close")
    signed = await _chain.build_top_up_transaction(
        account, descriptor, 19, rpc_url=url, chain_id=1337, fee_token=token, client=client
    )
    result = await _chain.broadcast_top_up_transaction(
        url,
        serialized_transaction=signed,
        additional_deposit=19,
        chain_id=1337,
        descriptor=descriptor,
        escrow_contract=protocol.ESCROW_ADDRESS,
        expected_channel_id=cid,
        expected_currency=token,
        client=client,
    )
    mined = await _chain.wait_for_successful_receipt(url, result.tx_hash, client=client)
    topic = "0x" + keccak(text="CloseRequestCancelled(bytes32,address,address)").hex()
    events = [
        log
        for log in mined["logs"]
        if log["address"].lower() == protocol.ESCROW_ADDRESS.lower() and log["topics"][:2] == [topic, cid]
    ]
    after = await _chain.get_channel_state(url, cid, client=client)
    if after.close_requested_at != 0 or len(events) != 1:
        raise ValueError("Expected close cancellation")
    return after.deposit


async def session_settle(data: dict, key: str) -> list[str]:
    """Simulate settlement and accept only the specific InvalidSignature revert for negative controls."""
    from mpp.methods.tempo.session import _abi

    async with _funded_session(data, key) as (_, client, url, payload, *_rest):
        cid = payload["channelId"]
        descriptor = protocol.ChannelDescriptor.from_wire(payload["descriptor"])
        account = Account.from_key(key)

        def sign(signer=account, chain_id=1337, escrow=protocol.ESCROW_ADDRESS):
            return _voucher.sign_voucher(signer, channel_id=cid, cumulative_amount=12, chain_id=chain_id, escrow=escrow)

        good = sign()
        twin = _high_s_twin(good)
        digest = _voucher.voucher_digest(channel_id=cid, cumulative_amount=12, chain_id=1337)
        if Account._recover_hash(digest, signature=twin).lower() != account.address.lower():
            raise ValueError("Invalid high-s control")
        before = await _chain.get_channel_state(url, cid, client=client)
        outcomes = []

        async def simulate(descriptor, sig):
            call = {
                "to": protocol.ESCROW_ADDRESS,
                "from": descriptor.payee,
                "data": _abi.encode_close(descriptor, 12, 12, sig)
                if data.get("action") == "close"
                else _abi.encode_settle(descriptor, 12, sig),
            }
            response = await client.post(
                url, json={"method": "eth_call", "params": [call, "latest"], "jsonrpc": "2.0", "id": 1}
            )
            response.raise_for_status()
            body = response.json()
            if body.get("result") == "0x" and "error" not in body:
                outcomes.append("accepted")
            elif body.get("error", {}).get("data") == "0x8baa579f" and "result" not in body:
                outcomes.append("invalidSignature")
            else:
                raise ValueError("Unexpected settlement failure")

        for sig in [good, twin, sign(Account.create()), sign(chain_id=1338), sign(escrow=descriptor.payee)]:
            await simulate(descriptor, sig)
        after = await _chain.get_channel_state(url, cid, client=client)
        if before != after:
            raise ValueError("Simulation changed channel")
        delegate = Account.create()
        for authorized in ["0x" + "00" * 20, delegate.address]:
            raw, channel, channel_id = await _chain.build_open_transaction(
                TempoAccount.from_key(key),
                rpc_url=url,
                payee=descriptor.payee,
                token=descriptor.token,
                fee_token=descriptor.token,
                deposit=100,
                chain_id=1337,
                authorized_signer=authorized,
                client=client,
            )
            if (
                channel.authorized_signer.lower() != authorized.lower()
                or channel.payer.lower() != account.address.lower()
            ):
                raise ValueError("Unexpected channel signer")
            tx = await _chain.send_raw_transaction(url, raw, client=client)
            await _chain.wait_for_successful_receipt(url, tx, client=client)
            for signer in [account, delegate]:
                sig = _voucher.sign_voucher(signer, channel_id=channel_id, cumulative_amount=12, chain_id=1337)
                await simulate(channel, sig)
            state = await _chain.get_channel_state(url, channel_id, client=client)
            if state.deposit != 100 or state.settled != 0:
                raise ValueError("Unexpected channel state")
        return outcomes


async def session_access(data: dict, key: str) -> dict:
    """Keep calldata fixed while varying the caller on a channel without an operator."""
    from mpp.methods.tempo.session import _abi

    async with _funded_session(data, key, check_open=True) as (_, client, url, payload, *_rest):
        cid = payload["channelId"]
        descriptor = protocol.ChannelDescriptor.from_wire(payload["descriptor"])
        if descriptor.operator != "0x" + "00" * 20:
            raise ValueError("Expected a channel without an operator")
        sig = _voucher.sign_voucher(Account.from_key(key), channel_id=cid, cumulative_amount=12, chain_id=1337)
        calls = {
            "settle": _abi.encode_settle(descriptor, 12, sig),
            "close": _abi.encode_close(descriptor, 12, 12, sig),
            "topUp": _abi.encode_top_up(descriptor, 19),
            "requestClose": _abi.encode_request_close(descriptor),
        }
        callers = [descriptor.payer, descriptor.payee, Account.create().address]
        before = await _chain.get_channel_state(url, cid, client=client)

        if before.deposit != 100 or before.settled != 0:
            raise ValueError("Expected a funded channel after retry")

        async def check(calldata, timestamp=None, accounts=callers):
            row = []
            for caller in accounts:
                call = {"to": protocol.ESCROW_ADDRESS, "from": caller, "data": calldata}
                params = [call, "latest"]
                if timestamp is not None:
                    params.extend([{}, {"time": hex(timestamp)}])
                response = await client.post(
                    url, json={"method": "eth_call", "params": params, "jsonrpc": "2.0", "id": 1}
                )
                response.raise_for_status()
                body = response.json()
                if body.get("result") == "0x" and "error" not in body:
                    row.append("accepted")
                elif "result" not in body and body["error"]["code"] == 3:
                    row.append(
                        {
                            "0x32d2c1a3": "AmountNotIncreasing",
                            "0xc91833a1": "CaptureAmountInvalid",
                            "0xbd0d7138": "AmountExceedsDeposit",
                            "0x02b81e29": "closeNotReady",
                            "0x1435e357": "notPayer",
                            "0x626a2a3d": "notPayeeOrOperator",
                        }[body["error"]["data"]]
                    )
                else:
                    raise ValueError("Unexpected channel refusal")
            return row

        results = {name: await check(calldata) for name, calldata in calls.items()}
        results["captureBounds"] = []
        for limit, capture in [(12, 13), (100, 100), (101, 100), (101, 101)]:
            proof = _voucher.sign_voucher(Account.from_key(key), channel_id=cid, cumulative_amount=limit, chain_id=1337)
            calldata = _abi.encode_close(descriptor, limit, capture, proof)
            results["captureBounds"].extend(await check(calldata, accounts=[descriptor.payee]))
        results["settleBounds"] = []
        for limit in [0, 1, 100, 101, (1 << 96) - 1]:
            proof = _voucher.sign_voucher(Account.from_key(key), channel_id=cid, cumulative_amount=limit, chain_id=1337)
            calldata = _abi.encode_settle(descriptor, limit, proof)
            results["settleBounds"].extend(await check(calldata, accounts=[descriptor.payee]))
        if await _chain.get_channel_state(url, cid, client=client) != before:
            raise ValueError("Simulation changed channel")
        grace_call = {"to": protocol.ESCROW_ADDRESS, "data": "0x" + _abi.SELECTORS["CLOSE_GRACE_PERIOD"].hex()}
        grace = int(await _chain._rpc(url, "eth_call", [grace_call, "latest"], client), 16)
        if grace != 900:
            raise ValueError("Expected the documented 900-second dev escrow grace period")
        tx = await _chain.request_close_on_chain(
            url, TempoAccount.from_key(key), descriptor, fee_token=descriptor.token, client=client
        )
        await _chain.wait_for_successful_receipt(url, tx, client=client)
        pending = await _chain.get_channel_state(url, cid, client=client)
        if pending.close_requested_at <= 0:
            raise ValueError("Expected a pending close")
        deadline = pending.close_requested_at + grace
        # Both functions take just the descriptor. Replace the selector, not the arguments.
        withdraw = "0x" + _abi.SELECTORS["withdraw"].hex() + calls["requestClose"][10:]
        for name, offset in [("withdrawBefore", -1), ("withdrawAt", 0), ("withdrawAfter", 1)]:
            results[name] = await check(withdraw, deadline + offset)
        if await _chain.get_channel_state(url, cid, client=client) != pending:
            raise ValueError("Withdrawal simulation changed channel")

    # Use a fresh active channel, not the one awaiting unilateral withdrawal.
    async with _funded_session(data, key) as (buyer, client, url, payload, route, request, challenge, _):
        cid = payload["channelId"]
        descriptor = protocol.ChannelDescriptor.from_wire(payload["descriptor"])
        active = await _chain.get_channel_state(url, cid, client=client)
        if active.deposit != 100 or active.close_requested_at != 0:
            raise ValueError("Expected an active channel")
        # The local payee submits the close and pays the transaction fee.
        call = "0xa9059cbb" + descriptor.payee[2:].zfill(64) + format(10_000_000, "064x")
        signed, _ = await _chain._build_signed_transaction(
            TempoAccount.from_key(key),
            [(descriptor.token, call)],
            rpc_url=url,
            chain_id=1337,
            fee_token=descriptor.token,
            awaiting_fee_payer=False,
            root_account=None,
            valid_before=None,
            valid_after=None,
            client=client,
        )
        tx = await _chain.send_raw_transaction(url, _chain._serialize_client_transaction(signed, False), client=client)
        await _chain.wait_for_successful_receipt(url, tx, client=client)

        async def balance():
            call = {"to": descriptor.token, "data": "0x70a08231" + descriptor.payer[2:].zfill(64)}
            return int(await _chain._rpc(url, "eth_call", [call, "latest"], client), 16)

        offer = await challenge()
        start = await balance()
        context = SessionContext(action="close", channel_id=cid, descriptor=descriptor, cumulative_amount_raw="30")
        close = await buyer.create_credential(CredentialParams(challenge=offer, context=context))
        decoded = Credential.from_authorization(close)
        _check_wire_payload(decoded.payload, "close", "30")
        if decoded.payload["channelId"] != cid:
            raise ValueError("Wrong close channel")
        for mutation in _altered_channels(decoded.payload):
            refused = await route(request(replace(decoded, payload=mutation).to_authorization()))
            if refused.status != 402:
                raise ValueError("Expected session refusal")
            _session_problem(refused.challenge)
            if await _chain.get_channel_state(url, cid, client=client) != active:
                raise ValueError("Refused close changed the channel")
        accepted = await route(request(close))
        if accepted.status != 200 or (await _chain.get_channel_state(url, cid, client=client)).deposit != 0:
            raise ValueError("Expected the original close to release the deposit")
        response = accepted.with_receipt(Response(body="protected content"))
        receipt = protocol.deserialize_session_receipt(response.headers["Payment-Receipt"])
        if (
            response.status != 204
            or response.body
            or receipt.status != "success"
            or receipt.channel_id != cid
            or receipt.challenge_id != offer.id
            or receipt.units != 1
            or receipt.spent != "10"
            or receipt.accepted_cumulative != "30"
            or await balance() - start != 90
        ):
            raise ValueError("Expected capture of spent units only and return of unused funds")
        return results


# The fixed payee of tempo.session.lifecycle_node: the dev chain's second funded account.
LIFECYCLE_PAYEE_KEY = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d"


async def session_lifecycle(data: dict, key: str) -> dict:
    """Drive one channel through the SDK's session manager against its own session server.

    The manager opens with the deposit, pays each request with a voucher, tops up
    automatically and closes; its transport hands each request to the server's route.
    """
    from decimal import Decimal

    from mpp.methods.tempo.session.client import session_manager

    def units(raw: str) -> str:
        return str(Decimal(int(raw)).scaleb(-6))

    async with _dev_session(data, key) as (_, client, url):
        payee = TempoAccount.from_key(LIFECYCLE_PAYEE_KEY)
        method = server_session(
            account=payee,
            recipient=payee.address,
            chain_id=1337,
            currency="0x20c0000000000000000000000000000000000000",
            rpc_url=url,
            http_client=client,
            store=MemoryStore(),
        )
        server = Mpp(methods=[method], realm="127.0.0.1", secret_key=secrets.token_hex(32))
        route = server["tempo/session"](
            amount=units(data["price"]), unitType="request", suggestedDeposit=units(data["deposit"])
        )
        top_ups = 0

        class Server(httpx.AsyncBaseTransport):
            async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
                nonlocal top_ups
                body = await request.aread()
                result = await route(Request(request.method, str(request.url), request.headers, body or None))
                if result.status == 402:
                    response = result.challenge
                else:
                    authorization = request.headers.get("authorization")
                    if authorization and Credential.from_authorization(authorization).payload.get("action") == "topUp":
                        top_ups += 1
                    response = result.with_receipt(Response(body=b"paid"))
                return httpx.Response(response.status, headers=response.headers, content=response.body or b"")

        voucher_amounts: list[str] = []
        # pympp after 0.34 pays only allowed origins; 0.34 takes no such option here.
        takes_origins = "allowed_origins" in signature(session_manager).parameters
        origins = {"allowed_origins": ["http://127.0.0.1"]} if takes_origins else {}
        async with session_manager(
            account=TempoAccount.from_key(key),
            top_up_amount=units(data["topUp"]),
            allowed_chain_ids=[1337],
            rpc_url=url,
            http_client=client,
            transport=Server(),
            **origins,
        ) as manager:
            for _ in range(data["requests"]):
                response = await manager.fetch("http://127.0.0.1/paid")
                if response.status_code != 200 or response.receipt is None or response.receipt.status != "success":
                    break
                voucher_amounts.append(response.receipt.accepted_cumulative)
            channel_id = manager.channel_id
            receipt = await manager.close()
        state = await _chain.get_channel_state(url, channel_id, client=client) if channel_id else None
        return {
            "accepted": len(voucher_amounts),
            "topUps": top_ups,
            "voucherAmounts": voucher_amounts,
            "closed": receipt is not None and receipt.status == "success" and state is not None and state.deposit == 0,
        }
