"""A local Tempo dev node for client-side Tempo charge vectors.

`tempo.charge.credential_node` scenarios need a chain: the SDK's client
prepares, signs and, in push mode, broadcasts a real transaction. The runner
starts one dev node (docker, as tempo-conformance does), passes its RPC URL to
the adapter, and turns the credential the adapter returns into a view every
SDK can match: the credential type and source, and the decoded transaction's
chain ID, fee token, fee payer marker and TIP-20 calls. Nonces, gas, fees,
validity windows and signatures are left out, since they differ per run and
per SDK.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import socket
import subprocess
import threading
import time
import urllib.request
from collections.abc import Mapping
from typing import Any, cast

from models import JsonObject
from pydantic import JsonValue

# Operations whose scenarios need a node.
NODE_OPERATIONS = frozenset(
    {
        "tempo.charge.credential_node",
        "tempo.charge.sponsored_node",
        "tempo.charge.race_node",
        "tempo.session.open_node",
        "tempo.session.access_node",
        "tempo.session.settle_node",
        "tempo.session.top_up_node",
    }
)
# The dev chain's ID (`--chain dev`); challenges in node vectors name it.
DEV_CHAIN_ID = 1337
DEFAULT_IMAGE = os.environ.get("TEMPO_IMAGE", "ghcr.io/tempoxyz/tempo:1.17.0")
# The payer key every tempo.charge.credential* vector signs with. The dev
# genesis funds its address with pathUSD and the other test stablecoins.
PAYER_KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
PAYER = "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266"

TRANSFER = "a9059cbb"  # transfer(address,uint256)
TRANSFER_WITH_MEMO = "95777d59"  # transferWithMemo(address,uint256,bytes32)
ATTRIBUTION_PREFIX = "ef1ed71201"
FEE_PAYER_TRAILER = bytes.fromhex("feefeefeefee")


class NodeError(Exception):
    """The node could not be started or answered an RPC call with an error."""


def node_requested() -> bool:
    """Whether this run should start (or use) a Tempo node for node vectors."""
    return bool(os.environ.get("TEMPO_RPC_URL")) or os.environ.get("MPP_CONFORMANCE_TEMPO_NODE", "") not in ("", "0")


def docker_available() -> bool:
    return shutil.which("docker") is not None


class TempoNode:
    """A fresh dev node in docker, or the node at TEMPO_RPC_URL."""

    def __init__(self, url: str | None = None, image: str = DEFAULT_IMAGE):
        self.container: str | None = None
        url = url or os.environ.get("TEMPO_RPC_URL")
        if url:
            self.url = url
        else:
            with socket.socket() as s:
                s.bind(("127.0.0.1", 0))
                port = s.getsockname()[1]
            self.container = f"mpp-conformance-tempo-{port}"
            subprocess.run(
                [
                    "docker",
                    "run",
                    "-d",
                    "--rm",
                    "--name",
                    self.container,
                    "-p",
                    f"127.0.0.1:{port}:8545",
                    image,
                    "node",
                    "--dev",
                    "--dev.block-time",
                    "1sec",
                    "--http",
                    "--http.addr",
                    "0.0.0.0",
                    "--http.port",
                    "8545",
                    "--http.api",
                    "all",
                    "--chain",
                    "dev",
                ],
                check=True,
                stdout=subprocess.DEVNULL,
            )
            self.url = f"http://127.0.0.1:{port}"
        try:
            self._wait_ready()
        except BaseException:
            self.stop()
            raise

    def _wait_ready(self) -> None:
        for _ in range(240):
            try:
                if self.rpc("eth_blockNumber", []):
                    break
            except (OSError, ValueError, NodeError):
                time.sleep(0.5)
        else:
            raise NodeError(f"Tempo node did not come up at {self.url}")
        # A fresh dev chain starts near timestamp 0, and clients bound
        # expiring nonces by wall-clock time: wait until blocks catch up.
        for _ in range(240):
            block = self.rpc("eth_getBlockByNumber", ["latest", False])
            # A block object with a hex timestamp; any other value fails here as indexing it does.
            if block and int(cast(dict[str, str], block)["timestamp"], 16) > time.time() - 30:
                break
            time.sleep(0.5)
        else:
            raise NodeError("Tempo node block timestamps never reached wall-clock time")

    def rpc(self, method: str, params: list[JsonValue]) -> JsonValue:
        req = urllib.request.Request(
            self.url,
            data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode(),
            headers={"content-type": "application/json"},
        )
        # The node is local: never route through an HTTP proxy.
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        # A JSON-RPC response object; a node that sends anything else fails here.
        body: Any = json.load(opener.open(req, timeout=30))
        if "error" in body:
            raise NodeError(str(body["error"].get("message", body["error"])))
        return body["result"]

    def receipt(self, tx_hash: JsonValue, timeout: float = 30) -> JsonObject | None:
        end = time.time() + timeout
        while time.time() < end:
            r = self.rpc("eth_getTransactionReceipt", [tx_hash])
            if r:
                # A receipt object; any other value fails where its status is read.
                return cast(JsonObject, r)
            time.sleep(0.25)
        return None

    def stop(self) -> None:
        if self.container:
            subprocess.run(
                ["docker", "rm", "-f", self.container],
                check=False,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            self.container = None


class SharedNode:
    """Starts one node on first use and shares it across scenarios and adapters."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._node: TempoNode | None = None
        self._error: str | None = None

    def get(self) -> TempoNode:
        with self._lock:
            if self._node is None and self._error is None:
                try:
                    self._node = TempoNode()
                except (
                    OSError,
                    subprocess.SubprocessError,
                    NodeError,
                ) as exc:  # reported on every scenario that needs it
                    self._error = f"{type(exc).__name__}: {exc}"
            if self._node is None:
                raise NodeError(self._error or "Tempo node unavailable")
            return self._node

    def stop(self) -> None:
        with self._lock:
            if self._node is not None:
                self._node.stop()
                self._node = None


# --------------------------------------------------------------------------- RLP
type RlpItem = bytes | list[RlpItem]
"""A decoded RLP item: a byte string, or a list of items."""


def _rlp_item(data: bytes, i: int) -> tuple[RlpItem, int]:
    b = data[i]
    if b < 0x80:
        return data[i : i + 1], i + 1
    if b < 0xB8:
        n = b - 0x80
        return data[i + 1 : i + 1 + n], i + 1 + n
    if b < 0xC0:
        ln = b - 0xB7
        n = int.from_bytes(data[i + 1 : i + 1 + ln], "big")
        start = i + 1 + ln
        return data[start : start + n], start + n
    if b < 0xF8:
        n = b - 0xC0
        start = i + 1
    else:
        ln = b - 0xF7
        n = int.from_bytes(data[i + 1 : i + 1 + ln], "big")
        start = i + 1 + ln
    end = start + n
    items: list[RlpItem] = []
    j = start
    while j < end:
        item, j = _rlp_item(data, j)
        items.append(item)
    if j != end:
        raise ValueError("RLP list length mismatch")
    return items, end


def rlp_decode(data: bytes) -> RlpItem:
    item, end = _rlp_item(data, 0)
    if end != len(data):
        raise ValueError("trailing bytes after RLP item")
    return item


def _hex(b: bytes) -> str:
    return "0x" + b.hex()


def _int(b: bytes) -> int:
    return int.from_bytes(b, "big") if b else 0


def normalize_memo(memo: str) -> str:
    """An attribution memo with its clientId segment (bytes 15-24) zeroed.

    The client chooses its clientId (or none), so it does not take part in
    the comparison; the tag, version, realm and challenge segments do.
    """
    raw = memo[2:]
    if raw.startswith(ATTRIBUTION_PREFIX) and len(raw) == 64:
        return "0x" + raw[:30] + "0" * 20 + raw[50:]
    return memo


def decode_call(to: bytes, value: bytes, data: bytes) -> JsonObject:
    """One call as {to, function, recipient, amount, memo?}, or {to, data} if not a TIP-20 transfer."""
    call: JsonObject = {"to": _hex(to).lower()}
    selector = data[:4].hex()
    args = data[4:]
    if selector == TRANSFER and len(args) == 64:
        call.update(function="transfer", recipient=_hex(args[12:32]), amount=str(_int(args[32:64])))
    elif selector == TRANSFER_WITH_MEMO and len(args) == 96:
        call.update(
            function="transferWithMemo",
            recipient=_hex(args[12:32]),
            amount=str(_int(args[32:64])),
            memo=normalize_memo(_hex(args[64:96])),
        )
    else:
        call["data"] = _hex(data)
    if _int(value):
        call["value"] = str(_int(value))
    return call


def _expires_epoch(expires: str | None) -> int | None:
    if not expires:
        return None
    from datetime import datetime

    return int(datetime.fromisoformat(expires).timestamp())


def decode_transaction(raw_hex: str, expires: str | None = None) -> JsonObject:
    """The comparable view of a serialized Tempo transaction (0x76, or the 0x78 fee payer format).

    feePayer is "none" (no fee payer field), "pending" (the 0x00 placeholder,
    or the 0x78 format's sender address, both awaiting a fee payer's
    signature) or "signed".
    """
    raw = bytes.fromhex(raw_hex.removeprefix("0x"))
    if not raw or raw[0] not in (0x76, 0x78):
        raise ValueError(f"not a Tempo transaction (type byte {raw[:1].hex() or 'missing'})")
    body = raw[1:]
    # A transaction awaiting a fee payer may carry the sender as a hint for
    # the sponsor: the 0x78 format puts it in the fee payer field; others
    # append it after the 0x76 transaction with the feefeefeefee marker.
    if raw[0] == 0x76 and body.endswith(FEE_PAYER_TRAILER) and len(body) > 26:
        try:
            rlp_decode(body)
        except ValueError:
            body = body[:-26]
    fields = rlp_decode(body)
    if not isinstance(fields, list) or len(fields) < 13:
        raise ValueError("Tempo transaction has too few fields")
    # These fields are strings (calls a list of [to, value, data] strings) in
    # any Tempo transaction; one of another shape fails where it is read.
    chain_id = cast(bytes, fields[0])
    calls = cast(list[list[bytes]], fields[4])
    valid_before_field = cast(bytes, fields[8])
    fee_token = cast(bytes, fields[10])
    fee_payer = fields[11]
    if isinstance(fee_payer, list):
        fee_payer_state = "signed"
    elif fee_payer == b"":
        fee_payer_state = "none"
    elif fee_payer == b"\x00" or (raw[0] == 0x78 and len(fee_payer) == 20):
        fee_payer_state = "pending"
    else:
        raise ValueError(f"unrecognized fee payer field {_hex(fee_payer)}")
    view: JsonObject = {
        "calls": [decode_call(*call) for call in calls],
        "chainId": _int(chain_id),
        "feePayer": fee_payer_state,
    }
    view["feeToken"] = _hex(fee_token) if fee_token else None
    # validBefore is an exclusive bound, so one second past a whole-second
    # expiry still ends the transaction's validity with the challenge's.
    deadline = _expires_epoch(expires)
    if deadline is not None:
        valid_before = _int(valid_before_field)
        view["validBeforeWithinExpires"] = 0 < valid_before <= deadline + 1
    return view


def compare_fee_token(node: TempoNode, transaction: JsonObject) -> None:
    """Check the signed fee token rather than a node-selected default."""
    if transaction["feePayer"] != "none":
        return
    token = transaction.pop("feeToken")
    # TIP-20 precompiles share a twelve-byte prefix. Keep the check agnostic
    # to which USD token the SDK picked. Settlement is checked separately.
    valid = isinstance(token, str) and len(token) == 42 and token.startswith("0x20c0" + "00" * 10)
    if valid:
        currency = node.rpc("eth_call", [{"to": token, "data": "0xe5a6b10f"}, "latest"])  # currency()
        usd = (32).to_bytes(32) + (3).to_bytes(32) + b"USD".ljust(32, b"\0")
        valid = currency == _hex(usd)
    transaction["explicitUsdFeeToken"] = valid


def normalize_credential(
    node: TempoNode, value: Mapping[str, JsonValue], expires: str | None = None, check_valid_before: bool = False
) -> JsonObject:
    """Turn a validated node result into its comparable view.

    validBeforeWithinExpires is reported only with check_valid_before, which
    the runner sets for scenarios whose expected view lists it.

    A "transaction" credential is decoded; one that needs no fee payer is also
    broadcast, as a server would, and settled reports whether it succeeded. A
    "hash" credential's transaction is read from the node with its receipt.
    """
    # Sponsored rounds and charge races already contain
    # on-chain observations; only a client Credential needs decoding.
    if ("rounds" in value or "results" in value) and "payload" not in value:
        return dict(value)
    # The adapter client checked value against TempoChargeCredentialOutput: payload is an object.
    payload = cast(JsonObject, value.get("payload") or {})
    kind = payload.get("type")
    view: JsonObject = {"type": kind}
    if "source" in value:
        view["source"] = value["source"]
    if kind == "transaction":
        signature = payload.get("signature")
        if not isinstance(signature, str) or not re.fullmatch(r"0x(?:[a-fA-F0-9]{2})+", signature):
            raise ValueError("Expected a 0x-prefixed transaction signature")
        transaction = decode_transaction(signature, expires if check_valid_before else None)
        compare_fee_token(node, transaction)
        view["transaction"] = transaction
        if transaction["feePayer"] == "none":
            try:
                tx_hash = node.rpc("eth_sendRawTransaction", [signature])
                rc = node.receipt(tx_hash)
                view["settled"] = rc is not None and rc.get("status") == "0x1"
            except NodeError:
                view["settled"] = False
    elif kind == "hash":
        tx_hash = payload.get("hash")
        if not isinstance(tx_hash, str) or not re.fullmatch(r"0x[a-fA-F0-9]{64}", tx_hash):
            raise ValueError("Expected a 0x-prefixed 32-byte transaction hash")
        raw = node.rpc("eth_getRawTransactionByHash", [tx_hash])
        if not raw:
            raise NodeError(f"node has no transaction {tx_hash}")
        # The node returns the raw transaction as a hex string.
        transaction = decode_transaction(cast(str, raw), expires if check_valid_before else None)
        compare_fee_token(node, transaction)
        view["transaction"] = transaction
        rc = node.receipt(tx_hash)
        view["settled"] = rc is not None and rc.get("status") == "0x1"
    else:
        view["payload"] = payload
    return view
