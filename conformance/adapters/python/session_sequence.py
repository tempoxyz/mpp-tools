import asyncio

from eth_account import Account
from mpp.methods.tempo.session import _chain, _channel, _voucher
from mpp.methods.tempo.session import _protocol as protocol
from mpp.methods.tempo.session.server import _store as channel_store
from mpp.methods.tempo.session.server import _verification as verification
from mpp.store import MemoryStore


async def session_sequence(data: dict) -> dict:
    """Run each action against one SDK channel and read back the stored accounting."""
    payer, other = Account.create(), Account.create()
    zero = "0x" + "00" * 20
    descriptor = protocol.ChannelDescriptor(
        payer=payer.address,
        payee=other.address,
        authorized_signer=zero,
        operator=zero,
        token="0x20c0000000000000000000006a37DA5C996874BE",
        salt="0x" + "11" * 32,
        expiring_nonce_hash="0x" + "22" * 32,
    )
    channel_id = _channel.compute_channel_id(descriptor, chain_id=42431)
    store = channel_store.from_store(MemoryStore())
    await store.update_channel(
        channel_id,
        lambda _: channel_store.ChannelState(
            channel_id=channel_id,
            authorized_signer=payer.address,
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

    async def submit(amount, signer, close):
        sig = _voucher.sign_voucher(signer, channel_id=channel_id, cumulative_amount=amount, chain_id=42431)
        return await verification.verify_and_accept_voucher(
            store=store,
            challenge_id="test",
            channel=await store.get_channel(channel_id),
            voucher=protocol.SignedVoucher(channel_id=channel_id, cumulative_amount=amount, signature=sig),
            channel_state=_chain.ChannelState(deposit=int(data["deposit"]), settled=0, close_requested_at=close),
            chain_id=42431,
            escrow=protocol.ESCROW_ADDRESS,
            min_voucher_delta=1,
        )

    results = []
    for step in data["steps"]:
        action, amount = step["action"], int(step["amount"])
        if action in ("charge", "race"):
            attempts = await asyncio.gather(
                *(
                    channel_store.deduct_from_channel(store, channel_id, amount)
                    for _ in range(2 if action == "race" else 1)
                )
            )
            outcome = f"charged:{sum(r.ok for r in attempts)}"
        else:
            try:
                receipt = await submit(amount, other if action == "wrongSigner" else payer, int(action == "closing"))
                outcome = f"accepted:{receipt.accepted_cumulative}"
            except (
                verification.VerificationFailedError,
                verification.AmountExceedsDepositError,
                verification.InvalidSignatureError,
                channel_store.ChannelClosedError,
            ) as exc:
                outcome = type(exc).__name__
        state = await store.get_channel(channel_id)
        if state is None:
            raise RuntimeError("Missing session channel")
        results.append(
            dict(outcome=outcome, highest=str(state.highest_voucher_amount), spent=str(state.spent), units=state.units)
        )
    return {"results": results}
