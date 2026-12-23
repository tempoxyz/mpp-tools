// node --test scripts/evm-session.test.mjs. Synthetic calls, never broadcast.
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import {
  decodeFunctionData, encodeAbiParameters, keccak256, parseAbi, parseAbiParameters,
  parseTransaction, recoverTransactionAddress, recoverTypedDataAddress, zeroAddress,
} from 'viem'

const calls = {
  "open": "0x02f90112827a6901843b9aca0084773594008303d09094333333333333333333333333333333333333333380b8a4c79ea4850000000000000000000000002222222222222222222222222222222222222222000000000000000000000000202020202020202020202020202020202020202000000000000000000000000000000000000000000000000000000000000f4240e7a84155118d8280ddc95bf573927d0b5098bed0b3461ca3bd070d2782e4a99e0000000000000000000000000000000000000000000000000000000000000000c080a04078790204a69a65f807985bfe05fa6888a76f602726dea548ec3b62aa201d7ba0284c3a3bbcb6c439ad5949cd4b9654136c9dfa4c3bb99d88c914130dbb553244",
  "topUp": "0x02f8b2827a6902843b9aca0084773594008303d09094333333333333333333333333333333333333333380b8449f6f687ab42db763ae02f1701b18e1b5ce28213e905f107ee2f6d875b293281c002383460000000000000000000000000000000000000000000000000020000000000009c001a0625d9b54310d282a8cf61589c214e8f71be3a15666a56709c207e41ace67693da04dfa3ee0dc8ba4ded36c7a4bcb566fdc3c6ab8ef2cce411812e6030f0c3390da"
}
const { scenarios } = JSON.parse(
  readFileSync(new URL('../vectors/evm-session-credentials.json', import.meta.url), 'utf8'),
)
const [open, topUp, voucher, close] = scenarios.map(({ object }) => object)
const { currency, recipient, methodDetails: { chainId, escrowContract } } = open.challenge.request
const payer = await recoverTransactionAddress({ serializedTransaction: calls.open })
const channelId = keccak256(encodeAbiParameters(
  parseAbiParameters('address,address,address,bytes32,address,address,uint256'),
  [payer, recipient, currency, open.payload.salt, zeroAddress, escrowContract, BigInt(chainId)],
))

test('open and top-up reference the signed calls from the same payer', async () => {
  const abi = parseAbi([
    'function open(address,address,uint128,bytes32,address)',
    'function topUp(bytes32,uint128)',
  ])
  for (const { payload } of [open, topUp]) {
    const serializedTransaction = calls[payload.action]
    assert.equal(payload.type, 'hash')
    assert.equal(payload.hash, keccak256(serializedTransaction))
    assert.equal(await recoverTransactionAddress({ serializedTransaction }), payer)
    const tx = parseTransaction(serializedTransaction)
    assert.equal(tx.chainId, chainId)
    assert.equal(tx.to, escrowContract)
    const { functionName, args } = decodeFunctionData({ abi, data: tx.data })
    assert.equal(functionName, payload.action)
    assert.deepEqual(args, payload.action === 'open'
      ? [recipient, currency, 1000000n, payload.salt, zeroAddress]
      : [channelId, BigInt(payload.additionalDeposit)])
  }
})

test('the opening, running and final vouchers use the payer and computed channel', async () => {
  assert.deepEqual(scenarios.map(s => s.object.payload.action), ['open', 'topUp', 'voucher', 'close'])
  for (const { source, payload, challenge } of [open, topUp, voucher, close]) {
    assert.equal(source, 'did:pkh:eip155:' + chainId + ':' + payer.toLowerCase())
    assert.equal(payload.channelId, channelId)
    const { methodDetails } = challenge.request
    assert.equal(methodDetails.escrowContract, escrowContract)
    assert.equal(methodDetails.chainId, chainId)
    if (payload.action !== 'open') assert.equal(methodDetails.channelId, channelId)
    if (payload.action === 'topUp') continue
    const signer = await recoverTypedDataAddress({
      domain: { name: 'EVM Payment Channel', version: '1', chainId, verifyingContract: escrowContract },
      primaryType: 'Voucher',
      types: { Voucher: [{ name: 'channelId', type: 'bytes32' }, { name: 'cumulativeAmount', type: 'uint128' }] },
      message: { channelId, cumulativeAmount: BigInt(payload.cumulativeAmount) },
      signature: payload.signature,
    })
    assert.equal(signer, payer)
  }
})
