// Run with node --test scripts/hedera-session.test.mjs after installing the pinned dependencies.
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { encodeAbiParameters, keccak256, parseAbiParameters, recoverTypedDataAddress, zeroAddress } from 'viem'

const { scenarios } = JSON.parse(
  readFileSync(new URL('../vectors/hedera-session-credentials.json', import.meta.url), 'utf8'),
)
const payer = '0x19e7e376e7c213b7e7e7e46cc70a5dd086daff2a'
const salt = '0x' + '44'.repeat(32)
const types = {
  Voucher: [
    { name: 'channelId', type: 'bytes32' },
    { name: 'cumulativeAmount', type: 'uint128' },
  ],
}

test('Hedera actions share one channel and use distinct funding transactions', () => {
  const actions = scenarios.map(({ object }) => object.payload)
  assert.deepEqual(actions.map(({ action }) => action), ['open', 'topUp', 'voucher', 'close'])
  const [open, topUp, voucher, close] = actions
  assert.notEqual(open.txHash, topUp.txHash)
  for (const tx of [open.txHash, topUp.txHash]) assert.match(tx, /^0x[0-9a-f]{64}$/)
  assert.deepEqual(Object.keys(topUp).sort(), ['action', 'additionalDeposit', 'channelId', 'txHash'])
  assert.equal(open.cumulativeAmount, '0')
  assert.equal(topUp.additionalDeposit, '9007199254741001')
  assert.equal(BigInt(close.cumulativeAmount) - BigInt(voucher.cumulativeAmount), 2n)
  for (const action of actions) assert.equal(action.channelId, open.channelId)
})

for (const { name, object: { challenge, payload, source } } of scenarios) {
  test(name, async () => {
    const { recipient, currency, methodDetails } = challenge.request
    const { chainId, escrowContract } = methodDetails
    assert.equal(chainId, 296)
    assert.equal(source, 'did:pkh:eip155:296:' + payer)
    assert.equal(currency, '0x0000000000000000000000000000000000001549')
    const channelId = keccak256(encodeAbiParameters(
      parseAbiParameters('address,address,address,bytes32,address,address,uint256'),
      [payer, recipient, currency, salt, zeroAddress, escrowContract, BigInt(chainId)],
    ))
    assert.equal(payload.channelId, channelId)
    if (payload.action !== 'open') assert.equal(methodDetails.channelId, channelId)
    if (payload.action === 'topUp') return

    assert.match(payload.cumulativeAmount, /^(0|[1-9][0-9]*)$/)
    assert.match(payload.signature, /^0x[0-9a-f]{128}1[bc]$/)
    const domain = { name: 'Hedera Stream Channel', version: '1', chainId, verifyingContract: escrowContract }
    const message = { channelId, cumulativeAmount: BigInt(payload.cumulativeAmount) }
    const recover = async (scope, voucher) => (await recoverTypedDataAddress({
      domain: scope, types, primaryType: 'Voucher', message: voucher, signature: payload.signature,
    })).toLowerCase()
    assert.equal(await recover(domain, message), payer)
    assert.notEqual(await recover({ ...domain, chainId: 295 }, message), payer)
    assert.notEqual(await recover({ ...domain, verifyingContract: recipient }, message), payer)
    assert.notEqual(await recover(domain, { ...message, cumulativeAmount: message.cumulativeAmount + 1n }), payer)
  })
}
