// node --test scripts/usdc-gateway.test.mjs. No RPC or Gateway submission.
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { keccak256, pad, recoverTypedDataAddress, toBytes, zeroHash } from 'viem'

const { scenarios } = JSON.parse(
  readFileSync(new URL('../vectors/usdc-gateway-credentials.json', import.meta.url), 'utf8'),
)

// Circle's EVM BurnIntent: developers.circle.com/gateway/howtos/transfer-unified-usdc-balance
const types = {
  BurnIntent: [
    { name: 'maxBlockHeight', type: 'uint256' },
    { name: 'maxFee', type: 'uint256' },
    { name: 'spec', type: 'TransferSpec' },
  ],
  TransferSpec: [
    { name: 'version', type: 'uint32' },
    { name: 'sourceDomain', type: 'uint32' },
    { name: 'destinationDomain', type: 'uint32' },
    ...['sourceContract', 'destinationContract', 'sourceToken', 'destinationToken',
      'sourceDepositor', 'destinationRecipient', 'sourceSigner', 'destinationCaller']
      .map(name => ({ name, type: 'bytes32' })),
    { name: 'value', type: 'uint256' },
    { name: 'salt', type: 'bytes32' },
    { name: 'hookData', type: 'bytes' },
  ],
}

// These fixtures contain only ASCII keys, strings, arrays and safe integers.
function digest(value) {
  return keccak256(toBytes(JSON.stringify(value, (_, item) =>
    item && typeof item === 'object' && !Array.isArray(item)
      ? Object.fromEntries(Object.keys(item).sort().map(key => [key, item[key]]))
      : item)))
}

function binding({ challenge: { id, method, realm, intent, request }, source, payload }) {
  const { sourceNetwork, destinationNetwork, maxFee } = payload
  return digest({
    id, method, realm, intent, type: request.methodDetails.type, requestHash: digest(request),
    sourceNetwork, destinationNetwork, sourceDepositor: source, sourceSigner: source,
    recipient: request.recipient, destinationRecipient: destinationNetwork + ':' + request.recipient,
    amount: request.amount, maxFee,
  })
}

test('one self-signed transfer at and below both caps', async () => {
  assert.deepEqual(scenarios.map(s => s.name), ['at_cap', 'below_cap'])
  for (const { object, name } of scenarios) {
    const { challenge, source, payload } = object
    const { request } = challenge
    const { gateway } = request.methodDetails
    const { burnIntent, signature } = payload.authorization
    const { spec } = burnIntent
    assert.deepEqual([challenge.method, challenge.intent, request.methodDetails.type], ['usdc', 'charge', 'gateway'])
    assert.equal(payload.type, 'transfer')
    assert.ok(!('acceptedSources' in payload))
    assert.ok(gateway.acceptedSources.includes(payload.sourceNetwork))
    assert.equal(payload.sourceNetwork, 'eip155:11155111')
    assert.equal(payload.destinationNetwork, 'eip155:84532')
    assert.equal(payload.destinationNetwork, gateway.destinationNetwork)
    assert.equal(burnIntent.maxBlockHeight, '1')
    assert.equal(burnIntent.maxFee, payload.maxFee)
    const fee = BigInt(payload.maxFee)
    const ratio = BigInt(request.amount) * BigInt(gateway.maxFeeBps)
    assert.ok(fee <= BigInt(gateway.maxFee) && fee * 10000n <= ratio)
    assert.equal(fee === BigInt(gateway.maxFee), name === 'at_cap')
    assert.equal(fee * 10000n === ratio, name === 'at_cap')
    const signer = (await recoverTypedDataAddress({
      domain: { name: 'GatewayWallet', version: '1' },
      primaryType: 'BurnIntent', types, message: burnIntent, signature,
    })).toLowerCase()
    assert.equal(source, payload.sourceNetwork + ':' + signer)
    assert.deepEqual(spec, {
      version: 1, sourceDomain: 0, destinationDomain: 6,
      sourceContract: pad('0x0077777d7eba4688bdef3e311b846f25870a19b9'),
      destinationContract: pad('0x0022222abe238cc2c7bb1f21003f0a260052475b'),
      sourceToken: pad('0x1c7d4b196cb0c7b01d743fbc6116a902379c7238'),
      destinationToken: pad('0x036cbd53842c5426634e7929541ec2318f3dcf7e'),
      sourceDepositor: pad(signer), destinationRecipient: pad(request.recipient),
      sourceSigner: pad(signer), destinationCaller: zeroHash, value: request.amount,
      salt: binding(object), hookData: '0x',
    })
    for (const change of [{ id: 'other' }, { realm: 'other.example' },
      { request: { ...request, externalId: 'another-invoice' } }]) {
      assert.notEqual(binding({ ...object, challenge: { ...challenge, ...change } }), spec.salt)
    }
  }
})
