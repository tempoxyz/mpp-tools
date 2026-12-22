// node --test scripts/solana-signatures.test.mjs. No signing keys or RPC.
import assert from 'node:assert/strict'
import { createPublicKey, verify } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { isDeepStrictEqual } from 'node:util'
import { test } from 'node:test'
import { Base58 } from 'ox'

function examples(file) {
  const { scenarios } = JSON.parse(readFileSync(new URL(`../vectors/${file}.json`, import.meta.url), 'utf8'))
  return Object.fromEntries(scenarios.map(({ name, object }) => [name, object]))
}

function checkSignature(address, bytes, signature, ...alternatives) {
  const publicKey = Buffer.from(Base58.toBytes(address))
  assert.equal(publicKey.length, 32)
  assert.equal(signature.length, 64)
  const key = createPublicKey({
    format: 'jwk',
    key: { kty: 'OKP', crv: 'Ed25519', x: publicKey.toString('base64url') },
  })
  assert.ok(verify(null, bytes, key, signature))
  for (const alternative of alternatives) assert.ok(!verify(null, alternative, key, signature))
  const changed = Buffer.from(bytes)
  changed[changed.length - 1] ^= 1
  assert.ok(!verify(null, changed, key, signature))
}

// These v0 fixtures have one or two required signers and short account lists.
// Verify the original message bytes, not a reserialization of the instructions.
function checkTransaction(credential, payer, puller) {
  const { methodDetails } = credential.challenge.request
  const details = methodDetails.solana ?? methodDetails
  const sponsor = details.feePayer === true
  const raw = Buffer.from(credential.payload.transaction, 'base64')
  assert.equal(raw.toString('base64'), credential.payload.transaction)
  assert.ok(raw.length <= 1232)
  const count = sponsor || puller ? 2 : 1
  assert.equal(raw[0], count)
  const message = raw.subarray(1 + 64 * count)
  assert.equal(message[0], 0x80)
  assert.equal(message[1], count)
  assert.ok(message[4] >= count && message[4] < 128)
  const account = index => Base58.fromBytes(message.subarray(5 + 32 * index, 37 + 32 * index))
  const slot = index => raw.subarray(1 + 64 * index, 65 + 64 * index)
  assert.equal(account(0), sponsor ? details.feePayerKey : payer)
  if (puller) assert.equal(account(sponsor ? 0 : 1), puller)
  if (count === 2) {
    assert.notEqual(account(0), account(1))
    assert.ok(slot(sponsor ? 0 : 1).equals(Buffer.alloc(64)))
  }
  const payerIndex = sponsor ? 1 : 0
  assert.equal(account(payerIndex), payer)
  checkSignature(payer, message, slot(payerIndex))
}

const charges = examples('solana-charge-credentials')
const native = examples('solana-charge-native')
const ata = examples('solana-charge-ata')
const usdc = examples('usdc-solana-credentials')
for (const row of [charges.native_transaction, charges.spl_transaction, charges.sponsored_2022_transaction,
  native.direct, native.sponsored, ata.spl, ata.sponsored_2022, usdc.usdc_solana, usdc.usdc_solana_sponsored]) {
  test(`charge: ${row.challenge.id}`, () => {
    assert.equal(row.payload.type, 'transaction')
    checkTransaction(row, row.source)
  })
}

test('native SOL: completing the sponsor slot preserves the client signature', () => {
  const row = native.sponsored
  const raw = Buffer.from(row.payload.transaction, 'base64')
  const completed = Buffer.from(raw)
  // Detached sponsor signature over this fixed localnet message, generated with solders.
  const sponsor = Buffer.from('V4DDRrRA1Ii59A/C2ub36z8b4fPhWnfrrSE01kjJFjSXCtvX+5eHXMspqHN7jNVIUVweuxxleb/9aL5TaBcWBQ==', 'base64')
  assert.equal(sponsor.length, 64)
  sponsor.copy(completed, 1)
  assert.deepEqual(completed.subarray(65), raw.subarray(65))
  const message = completed.subarray(129)
  checkSignature(row.challenge.request.methodDetails.feePayerKey, message, completed.subarray(1, 65))
  checkSignature(row.source, message, completed.subarray(65, 129))
})

const funding = examples('solana-session-funding')
for (const name of ['open_client', 'open_operator', 'topup_client']) {
  test(`session funding: ${name}`, () => {
    const row = funding[name]
    checkTransaction(row, name === 'topup_client' ? funding.open_client.payload.payer : row.payload.payer)
  })
}

const sessions = examples('solana-session-credentials')
for (const name of ['client_voucher', 'client_close']) {
  test(`session voucher: ${name}`, () => {
    const { channelId, voucher: signed } = sessions[name].payload
    const bytes = Buffer.alloc(50)
    bytes.writeUInt16BE(0x5601)
    assert.equal(signed.voucher.channelId, channelId)
    const channel = Base58.toBytes(channelId)
    assert.equal(channel.length, 32)
    bytes.set(channel, 2)
    bytes.writeBigUInt64LE(BigInt(signed.voucher.cumulativeAmount), 34)
    bytes.writeBigInt64LE(BigInt(signed.voucher.expiresAt), 42)
    const signature = Base58.toBytes(signed.signature)
    const badMagic = Buffer.from(bytes)
    badMagic[0] ^= 1
    checkSignature(signed.signer, bytes, signature, badMagic, Buffer.from(JSON.stringify(signed.voucher)))
  })
}

for (const row of [funding.open_operator, sessions.operator_use, sessions.operator_close]) {
  test(`operator proof: ${row.payload.action}`, () => {
    const { channelId, authentication } = row.payload
    const { payer, signature } = authentication
    assert.equal(authentication.challengeId, row.challenge.id)
    const bytes = Buffer.from(JSON.stringify({
      channelId, domain: 'mpp-session-auth-v1', payer, sessionChallengeId: row.challenge.id,
    }))
    checkSignature(payer, bytes, Base58.toBytes(signature))
  })
}

const subscriptions = examples('solana-subscription-credentials')
for (const mode of ['sponsored', 'subscriber_paid']) {
  test(`subscription: ${mode}`, () => {
    const activation = subscriptions[mode + '_transaction']
    const access = subscriptions[mode + '_proof']
    const { payer, signature } = activation.payload.authentication
    checkTransaction(activation, payer, activation.challenge.request.methodDetails.puller)
    assert.ok(isDeepStrictEqual(activation.payload.authentication, access.payload.authentication))
    const bytes = Buffer.from(JSON.stringify({
      domain: 'mpp-subscription-auth-v1', payer, subscriptionChallengeId: activation.challenge.id,
      subscriptionDelegation: access.payload.subscriptionDelegation,
    }))
    checkSignature(payer, bytes, Base58.toBytes(signature))
  })
}
