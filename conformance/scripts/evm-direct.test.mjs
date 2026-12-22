// Run with node --test scripts/evm-direct.test.mjs after installing the pinned dependencies.
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { decodeFunctionData, erc20Abi, keccak256, parseTransaction, recoverTransactionAddress } from 'viem'

const { scenarios } = JSON.parse(
  readFileSync(new URL('../vectors/evm-direct-credentials.json', import.meta.url), 'utf8'),
)
const [direct, reference] = scenarios.map(({ object }) => object)
const { request } = direct.challenge

test('the signed transaction pays the requested ERC-20 amount on the advertised chain', async () => {
  assert.equal(direct.payload.type, 'transaction')
  assert.deepEqual(request.methodDetails.credentialTypes, ['transaction', 'hash'])
  assert.equal(request.methodDetails.permit2Address, '0x000000000022D473030F116dDEE9F6B43aC78BA3')
  assert.ok(!('splits' in request.methodDetails))
  const serializedTransaction = direct.payload.signature
  const tx = parseTransaction(serializedTransaction)
  assert.equal(tx.type, 'eip1559')
  assert.equal(tx.chainId, request.methodDetails.chainId)
  assert.equal(tx.to.toLowerCase(), request.currency.toLowerCase())
  assert.ok(tx.gas > 21000n && tx.maxFeePerGas >= tx.maxPriorityFeePerGas && tx.maxPriorityFeePerGas > 0n)
  assert.equal(tx.value ?? 0n, 0n)
  const payer = await recoverTransactionAddress({ serializedTransaction })
  assert.equal(direct.source, `did:pkh:eip155:${tx.chainId}:${payer}`)
  const call = decodeFunctionData({ abi: erc20Abi, data: tx.data })
  assert.equal(call.functionName, 'transfer')
  assert.equal(call.args[0].toLowerCase(), request.recipient.toLowerCase())
  assert.equal(call.args[1].toString(), request.amount)
  assert.ok(call.args[1] > BigInt(Number.MAX_SAFE_INTEGER))
})

test('the hash credential references exactly the same signed bytes and challenge', () => {
  assert.equal(reference.source, direct.source)
  assert.deepEqual(reference.challenge, direct.challenge)
  assert.deepEqual(reference.payload, { type: 'hash', hash: keccak256(direct.payload.signature) })
})
