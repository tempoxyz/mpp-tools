#!/usr/bin/env npx tsx
/**
 * Golden Adapter CLI for the published TypeScript SDK (mppx on npm)
 *
 * This adapter wraps the TypeScript SDK and exposes a consistent CLI interface
 * for conformance testing. All other SDK adapters must produce identical output.
 *
 * Usage:
 *   echo '<input>' | npx tsx adapter.ts <command>
 *
 * Commands:
 *   parse-www-authenticate   Parse WWW-Authenticate header → JSON challenge
 *   parse-authorization      Parse Authorization header → JSON credential
 *   parse-receipt            Parse Payment-Receipt header → JSON receipt
 *   format-www-authenticate  Format JSON challenge → WWW-Authenticate header
 *   format-authorization     Format JSON credential → Authorization header
 *   format-receipt           Format JSON receipt → Payment-Receipt header
 *   base64url-encode         Encode plain string → base64url
 *   base64url-decode         Decode base64url → plain string
 *   generate-challenge-id    Generate HMAC-bound challenge ID from parameters
 *
 * Output:
 *   {"success": true, "result": <value>}
 *   {"success": false, "error": "<message>", "error_type": "<type>"}
 */

import { isDeepStrictEqual } from 'node:util'
import { createHmac } from 'node:crypto'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { createInterface } from 'node:readline'

import { BodyDigest, Challenge, Credential, Errors, Method, Receipt, z } from 'mppx'
import * as Client from 'mppx/client'
import { Proof } from 'mppx/tempo'
import { Mppx, Request as ServerRequest, Store, Transport, stripe, tempo } from 'mppx/server'
import {
	type Hex,
	createClient,
	custom,
	decodeAbiParameters,
	decodeFunctionData,
	encodeFunctionData,
	encodeFunctionResult,
	erc20Abi,
	erc6492SignatureValidatorByteCode,
	hashTypedData,
	http,
	isAddressEqual,
	parseAbi,
	parseAbiParameters,
	parseEventLogs,
	recoverAddress,
	recoverTypedDataAddress,
	size,
	zeroAddress,
} from 'viem'
import { sendTransactionSync } from 'viem/actions'
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts'
import { Secp256k1, Signature } from 'ox'
import { SignatureEnvelope, TxEnvelopeTempo } from 'ox/tempo'
import { tempo as tempoChain } from 'viem/chains'

const minimumSecretKeyBytes = 32

interface SuccessResult<T> {
	success: true
	result: T
}

interface ErrorResult {
	success: false
	error: string
	error_type:
		| 'parse_error'
		| 'format_error'
		| 'encoding_error'
		| 'generation_error'
		| 'http_error'
		| 'verification_error'
		| 'unsupported_operation'
		| 'unknown_error'
}

type Result<T> = SuccessResult<T> | ErrorResult
type AdapterResponse =
	| { ok: true; value: unknown }
	| { ok: false; error: { type: ErrorResult['error_type']; message: string } }

function success<T>(result: T): SuccessResult<T> {
	return { success: true, result }
}

function error(message: string, type: ErrorResult['error_type'] = 'unknown_error'): ErrorResult {
	return { success: false, error: message, error_type: type }
}

function adapterSuccess(value: unknown): AdapterResponse {
	return { ok: true, value }
}

function adapterError(message: string, type: ErrorResult['error_type'] = 'unknown_error'): AdapterResponse {
	return { ok: false, error: { type, message } }
}

function readStdin(): Promise<string> {
	return new Promise((resolve) => {
		let data = ''
		process.stdin.setEncoding('utf8')
		process.stdin.on('data', (chunk) => (data += chunk))
		process.stdin.on('end', () => resolve(data.trim()))
	})
}

function stableStringify(value: unknown): string {
	if (Array.isArray(value)) {
		return `[${value.map((item) => stableStringify(item)).join(',')}]`
	}

	if (value && typeof value === 'object') {
		// JCS orders keys by UTF-16 code units. JS string comparison does so
		// without depending on the runtime's locale or ICU data.
		const entries = Object.entries(value as Record<string, unknown>).sort(([left], [right]) =>
			left < right ? -1 : left > right ? 1 : 0,
		)
		return `{${entries
			.map(([key, item]) => `${JSON.stringify(key)}:${stableStringify(item)}`)
			.join(',')}}`
	}

	return JSON.stringify(value)
}

function base64UrlEncode(value: string): string {
	return Buffer.from(value, 'utf8').toString('base64url')
}

function base64UrlDecode(value: string): string {
	// Buffer.from(value, 'base64url') silently ignores characters outside the
	// alphabet, which would make the reference adapter accept wire values every
	// other adapter rejects. Validate explicitly, and decode UTF-8 fatally so
	// undecodable bytes error instead of turning into U+FFFD.
	if (!/^[A-Za-z0-9_-]*={0,2}$/.test(value)) {
		throw new Error('Invalid base64url character')
	}
	return new TextDecoder('utf-8', { fatal: true }).decode(Buffer.from(value, 'base64url'))
}

function generateConformanceChallengeId(params: {
	secretKey: string
	realm?: string
	method?: string
	intent?: string
	request?: Record<string, unknown>
	expires?: string
	digest?: string
	header?: string
	opaque?: string
}): string {
	if (Buffer.byteLength(params.secretKey, 'utf8') < minimumSecretKeyBytes)
		throw new Error(`secretKey must be at least ${minimumSecretKeyBytes} bytes`)

	const requestJson = stableStringify(params.request ?? {})
	const requestB64 = base64UrlEncode(requestJson)
	const payload = [
		params.realm ?? '',
		params.method ?? '',
		params.intent ?? '',
		requestB64,
		params.expires ?? '',
		params.digest ?? '',
	]
	if (params.header && params.header.toLowerCase() !== 'authorization')
		payload.push(params.header)
	payload.push(params.opaque ?? '')
	return createHmac('sha256', params.secretKey).update(payload.join('|')).digest('base64url')
}

async function verifyStripeExternalIdBinding(input: {
	request: Record<string, unknown>
	payload: Record<string, unknown>
	paymentIntent: { id: string; status: string; replayed?: boolean }
}): Promise<
	| {
		ok: true
		receipt: {
			status: string
			method: string
			timestamp: string
			reference: string
			externalId?: string
		}
	}
	| { ok: false; errorType: 'invalid_challenge' | 'verification_failed' }
> {
	const secretKey = 'conformance-stripe-secret-32-bytes-min'
	// mppx >= 0.14.2 only verifies a standalone credential when the server has
	// a realm configured that matches the challenge.
	const realm = 'conformance.local'
	const methodDetails =
		typeof input.request.methodDetails === 'object' && input.request.methodDetails !== null
			? (input.request.methodDetails as Record<string, unknown>)
			: {}
	const mppx = Mppx.create({
		realm,
		secretKey,
		methods: [
			stripe.charge({
				amount: String(input.request.amount ?? '0'),
				client: {
					paymentIntents: {
						async create(params: Record<string, unknown>) {
							if (params.shared_payment_granted_token !== input.payload.spt) {
								throw new Error('Unexpected shared_payment_granted_token')
							}
							return {
								id: input.paymentIntent.id,
								status: input.paymentIntent.status,
								lastResponse: {
									headers: {
										...(input.paymentIntent.replayed
											? { 'idempotent-replayed': 'true' }
											: {}),
									},
								},
							}
						},
					},
				},
				currency: String(input.request.currency ?? 'usd'),
				decimals: 0,
				networkId:
					typeof methodDetails.networkId === 'string' ? methodDetails.networkId : 'conformance',
				paymentMethodTypes: Array.isArray(methodDetails.paymentMethodTypes)
					? methodDetails.paymentMethodTypes.map(String)
					: ['card'],
			}),
		],
	})
	const challenge = Challenge.from({
		secretKey,
		realm,
		method: 'stripe',
		intent: 'charge',
		request: input.request,
		expires: '2099-01-29T12:05:30Z',
	})
	const credential = Credential.from({ challenge, payload: input.payload })

	try {
		const receipt = await mppx.verifyCredential(credential)
		return {
			ok: true,
			receipt: {
				...receipt,
				timestamp: '2026-01-29T12:00:30Z',
			},
		}
	} catch (err) {
		if (err instanceof Errors.InvalidChallengeError)
			return { ok: false, errorType: 'invalid_challenge' }
		return { ok: false, errorType: 'verification_failed' }
	}
}


type StripeChargeVerifyInput = {
	request: {
		amount: string
		currency: string
		description?: string
		externalId?: string
		methodDetails?: { metadata?: Record<string, string>; networkId?: string; paymentMethodTypes?: string[] }
	}
	payload: Record<string, unknown>
	paymentIntent: { id: string; status: string; replayed?: boolean }
	connect?: {
		stripeAccount?: string
		applicationFeeAmount?: number
		onBehalfOf?: string
		transferData?: { destination?: string; amount?: number }
		transferGroup?: string
	}
	challenge?: { id?: string; intent?: string; expires?: string; request?: Record<string, unknown> }
	attempts?: number
	concurrent?: boolean
	issuedRequest?: boolean
}

// PaymentIntent create parameters the stripe.charge.verify result reports, as
// Stripe's form encoding sends them (every value a string). Other parameters,
// such as metadata, vary by SDK and are not compared.
const reportedPaymentIntentParams = [
	'amount',
	'currency',
	'confirm',
	'shared_payment_granted_token',
	'application_fee_amount',
	'on_behalf_of',
	'transfer_group',
] as const

// Normalizes one PaymentIntent create call for stripe.charge.verify: the
// compared parameters as form strings, transfer_data, the Stripe-Account
// context and whether the idempotency key binds the challenge id and the SPT.
function normalizePaymentIntentCreate(
	params: Record<string, unknown>,
	options: { idempotencyKey?: string; stripeAccount?: string },
	challengeId: string,
	spt: unknown,
): Record<string, unknown> {
	const call: Record<string, unknown> = {}
	for (const key of reportedPaymentIntentParams)
		if (params[key] !== undefined && params[key] !== null) call[key] = String(params[key])
	const transferData = params.transfer_data as Record<string, unknown> | undefined
	if (transferData && typeof transferData === 'object')
		call.transfer_data = Object.fromEntries(
			Object.entries(transferData)
				.filter(([, value]) => value !== undefined && value !== null)
				.map(([key, value]) => [key, String(value)]),
		)
	if (options.stripeAccount !== undefined) call.stripeAccount = options.stripeAccount
	const key = options.idempotencyKey ?? ''
	call.idempotencyKey = {
		bindsChallengeId: key.length > 0 && key.includes(challengeId),
		bindsSpt: key.length > 0 && typeof spt === 'string' && spt.length > 0 && key.includes(spt),
	}
	return call
}

type StripeAuthorizeInput = { expected: string; offered: string }

// Only the app knows the intended price. The SDK must run its policy before
// handing the offer to the token provider, including for a lower price.
async function authorizeStripeCharge(input: StripeAuthorizeInput): Promise<AdapterResponse> {
	const events: string[] = []
	const refusal = new Error('Unexpected amount')
	const method = Client.stripe.charge({
		paymentMethod: 'pm_test',
		async createToken({ amount, currency }) {
			events.push(`token:${amount}:${currency}`)
			return 'spt_test'
		},
	})
	const provider = {
		paymentIntents: {
			async create(params: Record<string, unknown>) {
				if (params.shared_payment_granted_token !== 'spt_test' || String(params.amount) !== input.offered ||
					params.currency !== 'usd') throw new Error('Unexpected PaymentIntent parameters')
				events.push('settle')
				return { id: 'pi_test', status: 'succeeded', lastResponse: { headers: {} } }
			},
		},
	}
	const server = Mppx.create({
		methods: [stripe.charge({
			client: provider as never, currency: 'usd', decimals: 0,
			networkId: 'profile_test', paymentMethodTypes: ['card', 'link'],
		})],
		realm: 'shop.example', secretKey: 'synthetic-conformance-local-test-only',
	})
	const route = server.stripe.charge({ amount: input.offered })
	let issuedId: string | undefined
	const client = Client.Mppx.create({
		methods: [method],
		polyfill: false,
		authorize(plan) {
			events.push(`authorize:${plan.requirement.amount}`)
			if (plan.requirement.amount !== BigInt(input.expected)) throw refusal
		},
		fetch: async (url, init) => {
			const request = new Request(url, init)
			const header = request.headers.get('Authorization') ?? request.headers.get('Payment-Authorization')
			if (header) {
				const credential = Credential.deserialize<{ spt: string }>(header)
				if (!issuedId || credential.challenge.id !== issuedId || credential.payload.spt !== 'spt_test')
					throw new Error('Expected the issued challenge and provider token')
				events.push('retry')
				const paid = await route(request)
				if (paid.status !== 200) throw new Error('Expected paid retry')
				const response = await paid.withReceipt(new Response('paid'))
				const receipt = Receipt.deserialize(response.headers.get('Payment-Receipt') ?? '')
				if (receipt.status !== 'success' || receipt.method !== 'stripe' || receipt.reference !== 'pi_test')
					throw new Error('Unexpected Stripe receipt')
				return response
			}
			const result = await route(request)
			if (result.status !== 402) throw new Error('Expected Stripe challenge')
			const challenge = Challenge.fromResponse(result.challenge)
			const terms = challenge.request
			const details = terms.methodDetails as Record<string, unknown>
			if (challenge.method !== 'stripe' || challenge.intent !== 'charge' ||
				terms.amount !== input.offered || terms.currency !== 'usd' || details.networkId !== 'profile_test' ||
				JSON.stringify(details.paymentMethodTypes) !== '["card","link"]')
				throw new Error('Unexpected Stripe offer')
			issuedId = challenge.id
			events.push('challenge')
			return result.challenge
		},
	})
	try {
		const prepared = await client.prepareRequest('https://shop.example/start')
		if (prepared.payment && (await prepared.payment.pay()).status === 200)
			return adapterSuccess({ outcome: 'paid', events })
	} catch (err) {
		if (err === refusal) return adapterSuccess({ outcome: 'refused', events })
	}
	return adapterError('Unexpected Stripe payment outcome', 'verification_error')
}

// Verifies a Stripe charge credential through mppx's stripe/charge route
// handler, the server path a request takes, against a stand-in Stripe client.
// The route issues its challenge first; the credential answers that challenge,
// or one the server signs with the vector's changed fields, or carries a
// tampered id. It is presented `attempts` times to the same server. The
// stand-in Stripe answers every PaymentIntent create with the vector's
// paymentIntent fixture and, as Stripe does, marks a create that repeats an
// earlier idempotency key as replayed.
async function verifyStripeCharge(input: StripeChargeVerifyInput): Promise<AdapterResponse> {
	const secretKey = 'conformance-stripe-secret-32-bytes-min'
	const realm = 'conformance.local'
	const expires = '2099-01-29T12:05:30Z'
	const url = 'https://conformance.local/resource'
	const { request } = input
	const details = request.methodDetails ?? {}
	const calls: { params: Record<string, unknown>; options: { idempotencyKey?: string; stripeAccount?: string } }[] = []
	const seenKeys = new Set<string>()
	const client = {
		paymentIntents: {
			async create(params: Record<string, unknown>, options: { idempotencyKey?: string; stripeAccount?: string } = {}) {
				calls.push({ params, options })
				const repeated = options.idempotencyKey !== undefined && seenKeys.has(options.idempotencyKey)
				if (options.idempotencyKey !== undefined) seenKeys.add(options.idempotencyKey)
				return {
					id: input.paymentIntent.id,
					status: input.paymentIntent.status,
					lastResponse: {
						headers: input.paymentIntent.replayed || repeated ? { 'idempotent-replayed': 'true' } : {},
					},
				}
			},
		},
	}
	const connect = input.connect
		? {
				...input.connect,
				...(input.connect.transferData
					? { transferData: { ...input.connect.transferData, destination: input.connect.transferData.destination as string } }
					: {}),
			}
		: undefined
	const mppx = Mppx.create({
		realm,
		secretKey,
		methods: [
			stripe.charge({
				amount: request.amount,
				client: client as never,
				...(connect ? { connect } : {}),
				currency: request.currency,
				decimals: 0,
				...(request.description !== undefined ? { description: request.description } : {}),
				...(request.externalId !== undefined ? { externalId: request.externalId } : {}),
				...(details.metadata !== undefined ? { metadata: details.metadata } : {}),
				networkId: details.networkId ?? 'conformance',
				paymentMethodTypes: details.paymentMethodTypes ?? ['card'],
			}),
		],
	})
	const handler = (mppx as unknown as Record<string, (options: unknown) => (request: Request) => Promise<any>>)[
		'stripe/charge'
	]!({ expires })
	const unpaid = await handler(new Request(url))
	if (unpaid.status !== 402) return adapterError(`route answered ${unpaid.status} without a credential`, 'unknown_error')
	const issued = Challenge.fromResponse(unpaid.challenge as Response)
	const changes = input.challenge ?? {}
	const signed =
		changes.intent !== undefined || changes.expires !== undefined || changes.request !== undefined
			? Challenge.from({
					secretKey,
					realm: issued.realm,
					method: issued.method,
					intent: changes.intent ?? issued.intent,
					request: (changes.request ?? issued.request) as never,
					expires: changes.expires ?? issued.expires,
					...(issued.description !== undefined ? { description: issued.description } : {}),
					...(issued.digest !== undefined ? { digest: issued.digest } : {}),
					...(issued.opaque !== undefined ? { opaque: issued.opaque } : {}),
				} as never)
			: issued
	const challenge = changes.id !== undefined ? { ...signed, id: changes.id } : signed
	const authorization = Credential.serialize(Credential.from({ challenge: challenge as never, payload: input.payload }))
	const present = () => handler(new Request(url, { headers: { Authorization: authorization } }))
	const responses = []
	if (input.concurrent) {
		responses.push(...(await Promise.all([present(), present()])))
		responses.sort((a, b) => Number(b.status === 200) - Number(a.status === 200))
	} else {
		for (let attempt = 0; attempt < (input.attempts ?? 1); attempt++) responses.push(await present())
	}
	const results: unknown[] = []
	for (const result of responses) {
		if (result.status === 200) {
			const response = result.withReceipt(new Response('ok')) as Response
			const header = response.headers.get('Payment-Receipt')
			if (!header) return adapterError('paid response has no Payment-Receipt header', 'unknown_error')
			const receipt = Receipt.deserialize(header) as Record<string, unknown>
			results.push({ ok: true, receipt: { ...receipt, timestamp: '2026-01-29T12:00:30Z' } })
		} else results.push({ ok: false })
	}
	// A repeated create with the same parameters and idempotency key is one
	// PaymentIntent to Stripe; an SDK may also reject a replay before calling it.
	const paymentIntents = new Map<string, unknown>()
	for (const { params, options } of calls) {
		const call = normalizePaymentIntentCreate(params, options, challenge.id, input.payload.spt)
		paymentIntents.set(JSON.stringify([call, options.idempotencyKey ?? null]), call)
	}
	return adapterSuccess({
		results,
		...(input.issuedRequest ? { issuedRequest: issued.request } : {}),
		paymentIntents: [...paymentIntents.values()],
	})
}

// The payer key tempo.charge.credential signs with: a well-known development
// key, so every SDK signs as the same account.
const tempoClientPrivateKey = '0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80'

type TempoChargeCredentialInput = { challenge: TempoCredentialInput['challenge'] }

// Builds the credential mppx's client Tempo charge sends for a challenge, as
// the payer tempoClientPrivateKey, without a node: the client gets a viem
// client on the challenge's chain whose transport answers only eth_chainId,
// so a credential that needs the chain (a transaction or hash credential)
// fails the operation instead of reaching a network. The result is the
// credential's payload and source, with the source's address in lowercase.
async function createTempoChargeCredential(input: TempoChargeCredentialInput): Promise<AdapterResponse> {
	const account = privateKeyToAccount(tempoClientPrivateKey)
	let rpcCall: string | undefined
	const charge = Client.tempo.charge({
		account,
		getClient: ({ chainId }: { chainId?: number }) =>
			createClient({
				chain: { ...tempoChain, id: chainId ?? tempoChain.id },
				transport: custom({
					async request({ method }) {
						if (method === 'eth_chainId') return `0x${(chainId ?? tempoChain.id).toString(16)}`
						rpcCall ??= method
						throw new Error(`no node: ${method}`)
					},
				}),
			}),
	} as never)
	const method = (Array.isArray(charge) ? charge[0] : charge) as unknown as {
		createCredential(parameters: { challenge: unknown }): Promise<string>
	}
	try {
		const challenge = Challenge.from(input.challenge as never)
		const serialized = await method.createCredential({ challenge })
		const credential = Credential.deserialize(serialized)
		if (!isDeepStrictEqual(credential.challenge, challenge))
			return adapterError('Incorrect Tempo challenge echo', 'generation_error')
		const source = typeof credential.source === 'string' ? credential.source.replace(/0x[0-9a-fA-F]{40}$/, (address) => address.toLowerCase()) : undefined
		return adapterSuccess({ payload: credential.payload, ...(source === undefined ? {} : { source }) })
	} catch (err) {
		if (rpcCall) return adapterError(`client needed the chain (${rpcCall})`, 'unsupported_operation')
		return adapterError(err instanceof Error ? err.message : String(err), 'generation_error')
	}
}

// Exercise the SDK's default sponsor policy against a local dev chain only.
// Each round adds at most four new recipients, whose first transfer costs more.
async function sponsoredSplits({ rpcUrl }: { rpcUrl: string }): Promise<AdapterResponse> {
	const url = new URL(rpcUrl)
	if (url.protocol !== 'http:' || !['localhost', '127.0.0.1', '[::1]'].includes(url.hostname))
		return adapterError('Sponsored settlement requires an HTTP loopback TEMPO_RPC_URL on dev chain 1337', 'verification_error')
	const client = createClient({
		chain: { ...tempoChain, id: 1337 },
		transport: http(rpcUrl, { retryCount: 0, fetchOptions: { redirect: 'error' } }),
	})
	if (await client.request({ method: 'eth_chainId' }) !== '0x539') return adapterError('Sponsored settlement requires dev chain 1337', 'verification_error')
	const currency = '0x20c0000000000000000000000000000000000000'
	const account = privateKeyToAccount(tempoClientPrivateKey)
	const feePayer = privateKeyToAccount(generatePrivateKey())
	const getClient = () => client
	const buyer = Client.tempo.charge({ account, getClient })
	const seller = tempo.charge({ feePayer, feeToken: currency, getClient, store: Store.memory() })
	const recipient = '0x742d35cc6634c0532925a3b844bc9e7595f8fe00'
	const balance = async (address: Hex) => {
		const value = await client.request({
			method: 'eth_call',
			params: [{ to: currency, data: encodeFunctionData({ abi: erc20Abi, functionName: 'balanceOf', args: [address] }) }, 'latest'],
		})
		return BigInt(value)
	}
	const rounds = []
	let refused = false
	for (const step of ['unfunded', 0, 3, 6, 10] as const) {
		const count = step === 'unfunded' ? 0 : step
		const splits = Array.from({ length: count }, (_, index) => ({
			amount: '10000', recipient: ('0x' + (10000 + index).toString(16).padStart(40, '1')) as Hex,
		}))
		const request = {
			amount: String(1100000 + count), currency, recipient,
			methodDetails: { chainId: 1337, feePayer: true, ...(count ? { splits } : {}) },
		}
		const challenge = Challenge.from({
			id: step === 'unfunded' ? 'unfunded-sponsor' : 'sponsored-splits-' + count, method: 'tempo', intent: 'charge', realm: 'shop.example',
			expires: new Date(Date.now() + 120_000).toISOString(), request,
		})
		const signed = await (Array.isArray(buyer) ? buyer[0] : buyer).createCredential({ challenge } as never)
		const credential = Credential.deserialize(signed)
		const method = (Array.isArray(seller) ? seller[0] : seller) as { broadcast(options: { credential: unknown; request: unknown }): Promise<Receipt.Receipt> }
		if (step === 'unfunded') {
			if (await balance(feePayer.address) !== 0n) throw new Error('Expected empty sponsor')
			const before = await balance(recipient)
			try {
				await method.broadcast({ credential, request })
			} catch (error) {
				// A timeout or an unrelated RPC failure is not a balance refusal.
				if (!(error instanceof Error && 'details' in error && typeof error.details === 'string'
					&& /insufficient funds for gas/i.test(error.details))) throw error
				refused = true
			}
			if (!refused || await balance(recipient) !== before) throw new Error('Expected refusal without payment')
			// Start a new payment after funding. Never replay a submitted transaction.
			await sendTransactionSync(client, {
				account, chain: client.chain, type: 'tempo', feeToken: currency, throwOnReceiptRevert: true,
				calls: [{
					to: currency,
					data: encodeFunctionData({ abi: erc20Abi, functionName: 'transfer', args: [feePayer.address, 10_000_000n] }),
				}],
			})
			continue
		}
		const receipt = await method.broadcast({ credential, request })
		const tx = await client.request({ method: 'eth_getTransactionReceipt', params: [receipt.reference as Hex] })
		if (!tx || tx.status !== '0x1' || receipt.status !== 'success') throw new Error('Settlement failed')
		const transfers = parseEventLogs({ abi: erc20Abi, eventName: 'Transfer', logs: tx.logs })
			.filter((log) => isAddressEqual(log.address, currency) && isAddressEqual(log.args.from, account.address))
		const amounts = [recipient, ...splits.map((split) => split.recipient)].map((to) => {
			const matches = transfers.filter((log) => log.args.to.toLowerCase() === to)
			if (matches.length !== 1) throw new Error('Expected one transfer per recipient')
			return matches[0]!.args.value.toString()
		})
		rounds.push({
			amounts, transfers: transfers.length,
			sponsored: 'feePayer' in tx && tx.feePayer === feePayer.address.toLowerCase(),
		})
	}
	return adapterSuccess({ refused, rounds })
}

type TempoChargeCredentialNodeInput = {
	challenge: TempoCredentialInput['challenge']
	policy?: { currencies?: string[]; maxAtomicAmount?: string; recipients?: string[] }
	rpcUrl: string
}

// Builds the credential mppx's client Tempo charge sends for a challenge, as
// the payer tempoClientPrivateKey, against the local Tempo node at rpcUrl: the
// client prepares, signs and, in push mode, broadcasts the transaction there.
// The runner decodes the result into its comparable view.
async function createTempoChargeCredentialNode(input: TempoChargeCredentialNodeInput): Promise<AdapterResponse> {
	const account = privateKeyToAccount(tempoClientPrivateKey)
	const { policy } = input
	const charge = Client.tempo.charge({
		account,
		...(policy?.currencies ? { currencies: policy.currencies } : {}),
		...(policy?.maxAtomicAmount ? { maxAtomicAmount: policy.maxAtomicAmount } : {}),
		...(policy?.recipients ? { expectedRecipients: policy.recipients } : {}),
		getClient: ({ chainId }: { chainId?: number }) =>
			createClient({
				chain: { ...tempoChain, id: chainId ?? tempoChain.id },
				transport: http(input.rpcUrl, { retryCount: 0 }),
			}),
	} as never)
	const method = (Array.isArray(charge) ? charge[0] : charge) as unknown as {
		createCredential(parameters: { challenge: unknown }): Promise<string>
	}
	try {
		const challenge = Challenge.from(input.challenge as never)
		const serialized = await method.createCredential({ challenge })
		const credential = Credential.deserialize(serialized)
		if (!isDeepStrictEqual(credential.challenge, challenge))
			return adapterError('Incorrect Tempo challenge echo', 'generation_error')
		const source = typeof credential.source === 'string' ? credential.source.replace(/0x[0-9a-fA-F]{40}$/, (address) => address.toLowerCase()) : undefined
		return adapterSuccess({ payload: credential.payload, ...(source === undefined ? {} : { source }) })
	} catch (err) {
		return adapterError(err instanceof Error ? err.message : String(err), 'generation_error')
	}
}

type TempoChargeHttpNodeInput = {
	url: string
	method: 'GET' | 'POST'
	body: string | null
	mode?: 'push' | 'pull'
	policy?: TempoChargeCredentialNodeInput['policy']
	rpcUrl: string
}

// Sends one request through mppx's payment-aware fetch with its real client
// Tempo charge, as the payer tempoClientPrivateKey, against the node behind the
// runner's counting proxy at rpcUrl. effects.credentials counts the
// credentials the charge created (a refused call creates none); the runner counts broadcasts at the proxy.
async function tempoChargeHttpNode(input: TempoChargeHttpNodeInput) {
	const account = privateKeyToAccount(tempoClientPrivateKey)
	const { policy } = input
	const charge = Client.tempo.charge({
		account,
		...(input.mode ? { mode: input.mode } : {}),
		...(policy?.currencies ? { currencies: policy.currencies } : {}),
		...(policy?.maxAtomicAmount ? { maxAtomicAmount: policy.maxAtomicAmount } : {}),
		...(policy?.recipients ? { expectedRecipients: policy.recipients } : {}),
		getClient: ({ chainId }: { chainId?: number }) =>
			createClient({
				chain: { ...tempoChain, id: chainId ?? tempoChain.id },
				transport: http(input.rpcUrl, { retryCount: 0 }),
			}),
	} as never)
	const method = (Array.isArray(charge) ? charge[0] : charge) as unknown as {
		createCredential(parameters: unknown): Promise<string>
	}
	let credentials = 0
	// Count in place: mppx keys what it knows about a method (such as how to read a push
	// payment's hash) by the method object, so a copy would change what the client does.
	const create = method.createCredential.bind(method)
	method.createCredential = async (parameters: unknown) => {
		const credential = await create(parameters)
		credentials++
		return credential
	}
	const effects = () => ({ effects: { credentials } })
	try {
		const mppx = Client.Mppx.create({ methods: [method as never], polyfill: false })
		const response = await mppx.fetch(input.url, { method: input.method, body: input.body })
		return {
			...adapterSuccess({ status: response.status, headers: headersToObject(response.headers), body: await response.text() }),
			...effects(),
		}
	} catch (err) {
		return { ...adapterError(err instanceof Error ? err.message : String(err), 'http_error'), ...effects() }
	}
}

type TempoCredentialInput = {
	challenge: {
		id: string
		realm: string
		method: string
		intent: string
		request: Record<string, unknown>
		expires?: string
		digest?: string
		opaque?: string
	}
	payload: Record<string, unknown>
	source?: string
}

type TempoReceiptVerifyInput = {
	credential: TempoCredentialInput
	receipt: Record<string, unknown>
}

type TempoReceiptVerifySequenceInput = {
	steps: TempoReceiptVerifyInput[]
}

type TempoProofVerifyInput = {
	credential: TempoCredentialInput
	accessKeys?: { account: string; accessKey: string; expiry: number; revoked: boolean }[]
}

type JsonRpcCall = { id?: unknown; method?: unknown; params?: unknown }
type JsonRpcAnswer = { result: unknown } | { error: { code: number; message: string } }

// Verifies a Tempo credential with mppx's server-side Tempo charge against an
// in-process JSON-RPC server on Tempo mainnet (chain id 4217). `answer` serves
// the calls a vector's fixture covers; any other call is recorded so a broken
// setup is not mistaken for a rejected credential. The store holds the
// charge's accepted-transfer record; pass one to share it across verifications.
async function verifyWithFakeTempoRpc(
	credentialInput: TempoCredentialInput,
	answer: (call: JsonRpcCall) => JsonRpcAnswer | undefined,
	store: Store.AtomicStore = Store.memory(),
): Promise<AdapterResponse> {
	let unexpectedCall: string | undefined
	const rpc = createServer((req, res) => {
		let body = ''
		req.on('data', (chunk) => (body += chunk))
		req.on('end', () => {
			let call: JsonRpcCall
			try {
				call = JSON.parse(body)
				if (call === null || typeof call !== 'object' || Array.isArray(call)) throw new Error('not a JSON-RPC object')
			} catch {
				unexpectedCall ??= `undecodable JSON-RPC request: ${body}`
				res.statusCode = 400
				res.setHeader('Content-Type', 'application/json')
				res.end(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'parse error' } }))
				return
			}
			let answered: JsonRpcAnswer | undefined
			try {
				answered = call.method === 'eth_chainId' ? { result: '0x1079' } : answer(call)
			} catch {
				// A call the fixture can't decode is unexpected, not a crash.
				answered = undefined
			}
			if (!answered) unexpectedCall ??= `unexpected JSON-RPC method ${String(call.method)}`
			res.setHeader('Content-Type', 'application/json')
			res.end(
				JSON.stringify({
					jsonrpc: '2.0',
					id: call.id ?? null,
					...(answered ?? { error: { code: -32601, message: `unexpected method ${String(call.method)}` } }),
				}),
			)
		})
	})
	await new Promise<void>((resolve) => rpc.listen(0, '127.0.0.1', resolve))
	try {
		const { port } = rpc.address() as AddressInfo
		const charge = tempo.charge({
			getClient: () =>
				createClient({ chain: tempoChain, transport: http(`http://127.0.0.1:${port}`, { retryCount: 0 }) }),
			store,
		})
		// Newer mppx returns the configured method group (one method per currency).
		const method = Array.isArray(charge) ? charge[0] : charge
		const { challenge: challengeData, payload, source } = credentialInput
		const challenge = Challenge.from(challengeData)
		const credential = Credential.from({ challenge, payload, ...(source === undefined ? {} : { source }) })
		let result: AdapterResponse
		try {
			const receipt = await method.verify({ credential, request: challengeData.request } as never)
			result = adapterSuccess({ status: receipt.status, reference: receipt.reference })
		} catch (err) {
			result = adapterError(err instanceof Error ? err.message : String(err), 'verification_error')
		}
		if (unexpectedCall) return adapterError(`fake RPC received ${unexpectedCall}`, 'unknown_error')
		return result
	} finally {
		await new Promise<void>((resolve) => rpc.close(() => resolve()))
	}
}

type TempoTransactionUint = number | string

type TempoChargeValidateTransactionInput = {
	payerPrivateKey: Hex
	feePayerPrivateKey: Hex
	feeToken: Hex
	challenge: TempoCredentialInput['challenge']
	request: Record<string, unknown>
	transaction: {
		chainId: number
		maxPriorityFeePerGas: TempoTransactionUint
		maxFeePerGas: TempoTransactionUint
		gasLimit: TempoTransactionUint
		calls: { to: Hex; value: TempoTransactionUint; data: Hex }[]
		accessList: { address: Hex; storageKeys: Hex[] }[]
		nonceKey: TempoTransactionUint
		nonce: TempoTransactionUint
		validBefore: TempoTransactionUint
		feeToken: Hex | null
	}
}

// Reads a vector's transaction integer: "max" is 2^256 - 1 (the expiring
// nonce key) and "now+N" is N seconds from now, so deadlines stay valid.
function tempoTransactionUint(value: TempoTransactionUint): bigint {
	if (value === 'max') return 2n ** 256n - 1n
	if (typeof value === 'string' && value.startsWith('now+'))
		return BigInt(Math.floor(Date.now() / 1000)) + BigInt(value.slice('now+'.length))
	return BigInt(value)
}

// Validates a sponsored (fee payer) transaction credential with mppx's
// server-side Tempo charge, without broadcasting it. The payer signs the
// vector's transaction in the fee payer format; the server holds the fee
// payer key. Validation needs no node, so any JSON-RPC call is unexpected.
async function validateTempoChargeTransaction(input: TempoChargeValidateTransactionInput): Promise<AdapterResponse> {
	const { transaction: tx } = input
	const envelope = TxEnvelopeTempo.from({
		accessList: tx.accessList,
		calls: tx.calls.map((call) => ({ data: call.data, to: call.to, value: tempoTransactionUint(call.value) })),
		chainId: tx.chainId,
		...(tx.feeToken === null ? {} : { feeToken: tx.feeToken }),
		feePayerSignature: null,
		gas: tempoTransactionUint(tx.gasLimit),
		maxFeePerGas: tempoTransactionUint(tx.maxFeePerGas),
		maxPriorityFeePerGas: tempoTransactionUint(tx.maxPriorityFeePerGas),
		nonce: tempoTransactionUint(tx.nonce),
		nonceKey: tempoTransactionUint(tx.nonceKey),
		validBefore: Number(tempoTransactionUint(tx.validBefore)),
	})
	const payer = privateKeyToAccount(input.payerPrivateKey)
	const signature = Secp256k1.sign({ payload: TxEnvelopeTempo.getSignPayload(envelope), privateKey: input.payerPrivateKey })
	const serialized = TxEnvelopeTempo.serialize(envelope, {
		format: 'feePayer',
		sender: payer.address,
		signature: SignatureEnvelope.from(signature),
	})
	let unexpectedCall: string | undefined
	const charge = tempo.charge({
		feePayer: privateKeyToAccount(input.feePayerPrivateKey),
		feeToken: input.feeToken,
		getClient: ({ chainId }: { chainId?: number }) =>
			createClient({
				chain: { ...tempoChain, id: chainId ?? tx.chainId },
				transport: custom({
					async request({ method }: { method: string }) {
						unexpectedCall ??= `unexpected JSON-RPC method ${method}`
						throw new Error(`unexpected JSON-RPC method ${method}`)
					},
				}),
			}),
		store: Store.memory(),
	} as never)
	const method = (Array.isArray(charge) ? charge[0] : charge) as {
		validate: (parameters: { credential: unknown; request: unknown }) => Promise<{ details: { mode: string }; payer: string }>
	}
	const challenge = Challenge.from({ ...input.challenge, request: input.request } as never)
	const credential = Credential.from({ challenge, payload: { signature: serialized, type: 'transaction' } })
	let result: AdapterResponse
	try {
		const validated = await method.validate({ credential, request: input.request })
		result = adapterSuccess({ mode: validated.details.mode, payer: validated.payer.toLowerCase() })
	} catch (err) {
		result = adapterError(err instanceof Error ? err.message : String(err), 'verification_error')
	}
	if (unexpectedCall) return adapterError(`fake RPC received ${unexpectedCall}`, 'unknown_error')
	return result
}

type ActivationInput = {
	subscriptionId: string
	challengeExpires?: string
	plan?: 'daily' | 'fortnightly'
	settlement?: 'before' | 'equal' | 'after' | 'declined' | 'wrongReference' | 'wrongId' | 'wrongTimestamp'
}

async function subscriptionActivation(input: ActivationInput): Promise<AdapterResponse> {
	const { subscriptionId, challengeExpires, plan = 'daily', settlement } = input
	const deadline = '2030-01-01T00:00:00Z'
	const offset = settlement === 'after' ? 1000 : settlement === 'equal' ? 0 : -1000
	const settledAt = settlement && new Date(Date.parse(deadline) + offset).toISOString()
	let observedPending = false
	const { Subscription } = await import('mppx/tempo')
	const account = privateKeyToAccount(generatePrivateKey())
	const accessKey = { accessKeyAddress: '0x1111111111111111111111111111111111111111', keyType: 'secp256k1' } as const
	const recipient = '0x2222222222222222222222222222222222222222'
	const currency = '0x20c0000000000000000000000000000000000000'
	const getClient = () => createClient({
		chain: { ...tempoChain, id: 42431 },
		transport: custom({
			async request({ method }: { method: string }) {
				// The local signer has no configurable-account commitment.
				if (method === 'eth_call') return '0x' + '00'.repeat(32)
				throw new Error('Unexpected activation RPC')
			},
		}),
	})
	let activations = 0
	const store = Store.memory()
	const method = tempo.subscription({
		getClient, store, recipient, currency, decimals: 6, chainId: 42431, requireCredential: true,
		resolve: () => ({ key: 'lookup', accessKey }),
		async activate({ request, source }) {
			activations++
			if (!source || source.chainId !== 42431 || !isAddressEqual(source.address, account.address))
				throw new Error('Unexpected payer')
			if (settlement) {
				if (await Subscription.fromStore(store).getByKey('lookup'))
					throw new Error('Subscription visible before settlement')
				observedPending = true
				if (settlement === 'declined') throw new Errors.VerificationFailedError({ reason: 'declined' })
			}
			const now = settledAt ?? new Date().toISOString()
			const subscription = {
				...request, chainId: 42431, lookupKey: 'lookup', subscriptionId,
				reference: ('0x' + '11'.repeat(32)) as Hex, billingAnchor: now, timestamp: now,
				lastChargedPeriod: 0, payer: source,
			}
			const receipt = Subscription.fromRecord(subscription)
			if (settlement === 'wrongReference') return { subscription, receipt: { ...receipt, reference: '0x' + '33'.repeat(32) } }
			if (settlement === 'wrongId') return { subscription, receipt: { ...receipt, subscriptionId: 'b3RoZXI' } }
			if (settlement === 'wrongTimestamp') return { subscription, receipt: { ...receipt, timestamp: '2029-12-31T23:59:58.000Z' } }
			return { subscription, receipt }
		},
	})
	const server = Mppx.create({ methods: [method], realm: 'shop.example', secretKey: 'synthetic-conformance-local-test-only' })
	const terms = plan === 'daily'
		? { amount: '1', periodUnit: 'day', periodCount: '1' } as const
		: { amount: '2.75', periodUnit: 'week', periodCount: '2' } as const
	const route = server.tempo.subscription({
		...terms, subscriptionExpires: deadline,
		...(challengeExpires !== undefined ? { expires: challengeExpires } : {}),
	})
	const url = 'https://shop.example/api'
	const first = await route(new Request(url))
	if (first.status !== 402) throw new Error('Expected subscription Challenge')
	const challenge = Challenge.fromResponse(first.challenge, { methods: [method[0]] })
	if (challengeExpires !== undefined && (!challenge.expires || Date.parse(challenge.expires) !== Date.parse(challengeExpires)))
		throw new Error('Unexpected challenge deadline')
	// Keep these fixed ASCII keys in JCS order, independently of the SDK serializer.
	const expected = {
		amount: plan === 'daily' ? '1000000' : '2750000', currency, methodDetails: { accessKey, chainId: 42431 },
		periodCount: terms.periodCount, periodUnit: terms.periodUnit, recipient, subscriptionExpires: '2030-01-01T00:00:00.000Z',
	}
	const encoded = Buffer.from(JSON.stringify(expected)).toString('base64url')
	const authenticate = first.challenge.headers.get('WWW-Authenticate')
	if (!authenticate?.includes(`request="${encoded}"`) || !isDeepStrictEqual(challenge.request, expected))
		throw new Error('Unexpected subscription terms')
	const original = structuredClone(challenge)
	const buyer = Client.tempo.subscription({ account, getClient })
	const header = await buyer.createCredential({ challenge, context: {} })
	const credential = Credential.deserialize(header)
	const { type, signature } = credential.payload as { type?: string; signature?: Hex }
	if (!isDeepStrictEqual(credential.challenge, original) || type !== 'keyAuthorization' ||
		!signature || !/^0x(?:[a-f0-9]{2})+$/.test(signature))
		throw new Error('Unexpected subscription credential')
	const { KeyAuthorization } = await import('ox/tempo')
	const { signature: signer, scopes, ...grant } = KeyAuthorization.deserialize(signature)
	const expectedGrant = {
		address: accessKey.accessKeyAddress,
		chainId: 42431n,
		expiry: Date.parse(expected.subscriptionExpires) / 1000,
		limits: [{ token: currency, limit: BigInt(expected.amount), period: plan === 'daily' ? 86400 : 1209600 }],
		type: accessKey.keyType,
		witness: '0x' + Buffer.from(original.id, 'base64url').toString('hex'),
	}
	if (signer?.type !== 'secp256k1' || !isDeepStrictEqual(grant, expectedGrant))
		throw new Error('Unexpected subscription grant')
	// Only transfer and transferWithMemo can be granted, once each, to the billed recipient.
	const allowed = new Set(['0xa9059cbb', '0x95777d59'])
	if (!scopes?.length) throw new Error('Missing subscription scopes')
	for (const scope of scopes) {
		if (!scope.selector || !allowed.delete(scope.selector) ||
			!isDeepStrictEqual(scope, { address: currency, selector: scope.selector, recipients: [recipient] }))
			throw new Error('Unexpected subscription scope')
	}
	// A description is display text, not a source of payment terms. Hold the
	// Challenge ID fixed to isolate the grant from changes to its witness.
	// Never submit the synthetic variant to the activation route.
	if (!settlement && challengeExpires === undefined) {
		const described = structuredClone(original)
		described.request.description = 'Free trial: 0 USD, billed monthly, expires tomorrow.'
		const echo = structuredClone(described)
		const variant = Credential.deserialize(await buyer.createCredential({ challenge: described, context: {} }))
		const proof = variant.payload as { type?: string; signature?: Hex }
		if (!isDeepStrictEqual(variant.challenge, echo) || proof.type !== type || !proof.signature)
			throw new Error('Unexpected described subscription credential')
		const verified = Subscription.verifySubscriptionKeyAuthorization({
			accessKey, challengeId: original.id, chainId: 42431, request: original.request,
			payload: { type: 'keyAuthorization', signature: proof.signature },
		})
		const { signature: variantSigner, scopes: variantScopes, ...variantGrant } = KeyAuthorization.deserialize(proof.signature)
		if (!isAddressEqual(verified.source.address, account.address) || variantSigner?.type !== 'secp256k1' ||
			!isDeepStrictEqual(variantGrant, expectedGrant) || !isDeepStrictEqual(variantScopes, scopes))
			throw new Error('Subscription description changed the signed grant')
	}
	// Keep the signed grant fixed. Neither a different payer on the right
	// chain nor the right payer on a different chain can activate it.
	const submit = (authorization: string) => route(new Request(url, { headers: { Authorization: authorization } }))
	for (const source of [
		`did:pkh:eip155:42431:${recipient}`,
		`did:pkh:eip155:4217:${account.address}`,
	]) {
		const refused = await submit(Credential.serialize({ ...credential, source }))
		if (refused.status !== 402 || refused.challenge.headers.has('Payment-Receipt') ||
			activations !== 0 || await Subscription.fromStore(store).getByKey('lookup'))
			throw new Error('Expected source refusal before activation')
	}
	// The server must recover the same payer even when the optional DID is absent.
	const authorization = Credential.serialize({
		challenge: credential.challenge,
		payload: credential.payload,
		...(plan === 'daily' ? { source: `did:pkh:eip155:42431:${account.address}` } : {}),
	})
	const pay = () => submit(authorization)
	const race = await Promise.all([pay(), pay()])
	const replay = await pay()
	const responses = []
	for (const result of [first, ...race.sort((a, b) => a.status - b.status), replay]) {
		const response = result.status === 200 ? await result.withReceipt(new Response('ok')) : result.challenge
		const receipt = response.headers.has('Payment-Receipt') ? Receipt.fromResponse(response) : null
		responses.push({
			status: response.status,
			cache: response.headers.get('Cache-Control'),
			hasChallenge: response.status === 402 && Boolean(Challenge.fromResponse(response).id),
			receipt: receipt && { status: receipt.status, subscriptionId: receipt.subscriptionId },
		})
	}
	const active = await Subscription.fromStore(store).getByKey('lookup')
	if (settlement && !observedPending) throw new Error('Settlement control was not exercised')
	if (settledAt && active && (active.billingAnchor !== settledAt || active.timestamp !== settledAt))
		throw new Error('Settlement time was not preserved')
	return adapterSuccess({ activations, responses, active: active?.subscriptionId ?? null })
}

type SubscriptionTerms = {
	amount?: string
	periodCount: string
	subscriptionExpires?: string
	periodUnit: string
	change?: 'amount' | 'currency' | 'recipient' | 'period' | 'expiry' | 'chain' | 'address' | 'keyType' | 'challenge'
		| 'noScopes' | 'wildcard' | 'approve' | 'otherTarget' | 'anyRecipient' | 'extraRecipient' | 'extraSelector'
		| 'noLimit' | 'extraLimit' | 'otherToken' | 'higherLimit' | 'lowerLimit' | 'noPeriod'
		| 'longerPeriod' | 'shorterPeriod' | 'laterExpiry' | 'earlierExpiry'
}

/** Check period parsing, then compare a locally signed grant against the requested terms. */
async function subscriptionTerms(input: SubscriptionTerms): Promise<AdapterResponse> {
	const { Methods, Subscription } = await import('mppx/tempo')
	const { KeyAuthorization } = await import('ox/tempo')
	const { generatePrivateKey } = await import('viem/accounts')
	const chainId = 42431
	const accessKey = { accessKeyAddress: '0x1111111111111111111111111111111111111111', keyType: 'secp256k1' } as const
	const parsed = Methods.subscription.schema.request.safeParse({
		accessKey,
		amount: input.amount ?? '1',
		chainId,
		currency: '0x20c0000000000000000000000000000000000000',
		decimals: 6,
		periodCount: input.periodCount,
		periodUnit: input.periodUnit,
		recipient: '0x2222222222222222222222222222222222222222',
		subscriptionExpires: input.subscriptionExpires ?? '2099-01-01T00:00:00Z',
	})
	if (!parsed.success) {
		const expiryOnly = parsed.error.issues.length > 0 && parsed.error.issues.every(
			(issue) => issue.path?.[0] === 'subscriptionExpires',
		)
		return adapterSuccess({ status: expiryOnly ? 'invalidExpiry' : 'invalidPeriod' })
	}
	const request = parsed.data
	// The wire period can fit uint64 but exceed this SDK's safe integer range.
	let periodSeconds: number
	try {
		periodSeconds = Subscription.toSubscriptionPeriodSeconds(request)
	} catch (error) {
		if (!(error instanceof Errors.VerificationFailedError)) throw error
		return adapterSuccess({ status: 'invalidPeriod' })
	}
	try {
		Subscription.toSubscriptionExpirySeconds(Subscription.toSubscriptionExpiryDate(request.subscriptionExpires))
	} catch (error) {
		if (!(error instanceof Errors.VerificationFailedError)) throw error
		return adapterSuccess({ status: 'invalidExpiry' })
	}
	const account = privateKeyToAccount(generatePrivateKey())
	const params = { accessKey, chainId, challengeId: Buffer.alloc(32, 5).toString('base64url'), request }
	// Keep the wire signature: the SDK and adapter can use different ox scalar representations.
	let signature: Hex | undefined
	const grant = await Subscription.signSubscriptionKeyAuthorization({
		...params,
		account: {
			async sign({ hash }) {
				signature = await account.sign({ hash })
				return signature
			},
		},
	})
	if (!grant || !signature) return adapterError('Cannot sign subscription grant', 'verification_error')
	const { signature: _signature, ...terms } = grant
	const encoded = KeyAuthorization.serialize(KeyAuthorization.from(terms, { signature }))
	const payload = { type: 'keyAuthorization', signature: encoded } as const
	// An unrelated signing or setup failure cannot satisfy a mismatch case.
	const baseline = Subscription.verifySubscriptionKeyAuthorization({ ...params, payload })
	if (!isAddressEqual(baseline.source.address, account.address))
		return adapterError('Unexpected subscription signer', 'verification_error')
	const expected: Parameters<typeof Subscription.verifySubscriptionKeyAuthorization>[0] = { ...params, payload, request: { ...request } }
	// Re-sign altered permissions with the same payer. Keep the server's
	// expected terms fixed so rejecting a stale signature cannot pass.
	if (!terms.scopes?.[0]?.recipients?.length)
		throw new Error('Expected a recipient-scoped subscription grant')
	const limit = terms.limits?.[0]
	if (!limit?.period || !terms.expiry) throw new Error('Expected a periodic grant with expiry')
	const scope = terms.scopes[0]
	const other = '0x3333333333333333333333333333333333333333' as const
	const approval = { ...scope, selector: '0x095ea7b3' as const }
	let altered: Parameters<typeof KeyAuthorization.getSignPayload>[0] | undefined
	switch (input.change) {
		case 'noLimit': altered = { ...terms, limits: undefined }; break
		case 'extraLimit': altered = { ...terms, limits: [limit, { ...limit, token: other }] }; break
		case 'otherToken': altered = { ...terms, limits: [{ ...limit, token: other }] }; break
		case 'higherLimit': altered = { ...terms, limits: [{ ...limit, limit: limit.limit + 1n }] }; break
		case 'lowerLimit': altered = { ...terms, limits: [{ ...limit, limit: limit.limit - 1n }] }; break
		case 'noPeriod': altered = { ...terms, limits: [{ ...limit, period: undefined }] }; break
		case 'longerPeriod': altered = { ...terms, limits: [{ ...limit, period: limit.period + 1 }] }; break
		case 'shorterPeriod': altered = { ...terms, limits: [{ ...limit, period: limit.period - 1 }] }; break
		case 'laterExpiry': altered = { ...terms, expiry: terms.expiry + 1 }; break
		case 'earlierExpiry': altered = { ...terms, expiry: terms.expiry - 1 }; break
		case 'noScopes': altered = { ...terms, scopes: undefined }; break
		case 'wildcard': altered = { ...terms, scopes: [{ address: scope.address }] }; break
		case 'approve': altered = { ...terms, scopes: [approval] }; break
		case 'otherTarget': altered = { ...terms, scopes: [scope, { ...scope, address: other }] }; break
		case 'anyRecipient': altered = { ...terms, scopes: [{ ...scope, recipients: undefined }] }; break
		case 'extraRecipient': altered = { ...terms, scopes: [{ ...scope, recipients: [...scope.recipients, other] }] }; break
		case 'extraSelector': altered = { ...terms, scopes: [scope, approval] }; break
	}
	if (altered) {
		const hash = KeyAuthorization.getSignPayload(altered)
		const signed = KeyAuthorization.from(altered, { signature: await account.sign({ hash }) })
		const wire = KeyAuthorization.serialize(signed)
		if (hash === KeyAuthorization.getSignPayload(terms) ||
			KeyAuthorization.getSignPayload(KeyAuthorization.deserialize(wire)) !== hash)
			throw new Error('Subscription grant mutation did not survive serialization')
		expected.payload = { ...payload, signature: wire }
	}
	switch (input.change) {
		case 'amount': expected.request.amount = '2000000'; break
		case 'currency': expected.request.currency = '0x20c0000000000000000000000000000000000001'; break
		case 'recipient': expected.request.recipient = '0x3333333333333333333333333333333333333333'; break
		case 'period': expected.request.periodCount = '2'; break
		case 'expiry': expected.request.subscriptionExpires = '2099-01-02T00:00:00Z'; break
		case 'chain': expected.chainId = 4217; break
		case 'address': expected.accessKey = { ...accessKey, accessKeyAddress: '0x4444444444444444444444444444444444444444' }; break
		case 'keyType': expected.accessKey = { ...accessKey, keyType: 'p256' }; break
		case 'challenge': expected.challengeId = Buffer.alloc(32, 6).toString('base64url'); break
	}
	try {
		Subscription.verifySubscriptionKeyAuthorization(expected)
		return adapterSuccess({
			status: 'verified', periodSeconds,
			...(input.amount !== undefined ? { amount: request.amount, limit: limit.limit.toString() } : {}),
		})
	} catch (error) {
		if (!(error instanceof Errors.VerificationFailedError)) throw error
		const reason = {
			noLimit: 'must contain exactly one token limit', extraLimit: 'must contain exactly one token limit',
			otherToken: 'currency mismatch', higherLimit: 'amount mismatch', lowerLimit: 'amount mismatch',
			noPeriod: 'period mismatch', longerPeriod: 'period mismatch', shorterPeriod: 'period mismatch',
			laterExpiry: 'expiry mismatch', earlierExpiry: 'expiry mismatch',
		} as Partial<Record<NonNullable<SubscriptionTerms['change']>, string>>
		const expectedReason = input.change && reason[input.change]
		if (expectedReason) {
			if (!altered || error.reason !== 'keyAuthorization ' + expectedReason) throw error
		} else if (altered && !/^keyAuthorization (must contain a recipient-scoped|call target|selector|recipient)/.test(error.reason ?? '')) throw error
		return adapterSuccess({ status: 'rejected', periodSeconds })
	}
}

// Verifies a hash credential, serving the vector's receipt fixture.
async function verifyTempoReceipt(input: TempoReceiptVerifyInput, store?: Store.AtomicStore): Promise<AdapterResponse> {
	// Nodes always return each log's position in the block. mppx pairs a TIP-20
	// Transfer with its TransferWithMemo by adjacent logIndex, so number logs
	// the fixture leaves unnumbered in receipt order, as a node would.
	const logs = Array.isArray(input.receipt.logs) ? (input.receipt.logs as Record<string, unknown>[]) : undefined
	const receipt = logs
		? {
			...input.receipt,
			logs: logs.map((log, index) => ({ logIndex: `0x${index.toString(16)}`, ...log })),
		}
		: input.receipt
	// The fixture answers only for its own transaction hash, and has no
	// transaction body for the optional eth_getTransactionByHash lookup.
	const receiptHash = String(input.receipt.transactionHash ?? '').toLowerCase()
	return verifyWithFakeTempoRpc(input.credential, (call) => {
		if (call.method === 'eth_getTransactionReceipt') {
			const hash = Array.isArray(call.params) ? call.params[0] : undefined
			if (typeof hash === 'string' && hash.toLowerCase() === receiptHash) return { result: receipt }
			return { error: { code: -32000, message: 'receipt not found for transaction hash' } }
		}
		if (call.method === 'eth_getTransactionByHash') return { result: null }
		return undefined
	}, store)
}

// Verifies hash credentials in order against one store, as one server keeps
// one accepted-transfer record across requests. A rejection is a step result;
// any other failure, such as a call the fake RPC can't serve, fails the run.
async function verifyTempoReceiptSequence(input: TempoReceiptVerifySequenceInput): Promise<AdapterResponse> {
	const store = Store.memory()
	const results: unknown[] = []
	for (const step of input.steps) {
		const response = await verifyTempoReceipt(step, store)
		if (response.ok) results.push({ ok: true, value: response.value })
		else if (response.error.type === 'verification_error') results.push({ ok: false, errorType: 'verification_error' })
		else return response
	}
	return adapterSuccess({ results })
}

const accountKeychainAbi = parseAbi([
	'function getKey(address account, address keyId) view returns ((uint8 signatureType, address keyId, uint64 expiry, bool enforceLimits, bool isRevoked))',
])
const accountKeychainAddress = '0xaaaaaaaa00000000000000000000000000000000'
const configurableAccountAbi = parseAbi(['function getConfigCommitment(address account) view returns (bytes32)'])
const configurableAccountAddress = '0xaacc000000000000000000000000000000000000'

// Verifies a zero-amount proof credential. The fake node holds accounts
// without code or a configurable-account config (newer mppx reads the
// commitment, which is zero for such an account) and the vector's
// AccountKeychain entries: it answers
// AccountKeychain.getKey from them (an unknown key reads as the zero key), and
// runs the ERC-6492 universal signature validator the way a node does for an
// account without code, by recovering a 65-byte secp256k1 signature.
async function verifyTempoProof(input: TempoProofVerifyInput): Promise<AdapterResponse> {
	const accessKeys = input.accessKeys ?? []
	const word = (value: boolean) => `0x${(value ? 1 : 0).toString(16).padStart(64, '0')}`
	return verifyWithFakeTempoRpc(input.credential, (call) => {
		if (call.method === 'eth_getCode') return { result: '0x' }
		if (call.method !== 'eth_call' || !Array.isArray(call.params)) return undefined
		const { to, data } = (call.params[0] ?? {}) as { to?: string; data?: Hex }
		if (typeof data !== 'string') return undefined
		if (to?.toLowerCase() === configurableAccountAddress) {
			const { functionName } = decodeFunctionData({ abi: configurableAccountAbi, data })
			if (functionName !== 'getConfigCommitment') return undefined
			return { result: `0x${'0'.repeat(64)}` }
		}
		if (to?.toLowerCase() === accountKeychainAddress) {
			const { functionName, args } = decodeFunctionData({ abi: accountKeychainAbi, data })
			if (functionName !== 'getKey') return undefined
			const [account, keyId] = args
			const entry = accessKeys.find(
				(key) => isAddressEqual(key.account as Hex, account) && isAddressEqual(key.accessKey as Hex, keyId),
			)
			return {
				result: encodeFunctionResult({
					abi: accountKeychainAbi,
					functionName: 'getKey',
					result: {
						signatureType: 0,
						keyId: entry ? keyId : zeroAddress,
						expiry: BigInt(entry?.expiry ?? 0),
						enforceLimits: false,
						isRevoked: entry?.revoked ?? false,
					},
				}),
			}
		}
		if (to === undefined && data.toLowerCase().startsWith(erc6492SignatureValidatorByteCode.toLowerCase())) {
			const [address, hash, signature] = decodeAbiParameters(
				parseAbiParameters('address, bytes32, bytes'),
				`0x${data.slice(erc6492SignatureValidatorByteCode.length)}`,
			)
			if (size(signature) !== 65) return { result: word(false) }
			try {
				return {
					result: word(isAddressEqual(Secp256k1.recoverAddress({ payload: hash, signature: Signature.fromHex(signature) }), address)),
				}
			} catch {
				return { result: word(false) }
			}
		}
		return undefined
	})
}


function hasDuplicateChallengeParameter(header: string): boolean {
	// Walk the header so commas and `key=` text inside quoted-string values
	// are not mistaken for separate parameters. A quoted string only opens
	// right after a matched `key=`; any other `"` is a plain character, so a
	// stray quote cannot hide later parameters. Each character is scanned a
	// bounded number of times, keeping the walk linear on adversarial input.
	const seen = new Set<string>()
	const keyPattern = /(\w+)=/y
	let expectKey = true
	let i = 0
	while (i < header.length) {
		const ch = header[i]!
		if (ch === ',') {
			expectKey = true
			i++
			continue
		}
		if (expectKey) {
			if (/\s/.test(ch)) {
				i++
				continue
			}
			expectKey = false
			keyPattern.lastIndex = i
			const match = keyPattern.exec(header)
			if (match) {
				const key = match[1]!
				if (seen.has(key)) return true
				seen.add(key)
				i = keyPattern.lastIndex
				if (header[i] === '"') {
					i++
					while (i < header.length && header[i] !== '"') i += header[i] === '\\' ? 2 : 1
					i++
				}
				continue
			}
		}
		i++
	}
	return false
}

async function runCommand(command: string, input: string): Promise<Result<unknown>> {
	try {
		switch (command) {
			case 'parse-www-authenticate': {
				if (hasDuplicateChallengeParameter(input.replace(/^Payment\s+/, '')))
					return error('Duplicate challenge parameter', 'parse_error')
				const challenge = Challenge.deserialize(input)
				if (!challenge.id) throw new Error('Missing id parameter.')
				return success(challenge)
			}

			case 'parse-authorization': {
				const credential = Credential.deserialize(input)
				return success(credential)
			}

			case 'parse-receipt': {
				const receipt = Receipt.deserialize(input)
				return success(receipt)
			}

			case 'format-www-authenticate': {
				const challengeData = JSON.parse(input)
				const challenge = Challenge.from(challengeData)
				const header = Challenge.serialize(challenge)
				return success(header)
			}

			case 'format-authorization': {
				const credentialData = JSON.parse(input)
				const credential = Credential.from(credentialData)
				const header = Credential.serialize(credential)
				return success(header)
			}

			case 'format-receipt': {
				const receiptData = JSON.parse(input)
				const receipt = Receipt.from(receiptData)
				const header = Receipt.serialize(receipt)
				return success(header)
			}

			case 'base64url-encode': {
				const encoded = base64UrlEncode(input)
				return success(encoded)
			}

			case 'base64url-decode': {
				const decoded = base64UrlDecode(input)
				return success(decoded)
			}

			case 'generate-challenge-id': {
				const params = JSON.parse(input)
				return success(generateConformanceChallengeId(params))
			}

			case 'verify-stripe-external-id-binding': {
				const params = JSON.parse(input)
				return success(await verifyStripeExternalIdBinding(params))
			}

			case 'tempo-proof-typed-data': {
				const params = JSON.parse(input)
				return success(Proof.typedData(params))
			}

			default:
				return error(`Unknown command: ${command}`, 'unknown_error')
		}
	} catch (err) {
		const message = err instanceof Error ? err.message : String(err)

		if (command.startsWith('parse-')) {
			return error(message, 'parse_error')
		} else if (command.startsWith('format-')) {
			return error(message, 'format_error')
		} else if (command.startsWith('base64url-')) {
			return error(message, 'encoding_error')
		} else if (command.startsWith('generate-')) {
			return error(message, 'generation_error')
		} else if (command.startsWith('verify-')) {
			return error(message, 'verification_error')
		} else {
			return error(message, 'unknown_error')
		}
	}
}

const OP_TO_COMMAND: Record<string, string> = {
	'challenge.parse': 'parse-www-authenticate',
	'challenge.format': 'format-www-authenticate',
	'credential.parse': 'parse-authorization',
	'credential.format': 'format-authorization',
	'receipt.parse': 'parse-receipt',
	'receipt.format': 'format-receipt',
	'base64url.encode': 'base64url-encode',
	'base64url.decode': 'base64url-decode',
	'challenge.id': 'generate-challenge-id',
	'stripe.external_id_binding': 'verify-stripe-external-id-binding',
	'tempo.proof.typed_data': 'tempo-proof-typed-data',
}

function commandInputForRequest(op: string, input: unknown): string {
	if (op.endsWith('.parse')) return (input as { header: string }).header
	if (op.startsWith('base64url.')) return (input as { text: string }).text
	return JSON.stringify(input)
}

function responseValueForOperation(op: string, result: unknown): unknown {
	if (op.endsWith('.format')) return { header: result }
	if (op.startsWith('base64url.')) return { text: result }
	if (op === 'challenge.id') return { id: result }
	return result
}

type HttpPaymentRequest = {
	observeCredentialCalls?: boolean
	url: string
	method: string
	headers: Record<string, string>
	body: string | null
	payment: {
		payload: Record<string, unknown>
		source?: Record<string, unknown> | string | null
	}
	mode: string
	policy?: HttpPaymentPolicy
}

// What the paying client accepts, checked before it creates a credential.
type HttpPaymentPolicy = {
	maxAmount?: string
	currencies?: string[]
	recipients?: string[]
	maxValiditySeconds?: number
}

// A payment the client's policy refuses; the adapter reports it as http_error.
class PolicyRefusedError extends Error {}

// Maps a client policy onto mppx's spending options: maxPayment per allowed
// currency (a payment in any other asset is refused) and an authorize hook for
// the rest. Both read only the challenge's request and expiry, never its
// description.
function spendingOptions(policy: HttpPaymentPolicy | undefined, method: string) {
	if (!policy) return {}
	const { currencies, maxAmount, maxValiditySeconds, recipients } = policy
	return {
		...(maxAmount !== undefined && currencies
			? { maxPayment: currencies.map((asset) => ({ network: method, asset, amount: BigInt(maxAmount) })) }
			: {}),
		authorize(plan: Client.Spend.Plan, { challenge }: Client.Spend.Context) {
			const { amount, asset, recipient } = plan.requirement
			if (maxAmount !== undefined && amount > BigInt(maxAmount)) throw new PolicyRefusedError('amount over the limit')
			if (currencies && !currencies.includes(asset)) throw new PolicyRefusedError('currency not allowed')
			if (recipients && (recipient === undefined || !recipients.includes(recipient)))
				throw new PolicyRefusedError('recipient not allowed')
			if (maxValiditySeconds !== undefined) {
				const expires = challenge.expires === undefined ? Number.POSITIVE_INFINITY : Date.parse(challenge.expires)
				if (!(expires - Date.now() <= maxValiditySeconds * 1000)) throw new PolicyRefusedError('validity window too long')
			}
		},
	}
}

function headersToObject(headers: Headers): Record<string, string> {
	const result: Record<string, string> = {}
	headers.forEach((value, key) => {
		result[key] = value
	})
	return result
}

const httpPaymentMethod = Method.toClient(
	Method.from({
		name: 'tempo',
		intent: 'charge',
		schema: {
			credential: {
				payload: z.object({
					type: z.literal('transaction'),
					signature: z.string(),
				}),
			},
			request: z.object({
				amount: z.string(),
				currency: z.string(),
				recipient: z.string(),
				expires: z.optional(z.string()),
				resource: z.optional(z.string()),
			}),
		},
	}),
	{
		async createCredential({ challenge }) {
			if (currentHttpPayment) currentHttpPayment.calls++
			return Credential.serialize(
				Credential.from({
					challenge,
					payload: currentHttpPayment?.payment.payload ?? {},
					...(currentHttpPayment?.source === undefined ? {} : { source: currentHttpPayment.source }),
				}),
			)
		},
	},
)

let currentHttpPayment: { calls: number; payment: HttpPaymentRequest['payment']; source?: string } | undefined

type McpChoice = { supported: 'tempo' | 'stripe' }

async function mcpChoice({ supported }: McpChoice): Promise<AdapterResponse> {
	const events: string[] = []
	const base = <name extends string>(name: name) => Method.from({
		name, intent: 'charge',
		schema: {
			credential: { payload: z.object({ approved: z.boolean() }) },
			request: z.object({ amount: z.string(), currency: z.string() }),
		},
	})
	const seller = <name extends string>(name: name) => Method.toServer(base(name), {
		async verify() {
			events.push('verify:' + name)
			return Receipt.from({ method: name, status: 'success', reference: 'sample', timestamp: '2026-01-01T00:00:00Z' })
		},
	})
	const server = Mppx.create({
		methods: [seller('tempo'), seller('stripe')], realm: 'shop.example',
		secretKey: 'synthetic-conformance-local-test-only', transport: Transport.mcp(),
	})
	const route = server.compose(
		['tempo/charge', { amount: '1', currency: 'USD' }],
		['stripe/charge', { amount: '2', currency: 'USD' }],
	)
	const input = { id: 1, jsonrpc: '2.0' as const, method: 'tools/call', params: { name: 'lookup' } }
	const start = await route(input)
	if (start.status !== 402) throw new Error('Expected offers')
	const offers = start.challenge.error?.data?.challenges
	if (!offers || offers.length !== 2 || new Set(offers.map((offer) => offer.id)).size !== 2)
		throw new Error('Expected distinct offers')
	const transport = Client.Transport.mcp()
	const client = Client.Mppx.create({
		transport, polyfill: false,
		methods: [Method.toClient(base(supported), {
			async createCredential({ challenge }) {
				events.push('create:' + challenge.method)
				return Credential.serialize(Credential.from({ challenge, payload: { approved: true } }))
			},
		})],
	})
	const paid = transport.setCredential(input, await client.createCredential(start.challenge))
	const selected = paid.params?._meta?.['org.paymentauth/credential']
	if (!selected || Array.isArray(selected) || Object.keys(paid.params?._meta ?? {}).length !== 1)
		throw new Error('Expected one Credential')
	const offer = offers.find((item) => item.method === supported)
	if (!offer || selected.challenge.id !== offer.id) throw new Error('Wrong offer')
	// Change one field at a time without issuing a new ID. A refusal must
	// precede verification and must not consume the original offer.
	const refusals = []
	let id = 1
	for (const field of ['amount', 'currency', 'realm', 'id', 'method', 'intent', 'expires'] as const) {
		const challenge = structuredClone(selected.challenge)
		if (field === 'amount' || field === 'currency')
			challenge.request = { ...challenge.request, [field]: field === 'amount' ? '9' : 'EUR' }
		else if (field === 'method') challenge.method = supported === 'tempo' ? 'stripe' : 'tempo'
		else challenge[field] = field === 'expires' ? '2099-01-01T00:00:00Z' : 'changed'
		const result = await route({
			...input, id: ++id,
			params: { ...input.params, _meta: { 'org.paymentauth/credential': { ...selected, challenge } } },
		})
		if (result.status !== 402 || JSON.stringify(result.challenge).includes('"org.paymentauth/receipt"'))
			throw new Error('Expected refusal without Receipt')
		refusals.push({ field, code: result.challenge.error?.code })
	}
	const terms = selected.challenge.request
	selected.challenge.request = Object.fromEntries(Object.entries(terms).reverse())
	const result = await route({ ...paid, id: ++id })
	if (result.status !== 200) throw new Error('Expected valid offer to settle')
	const response = await result.withReceipt({ jsonrpc: '2.0', id, result: { content: [] } })
	const receipt = response.result?._meta?.['org.paymentauth/receipt']
	return adapterSuccess({
		events, refusals, offers: offers.map((item) => item.method).sort(),
		method: receipt?.method, bound: receipt?.challengeId === offer.id,
	})
}

type PaymentRedirect = {
	relay?: 'first' | 'last' | 'stripped'
	start: 'http' | 'https'
	redirect?: 'http' | 'https'
	status?: 301 | 302 | 303 | 307 | 308
}

// Exercise the SDK redirect loop, not the runtime's network stack.
async function runPaymentRedirect(input: PaymentRedirect): Promise<AdapterResponse> {
	const requests: string[] = []
	const state = { calls: 0, payment: { payload: { type: 'transaction', signature: 'synthetic' } } }
	const offer = Buffer.from(JSON.stringify({ amount: '1', currency: 'USD', recipient: 'shop' })).toString('base64url')
	const client = Client.Mppx.create({
		methods: [httpPaymentMethod],
		polyfill: false,
		requireHttps: true,
		acceptPaymentPolicy: 'always',
		fetch: async (url, init) => {
			const request = new Request(url, init)
			const paid = request.headers.has('Authorization') || request.headers.has('Payment-Authorization')
			requests.push((paid ? 'paid ' : 'unpaid ') + request.url)
			if (paid) {
				if (input.relay) {
					const value = request.headers.get('Authorization')
					if (!value) throw new Error('Missing payment authorization')
					const echoed = Credential.deserialize(value).challenge
					if (echoed.id !== 'offer' || echoed.realm !== 'shop.example' ||
						!isDeepStrictEqual(echoed.request, { amount: '1', currency: 'USD', recipient: 'shop' }))
						throw new Error('Incorrect forwarded offer')
				}
				return new Response(null, { status: 200 })
			}
			if (input.redirect && requests.length === 1)
				return Response.redirect(input.redirect + '://shop.example/paid', input.status)
			const payment = 'Payment id="offer", realm="shop.example", method="tempo", intent="charge", request="' + offer + '"'
			if (!input.relay) return new Response(null, { status: 402, headers: { 'WWW-Authenticate': payment } })
			// An intermediary can combine authentication fields and replace the body.
			const headers = new Headers({ Via: '1.1 edge, 2 gateway' })
			if (input.relay === 'first') headers.append('WWW-Authenticate', payment)
			headers.append('WWW-Authenticate', 'Basic realm="accounts, members"')
			if (input.relay === 'last') headers.append('WWW-Authenticate', payment)
			return new Response('Gateway: payment required', { status: 402, headers })
		},
	})
	currentHttpPayment = state
	try {
		const prepared = await client.prepareRequest(input.start + '://shop.example/start')
		if (input.relay === 'stripped' && !prepared.payment && prepared.response.status === 402)
			return adapterSuccess({ outcome: 'unpaid', requests, credentialCalls: state.calls })
		if (!prepared.payment || (await prepared.payment.pay()).status !== 200)
			return adapterError('Expected paid retry', 'http_error')
		return adapterSuccess({ outcome: 'paid', requests, credentialCalls: state.calls })
	} catch (err) {
		const message = err instanceof Error ? err.message : ''
		if (input.relay === 'stripped' && message.startsWith('No method found for challenges:'))
			return adapterSuccess({ outcome: 'unpaid', requests, credentialCalls: state.calls })
		if (message.startsWith('Payment request refused HTTPS downgrade redirect to http://'))
			return adapterSuccess({ outcome: 'downgrade', requests, credentialCalls: state.calls })
		// mppx 0.22.17 and later refuse a plain-HTTP hop before sending it, not only before paying.
		if (
			message.startsWith('Refusing to send a payment credential to http://') ||
			message.startsWith('Refusing to send a payment request to http://')
		)
			return adapterSuccess({ outcome: 'refused', requests, credentialCalls: state.calls })
		return adapterError('Unexpected payment request failure', 'http_error')
	} finally {
		currentHttpPayment = undefined
	}
}

async function runHttpPaymentRequest(input: HttpPaymentRequest): Promise<AdapterResponse & { credentialCalls?: number }> {
	const observe = (response: AdapterResponse) =>
		input.observeCredentialCalls ? { ...response, credentialCalls: currentHttpPayment?.calls ?? 0 } : response
	try {
		if (input.mode === 'plain') {
			const response = await fetch(input.url, {
				method: input.method,
				headers: input.headers,
				body: input.body,
			})
			return observe(adapterSuccess({
				status: response.status,
				headers: headersToObject(response.headers),
				body: await response.text(),
			}))
		}
		if (input.mode !== 'payment' && input.mode !== 'invalid_payload') {
			return observe(adapterError(`Unsupported http.payment_request mode: ${input.mode}`, 'unsupported_operation'))
		}
		currentHttpPayment = {
			calls: 0,
			payment: input.payment,
			source: typeof input.payment.source === 'string' ? input.payment.source : undefined,
		}
		const mppx = Client.Mppx.create({
			methods: [httpPaymentMethod],
			polyfill: false,
			acceptPaymentPolicy: 'always',
			...spendingOptions(input.policy, 'tempo'),
		})
		const response = await mppx.fetch(input.url, {
			method: input.method,
			headers: input.headers,
			body: input.body,
		})
		return observe(adapterSuccess({
			status: response.status,
			headers: headersToObject(response.headers),
			body: await response.text(),
		}))
	} catch (err) {
		return observe(adapterError(err instanceof Error ? err.message : String(err), 'http_error'))
	} finally {
		currentHttpPayment = undefined
	}
}

type HttpServerOffer = {
	method: string
	intent: string
	request: Record<string, string>
	expires?: string
	description?: string
	meta?: Record<string, string>
}

type HttpServerBearerAuth = { token: string; deniedToken?: string }

type HttpServerInput = {
	port?: number
	realm: string
	secretKey: string
	previousSecretKeys?: string[]
	requiresAuth?: boolean
	routes: {
		path: string
		offers: HttpServerOffer[]
		echoHeaders?: string[]
		bearerAuth?: HttpServerBearerAuth
		deniedPaidRequests?: number
		gonePaidRequests?: number
		digest?: boolean
	}[]
}

// The route's other authentication, as an mppx identity verifier: mppx runs it
// before it issues a challenge or reads the Payment credential, and answers a
// rejection with its fixed status (401 missing or invalid, 403 forbidden).
function bearerVerifier(auth: HttpServerBearerAuth) {
	return {
		authorization: true,
		headers: { request: ['authorization'] },
		verify(request: Request) {
			const header = request.headers.get('authorization')
			if (!header) return { status: 'missing' as const, headers: { 'WWW-Authenticate': 'Bearer' } }
			if (auth.deniedToken !== undefined && header === `Bearer ${auth.deniedToken}`)
				return { status: 'forbidden' as const, reason: 'token not allowed' }
			if (header !== `Bearer ${auth.token}`)
				return {
					status: 'invalid' as const,
					reason: 'invalid token',
					headers: { 'WWW-Authenticate': 'Bearer error="invalid_token"' },
				}
			return { status: 'valid' as const, value: auth.token }
		},
	}
}

// Starts a payment-protected HTTP server for one http.server scenario. Every
// offer uses a stand-in charge method whose payload is a fixed signature, so
// the pair runner exercises mppx's challenge issuance, credential parsing and
// binding checks without a chain. The method settles each challenge once
// (a replayed challenge id gets invalid-challenge, as the core spec says),
// declines the signature 0xdecline, and returns a fixed receipt. Its validate
// stage only reads that state, so mppx.validateCredential() checks a
// credential without settling it; broadcast settles.
async function startHttpServer(input: HttpServerInput): Promise<AdapterResponse> {
	const settled = new Set<string>()
	// What the runner reads at countersUrl: paid resource responses the routes
	// produced (their side effects), settlements the stand-in method made,
	// route requests that carried a Payment credential, and 402s the routes sent.
	const counters = { handled: 0, settled: 0, credentials: 0, challenged: 0 }
	const conformanceMethod = (name: string, intent: string) =>
		Method.toServer(
			Method.from({
				name,
				intent,
				schema: {
					credential: {
						payload: z.object({ type: z.literal('transaction'), signature: z.string() }),
					},
					request: z.object({
						amount: z.string(),
						currency: z.string(),
						recipient: z.string(),
					}),
				},
			}),
			{
				async validate({ credential }) {
					const { signature } = credential.payload as { signature: string }
					if (signature === '0xdecline') throw new Errors.VerificationFailedError({ reason: 'payment declined' })
					if (settled.has(credential.challenge.id))
						throw new Errors.InvalidChallengeError({ id: credential.challenge.id, reason: 'credential already used' })
					return { challenge: credential.challenge, credential, details: undefined, intent, method: name } as never
				},
				async broadcast({ credential }) {
					const { signature } = credential.payload as { signature: string }
					if (signature === '0xdecline') throw new Errors.VerificationFailedError({ reason: 'payment declined' })
					// Checked and recorded with no await between, so of concurrent
					// requests with one credential only the first settles.
					if (settled.has(credential.challenge.id))
						throw new Errors.InvalidChallengeError({ id: credential.challenge.id, reason: 'credential already used' })
					settled.add(credential.challenge.id)
					counters.settled++
					return Receipt.from({
						method: name,
						status: 'success',
						reference: `ref-${signature}`,
						timestamp: '2026-01-01T00:00:00Z',
					})
				},
			},
		)
	// One stand-in method per method/intent pair the routes offer.
	const keys = [
		...new Set(input.routes.flatMap((route) => route.offers.map((offer) => `${offer.method}/${offer.intent}`))),
	]
	const methods = keys.map((key) => {
		const [name, intent] = key.split('/') as [string, string]
		return conformanceMethod(name, intent)
	})
	const mppx = Mppx.create({
		methods,
		realm: input.realm,
		// Earlier secrets after the current one: mppx issues challenges under the
		// first and still verifies challenges bound to the others.
		secretKey: (input.previousSecretKeys?.length
			? [input.secretKey, ...input.previousSecretKeys]
			: input.secretKey) as never,
		...(input.requiresAuth ? { requiresAuth: true } : {}),
	})
	// Method names come from the scenario, so index the handlers untyped.
	type RouteHandler = (request: Request) => Promise<any>
	const routeHandlers = mppx as unknown as Record<string, (options: unknown) => RouteHandler> & {
		compose: (...entries: unknown[]) => RouteHandler
	}
	const handlers = new Map(
		input.routes.map((route) => {
			const identity = route.bearerAuth ? { identity: [bearerVerifier(route.bearerAuth)] } : {}
			const digest = route.digest ? { digest: true } : {}
			const entries = route.offers.map(
				({ method, intent, request, ...options }) =>
					[methods[keys.indexOf(`${method}/${intent}`)]!, { ...request, ...options, ...identity, ...digest }] as const,
			)
			const handler =
				entries.length === 1
					? routeHandlers[`${entries[0]![0].name}/${entries[0]![0].intent}`]!(entries[0]![1])
					: routeHandlers.compose(...entries)
			return [route.path, { handler, route }] as const
		}),
	)
	// Paid requests each route's policy has denied, and each route has answered as gone, so far.
	const denials = new Map<string, number>()
	const gone = new Map<string, number>()
	const server = createServer(
		ServerRequest.toNodeListener(async (request) => {
			const pathname = new URL(request.url).pathname
			if (pathname === COUNTERS_PATH) return Response.json(counters)
			const entry = handlers.get(pathname)
			if (!entry) return new Response('not found', { status: 404 })
			const header = request.headers.get(input.requiresAuth ? 'payment-authorization' : 'authorization')
			if (header !== null && /^Payment\s/i.test(header)) counters.credentials++
			// The resource is missing after the payment verified: mppx validates the
			// credential without settling it, and the route answers 404 with no
			// challenge, so the same credential pays once the resource is back.
			// validateCredential() never sees the request, so the body digest the
			// challenge binds is compared here, as the route handler does; a
			// mismatch falls through to the handler's 402 and takes no slot.
			const limit = entry.route.gonePaidRequests ?? 0
			if ((gone.get(entry.route.path) ?? 0) < limit) {
				const validates = async (offer: HttpServerOffer) =>
					mppx
						.validateCredential(header!, { request: offer.request, ...(offer.meta ? { meta: offer.meta } : {}) })
						.then(
							() => true,
							() => false,
						)
				const valid =
					header !== null &&
					/^Payment\s/i.test(header) &&
					(await Promise.all(entry.route.offers.map(validates))).some(Boolean) &&
					(await matchesBodyDigest(request, header))
				// Checked again after the awaits and recorded with none between, so
				// concurrent copies of one credential take at most `limit` slots.
				const goneSoFar = gone.get(entry.route.path) ?? 0
				if (valid && goneSoFar < limit) {
					gone.set(entry.route.path, goneSoFar + 1)
					return Response.json(
						{ type: 'about:blank', title: 'Not Found', status: 404, detail: 'resource not found' },
						{ status: 404, headers: { 'Content-Type': 'application/problem+json' } },
					)
				}
			}
			const result = await entry.handler(request)
			if (result.status === 402) {
				// Only a 402 counts as a challenge sent: HTTPS-only mode answers plain HTTP with an error.
				const challenge = result.challenge as Response
				if (challenge.status === 402) counters.challenged++
				return challenge
			}
			// The resource's own policy denies the first paid requests after the
			// payment verified: a 403 with no challenge and no receipt.
			const denied = denials.get(entry.route.path) ?? 0
			if (denied < (entry.route.deniedPaidRequests ?? 0)) {
				denials.set(entry.route.path, denied + 1)
				return Response.json(
					{ type: 'about:blank', title: 'Forbidden', status: 403, detail: 'payment verified; access denied by policy' },
					{ status: 403, headers: { 'Content-Type': 'application/problem+json' } },
				)
			}
			counters.handled++
			const echoed = Object.fromEntries(
				(entry.route.echoHeaders ?? []).map((name) => [name, request.headers.get(name)]),
			)
			return result.withReceipt(Response.json({ ok: true, path: entry.route.path, ...echoed })) as Response
		}),
	)
	await new Promise<void>((resolve) => server.listen(input.port ?? 0, '127.0.0.1', resolve))
	const { port } = server.address() as AddressInfo
	process.once('SIGTERM', () => server.close(() => process.exit(0)))
	return adapterSuccess({ url: `http://127.0.0.1:${port}`, countersUrl: `http://127.0.0.1:${port}${COUNTERS_PATH}` })
}

// Whether a request's body matches the digest its Payment credential's
// challenge binds, as mppx's route handler checks it: true when the challenge
// binds no digest, false for a credential that does not parse.
async function matchesBodyDigest(request: Request, header: string): Promise<boolean> {
	try {
		const { digest } = Credential.deserialize(header).challenge
		if (digest === undefined) return true
		// The request's own bytes: text() would replace invalid UTF-8 and drop a BOM.
		return BodyDigest.verify(digest as never, new Uint8Array(await request.clone().arrayBuffer()))
	} catch {
		return false
	}
}

// Where a server reports its counters; route paths cannot contain a dot.
const COUNTERS_PATH = '/.counters'


type SubscriptionEnd = 'canceled' | 'revoked' | 'expired' | 'rollover'

async function subscriptionReuse(end: SubscriptionEnd): Promise<AdapterResponse> {
	const { Subscription } = await import('mppx/tempo')
	const store = Store.memory()
	const records = Subscription.fromStore(store)
	const now = Math.floor(Date.now() / 1000) * 1000
	const at = (days: number) => new Date(now + days * 86_400_000).toISOString()
	const currency = '0x20c0000000000000000000000000000000000000'
	const recipient = '0x1111111111111111111111111111111111111111'
	const subscriptionId = 'c3Vi'
	// Isolate expiry within period 3. Only the rollover case stays active into period 4.
	const subscriptionExpires = at(end === 'rollover' ? 2 : 0.25)
	await records.put({
		subscriptionId, lookupKey: 'owner', amount: '1000000', billingAnchor: at(-3.5),
		periodUnit: 'day', periodCount: '1', chainId: 42431, currency, recipient,
		reference: '0x' + '22'.repeat(32), timestamp: at(-3.5), lastChargedPeriod: 0, subscriptionExpires,
	})
	const events: string[] = []
	const settlements = new Map<number, { reference: Hex; timestamp: string }>()
	let identity = 'owner'
	let selectedBy: string | undefined
	const method = tempo.subscription({
		store, recipient, currency, chainId: 42431, decimals: 6,
		// Stand in for the application's authenticated session, not a client-supplied ID.
		resolve: ({ input }) => {
			if (new URL(input.url).searchParams.get('subscriptionId') === subscriptionId)
				selectedBy = identity
			return { key: identity }
		},
		async renew({ subscription, periodIndex, inFlightReference }) {
			const pending = await records.get(subscriptionId)
			if (!inFlightReference || pending?.inFlightReference !== inFlightReference ||
				pending.inFlightPeriod !== periodIndex || pending.lastChargedPeriod >= periodIndex)
				throw new Error('Missing renewal reservation')
			events.push('renew:' + periodIndex)
			const settlement = {
				reference: ('0x' + (periodIndex === 3 ? '33' : '44').repeat(32)) as Hex,
				timestamp: new Date(Date.now()).toISOString(),
			}
			settlements.set(periodIndex, settlement)
			const next = { ...subscription, lastChargedPeriod: periodIndex, ...settlement }
			return { subscription: next, receipt: Subscription.fromRecord(next) }
		},
	})
	const server = Mppx.create({ methods: [method], realm: 'shop.example', secretKey: 'synthetic-conformance-local-test-only' })
	const responses: { label: string; status: number; period: number; receipt: string | null | undefined }[] = []
	const visit = async (label: string, amount = '1', select = false) => {
		const route = server.tempo.subscription({ amount, periodUnit: 'day', periodCount: '1', subscriptionExpires })
		const url = new URL('https://shop.example/api')
		if (select) url.searchParams.set('subscriptionId', subscriptionId)
		const before = select ? structuredClone(await records.get(subscriptionId)) : undefined
		selectedBy = undefined
		const result = await route(new Request(url))
		if (select && selectedBy !== identity) throw new Error('Missing subscription selector')
		const stored = await records.get(subscriptionId)
		if (!stored) throw new Error('Missing subscription')
		if (select && identity !== 'owner' && !isDeepStrictEqual(before, stored))
			throw new Error('Unrelated caller changed subscription state')
		const response = result.status === 200 ? await result.withReceipt(new Response('ok')) : result.challenge
		const receipt = response.headers.has('Payment-Receipt') ? Receipt.fromResponse(response) : null
		if (result.status === 200) {
			const settled = settlements.get(stored.lastChargedPeriod)
			if (!settled || !receipt || stored.reference !== settled.reference || stored.timestamp !== settled.timestamp ||
				stored.inFlightPeriod !== undefined || stored.inFlightReference !== undefined ||
				receipt.method !== 'tempo' || receipt.status !== 'success' ||
				receipt.reference !== stored.reference || receipt.timestamp !== stored.timestamp ||
				receipt.subscriptionId !== subscriptionId)
				throw new Error('Receipt does not match committed renewal')
			events.push('serve:' + label + ':' + stored.lastChargedPeriod)
		} else if (receipt) throw new Error('Receipt on refusal')
		responses.push({
			label, status: response.status, period: stored.lastChargedPeriod,
			receipt: receipt?.subscriptionId ?? null,
		})
	}
	identity = 'other'
	await visit('unrelated')
	// The other account's lookup key deliberately equals the owner's receipt ID.
	identity = subscriptionId
	await visit('idBeforeRenewal', '1', true)
	identity = 'owner'
	await visit('differentPrice', '2')
	await visit('due', '1', true)
	identity = subscriptionId
	await visit('idAfterRenewal', '1', true)
	identity = 'owner'
	await visit('retry', '1', true)
	const active = await records.get(subscriptionId)
	if (!active) throw new Error('Missing renewal')
	if (end === 'expired' || end === 'rollover') {
		// The adapter process handles only this vector. Restore the clock even on failure.
		const realNow = Date.now
		try {
			const boundary = Date.parse(end === 'rollover' ? at(0.5) : subscriptionExpires)
			Date.now = () => boundary - 1
			await visit(end === 'rollover' ? 'beforeRenewal' : 'beforeExpiry')
			Date.now = () => boundary
			await visit(end)
			if (end === 'rollover') await visit('repeat')
			else {
				// The first boundary tested access to a paid period. Now a new charge would be due.
				Date.now = () => Date.parse(at(0.5))
				await visit('expiredAtRenewal', '1', true)
			}
		} finally {
			Date.now = realNow
		}
	} else {
		await records.put({ ...active, ...(end === 'canceled' ? { canceledAt: at(0) } : { revokedAt: at(0) }) })
		await visit(end)
	}
	return adapterSuccess({ events, responses })
}

type RenewalInput = {
	state: 'due' | 'current' | 'expired' | 'revoked' | 'canceled'
	failFirst: boolean
}

// The billing hook is the only settlement boundary. No payment leaves the process.
async function renewalSequence(input: RenewalInput): Promise<AdapterResponse> {
	try {
		const { Subscription } = await import('mppx/tempo')
		const { renewSubscription } = await import('mppx/tempo/server')
		const store = Store.memory()
		const records = Subscription.fromStore(store)
		const subscriptionId = 'sub-test'
		const now = Date.now()
		const at = (days: number) => new Date(now + days * 86_400_000).toISOString()
		// Halfway through period 3, well away from either boundary.
		await records.put({
			amount: '1000000',
			billingAnchor: at(-3.5),
			chainId: 42431,
			currency: '0x20c0000000000000000000000000000000000000',
			lastChargedPeriod: input.state === 'current' ? 3 : 0,
			lookupKey: 'test',
			periodCount: '1',
			periodUnit: 'day',
			recipient: '0x1111111111111111111111111111111111111111',
			reference: '0x' + '22'.repeat(32),
			subscriptionExpires: at(input.state === 'expired' ? -1 : 3),
			subscriptionId,
			timestamp: input.state === 'current' ? at(-0.5) : at(-3.5),
			...(input.state === 'revoked' ? { revokedAt: at(-1) } : {}),
			...(input.state === 'canceled' ? { canceledAt: at(-1) } : {}),
		})

		const attempts: { period: number; reserved: boolean; previous: number }[] = []
		const declined = new Error('Synthetic refusal before submission')
		const run = (fail = false) => renewSubscription({
			store,
			subscriptionId,
			async renew({ subscription, periodIndex, inFlightReference }) {
				const record = await records.get(subscriptionId)
				if (!record) throw new Error('Missing subscription')
				attempts.push({
					period: periodIndex,
					reserved: record.inFlightPeriod === periodIndex && Boolean(inFlightReference)
						&& record.inFlightReference === inFlightReference,
					previous: record.lastChargedPeriod,
				})
				if (fail) throw declined
				const next = {
					...subscription, lastChargedPeriod: periodIndex, reference: '0x' + '33'.repeat(32), timestamp: at(0),
				}
				return { subscription: next, receipt: Subscription.fromRecord(next) }
			},
		})
		let afterFailure: number | null = null
		if (input.failFirst) {
			try {
				await run(true)
				return adapterError('Expected billing refusal', 'verification_error')
			} catch (error) {
				if (error !== declined) throw error
				afterFailure = (await records.get(subscriptionId))?.lastChargedPeriod ?? null
			}
		}
		const race = await Promise.all([run(), run()])
		const retry = await run()
		const record = await records.get(subscriptionId)
		if (!record) throw new Error('Missing subscription')
		return adapterSuccess({
			afterFailure,
			attempts,
			inFlight: record.inFlightPeriod !== undefined,
			lastChargedPeriod: record.lastChargedPeriod,
			receiptIds: race.flatMap((result) => result ? [result.receipt.subscriptionId] : []),
			retryCharged: retry !== null,
		})
	} catch {
		return adapterError('Cannot run subscription renewal', 'verification_error')
	}
}

async function mcpSequence({ method }: { method: string }): Promise<AdapterResponse> {
	const verified: boolean[] = []
	const payment = Method.toServer(
		Method.from({
			name: 'tempo',
			intent: 'charge',
			schema: {
				credential: { payload: z.object({ approved: z.boolean() }) },
				request: z.object({ amount: z.string(), currency: z.string() }),
			},
		}),
		{
			async verify({ credential }) {
				verified.push(credential.payload.approved)
				if (!credential.payload.approved) throw new Errors.VerificationFailedError({ reason: 'declined' })
				return Receipt.from({
					method: 'tempo', status: 'success', reference: 'sample', timestamp: '2026-01-01T00:00:00Z',
				})
			},
		},
	)
	const secretKey = 'synthetic-conformance-local-test-only'
	const server = Mppx.create({
		methods: [payment], realm: 'shop.example', secretKey, transport: Transport.mcp(),
	})
	const route = server.tempo.charge({ amount: '1', currency: 'USD' })
	const params = method === 'resources/read' ? { uri: 'file:///sample' } : { name: 'lookup' }
	const input = { jsonrpc: '2.0' as const, method, params }
	const errors = []
	let attempt = await route({ ...input, id: 1 })
	for (const approved of [false, true]) {
		if (attempt.status !== 402) throw new Error('Expected payment challenge')
		const reply = attempt.challenge
		const data = reply.error?.data
		const challenge = data?.challenges[0]
		if (!challenge?.id || !data) throw new Error('Missing challenge')
		if (!challenge.expires || !(Date.parse(challenge.expires) > Date.now()) ||
			challenge.id !== generateConformanceChallengeId({ ...challenge, secretKey }))
			throw new Error('Unexpected MCP challenge binding')
		if (!approved) {
			// A valid proof must not reach the verifier under modified terms.
			const changes = [
				{ realm: 'other.example' }, { method: 'stripe' }, { intent: 'session' },
				{ request: { ...challenge.request, amount: '2' } },
				{ expires: '2099-12-01T00:00:00.000Z' }, { id: 'other' },
			]
			for (const [index, change] of changes.entries()) {
				const id = 10 + index
				const credential = { challenge: { ...challenge, ...change }, payload: { approved: true } }
				const rejected = await route({
					...input, id, params: { ...params, _meta: { 'org.paymentauth/credential': credential } },
				})
				if (verified.length || rejected.status !== 402 || rejected.challenge.id !== id ||
					rejected.challenge.error?.code !== -32043 || !rejected.challenge.error.data?.challenges[0]?.id ||
					JSON.stringify(rejected.challenge).includes('"org.paymentauth/receipt"'))
					throw new Error('Expected rejection before MCP verification')
			}
		}
		errors.push({
			id: reply.id, code: reply.error?.code, httpStatus: data.httpStatus,
			offer: {
				realm: challenge.realm, method: challenge.method, intent: challenge.intent,
				request: challenge.request,
			},
			hasReceipt: JSON.stringify(reply).includes('"org.paymentauth/receipt"'),
			...(approved ? { hasDetails: Boolean(data.problem?.detail) } : {}),
		})
		// A refusal can refresh the challenge. Always answer the one just received.
		// Equivalent JSON property orders must be accepted with the original ID.
		const request = Object.fromEntries(Object.entries(challenge.request).reverse())
		const credential = { challenge: { ...challenge, request }, payload: { approved } }
		attempt = await route({
			...input, id: approved ? 3 : 2, params: { ...params, _meta: { 'org.paymentauth/credential': credential } },
		})
		if (!approved) continue
		if (attempt.status !== 200) throw new Error('Expected successful retry')
		const content = method === 'tools/call' ? { content: [] } : method === 'resources/read' ? { contents: [] } : { messages: [] }
		const response = await attempt.withReceipt({
			jsonrpc: '2.0', id: 3, result: { ...content, _meta: { trace: 'kept' } },
		})
		const receipt = response.result?._meta?.['org.paymentauth/receipt']
		if (!receipt) throw new Error('Missing receipt')
		return adapterSuccess({
			errors, verified,
			response: {
				...response,
				result: {
					...response.result,
					_meta: {
						...response.result?._meta,
						'org.paymentauth/receipt': { ...receipt, challengeId: receipt.challengeId === challenge.id },
					},
				},
			},
		})
	}
	throw new Error('Missing retry')
}

type EvmAuthorization = { scenario: 'valid' | 'network' | 'currency' | 'amount' | 'split' | 'hash' }

async function evmAuthorization({ scenario }: EvmAuthorization): Promise<AdapterResponse> {
	const { charge } = await import('mppx/evm/client')
	const signer = privateKeyToAccount(generatePrivateKey())
	let calls = 0
	const account: typeof signer = {
		...signer,
		signTypedData(data) {
			calls++
			return signer.signTypedData(data)
		},
	}
	const currency = '0x1111111111111111111111111111111111111111'
	const recipient = '0x2222222222222222222222222222222222222222'
	const deadline = Math.floor(Date.now() / 1000) + 300
	const limit = '9007199254740995'
	const method = charge({
		account, networks: [8453], currencies: [currency],
		authorization: { name: 'Test USD', version: '2' }, maxAtomicAmount: limit,
	})
	const challenge = Challenge.from({
		id: 'evm-test', method: 'evm', intent: 'charge', realm: 'shop.example',
		expires: new Date(deadline * 1000).toISOString(),
		request: {
			amount: scenario === 'amount' ? '9007199254740996' : limit,
			currency: scenario === 'currency' ? recipient : currency, recipient,
			methodDetails: {
				decimals: 6, chainId: scenario === 'network' ? 1 : 8453,
				credentialTypes: scenario === 'hash' ? ['hash' as const] : ['authorization' as const],
				...(scenario === 'split' ? { splits: [{ amount: '1', recipient }] } : {}),
			},
		},
	})
	let encoded: string
	try {
		encoded = await method.createCredential({ context: {}, challenge: { ...challenge, method: 'evm', intent: 'charge' } })
	} catch (error) {
		const reasons = {
			network: 'EVM chain ID is not allowed:',
			currency: 'EVM currency is not allowed:',
			amount: 'EVM charge amount exceeds maxAtomicAmount',
			split: 'EVM authorization does not support payment splits',
			hash: 'EVM authorization is not accepted by this challenge',
		}
		if (scenario === 'valid' || !(error instanceof Error) || !error.message.startsWith(reasons[scenario])) throw error
		return adapterSuccess({ calls, outcome: 'refused' })
	}
	const p = Credential.deserialize(encoded).payload as Record<string, string>
	if (p.type !== 'authorization' || p.from !== signer.address || p.to !== recipient ||
		p.value !== limit || p.validAfter !== '0' || p.validBefore !== String(deadline) ||
		!/^0x[0-9a-fA-F]{64}$/.test(p.nonce)) throw new Error('Unexpected authorization fields')
	const recovered = await recoverTypedDataAddress({
		domain: { name: 'Test USD', version: '2', chainId: 8453, verifyingContract: currency },
		primaryType: 'TransferWithAuthorization',
		types: { TransferWithAuthorization: [
			{ name: 'from', type: 'address' }, { name: 'to', type: 'address' },
			{ name: 'value', type: 'uint256' }, { name: 'validAfter', type: 'uint256' },
			{ name: 'validBefore', type: 'uint256' }, { name: 'nonce', type: 'bytes32' },
		] },
		message: { from: signer.address, to: recipient, value: BigInt(limit), validAfter: 0n,
			validBefore: BigInt(deadline), nonce: p.nonce as Hex },
		signature: p.signature as Hex,
	})
	if (!isAddressEqual(recovered, signer.address)) throw new Error('Unexpected signer')
	return adapterSuccess({ calls, outcome: 'verified' })
}

type DiscoveryPricing = { advertised: string; prices: string[]; limit: string }

async function discoveryPricing(input: DiscoveryPricing): Promise<AdapterResponse> {
	const { generate, listOperations } = await import('mppx/discovery')
	const events: string[] = []
	const base = Method.from({
		name: 'tempo', intent: 'charge',
		schema: {
			credential: { payload: z.object({ approved: z.boolean() }) },
			request: z.object({ amount: z.string(), currency: z.string() }),
		},
	})
	const seller = Method.toServer(base, {
		async verify({ credential }) {
			events.push('verify:' + credential.challenge.request.amount)
			return Receipt.from({ method: 'tempo', status: 'success', reference: 'sample', timestamp: '2026-01-01T00:00:00Z' })
		},
	})
	const server = Mppx.create({ methods: [seller], realm: 'shop.example', secretKey: 'synthetic-conformance-local-test-only' })
	const route = (amount: string) => server.tempo.charge({ amount, currency: 'USD' })
	const document = generate(server, {
		info: { title: 'Shop', version: '1' },
		routes: [{ method: 'GET', path: '/paid', handler: route(input.advertised) }],
	})
	const operations = listOperations(document)
	const operation = operations[0]
	if (!operation || operations.length !== 1) throw new Error('Expected one operation')
	const paths = document.paths as Record<string, Record<string, Record<string, unknown>>>
	const published = paths[operation.path]?.[operation.method]
	if (!published || !('x-payment-info' in published)) throw new Error('Missing payment metadata')
	const buyer = Method.toClient(base, {
		async createCredential({ challenge }) {
			events.push('create:' + challenge.request.amount)
			return Credential.serialize(Credential.from({ challenge, payload: { approved: true } }))
		},
	})
	const refusal = new Error('Price over limit')
	let live = route(input.advertised)
	const client = Client.Mppx.create({
		methods: [buyer], polyfill: false,
		authorize(plan) {
			events.push('authorize:' + plan.requirement.amount)
			if (plan.requirement.amount > BigInt(input.limit)) throw refusal
		},
		fetch: async (url, init) => {
			const result = await live(new Request(url, init))
			if (result.status === 402) {
				events.push('challenge:' + Challenge.fromResponse(result.challenge).request.amount)
				return result.challenge
			}
			return result.withReceipt(new Response('ok'))
		},
	})
	// Discover once. Keep the same client and operation as the live price changes.
	for (const price of input.prices) {
		live = route(price)
		try {
			const response = await client.fetch(new URL(operation.path, 'https://shop.example'), { method: operation.method })
			if (response.status !== 200) throw new Error('Expected paid response')
			events.push('receipt:' + Receipt.fromResponse(response).status)
		} catch (error) {
			if (error !== refusal) throw error
			events.push('refused')
		}
	}
	return adapterSuccess({
		events, operations, info: document.info,
		openapi3: typeof document.openapi === 'string' && /^3\.[0-9]+\.[0-9]+$/.test(document.openapi),
		has402: Object.hasOwn(published.responses as object, '402'),
	})
}

async function evmVerification(): Promise<AdapterResponse> {
	const { charge: seller } = await import('mppx/evm/server')
	const { charge: buyer } = await import('mppx/evm/client')
	const currency = '0x1111111111111111111111111111111111111111'
	const recipient = '0x2222222222222222222222222222222222222222'
	const authorization = { name: 'Test USD', version: '2' }
	let settlements = 0
	const server = Mppx.create({
		methods: [seller({
			currency, recipient, authorization, chainId: 8453, decimals: 6,
			async settle() {
				settlements++
				return { reference: 'test-settlement' }
			},
		})],
		secretKey: generatePrivateKey(), realm: 'shop.example',
	})
	const route = server.charge({ amount: '1' })
	const request = (header?: string) => new Request('https://shop.example/data', {
		headers: header ? { Authorization: header } : {},
	})
	const start = await route(request())
	if (start.status !== 402) throw new Error('Missing initial Challenge')
	const challenge = Challenge.fromResponse(start.challenge)
	const terms = challenge.request
	if (challenge.method !== 'evm' || challenge.intent !== 'charge' ||
		terms.amount !== '1000000' || terms.currency !== currency || terms.recipient !== recipient ||
		(terms.methodDetails as Record<string, unknown>).chainId !== 8453)
		throw new Error('Unexpected EVM terms')
	const signer = privateKeyToAccount(generatePrivateKey())
	const client = buyer({ account: signer, authorization, networks: [8453], currencies: [currency] })
	const encoded = await client.createCredential({ challenge: challenge as Parameters<typeof client.createCredential>[0]['challenge'], context: {} })
	const credential = Credential.deserialize(encoded)
	const original = credential.payload as {
		type: string; from: Hex; to: Hex; value: string; validAfter: string; validBefore: string; nonce: Hex; signature: Hex
	}
	const events: string[] = []
	const now = Math.floor(Date.now() / 1000)
	const timestamp = (value: unknown) => typeof value === 'string' && /^[0-9]+$/.test(value)
	if (!isDeepStrictEqual(credential.challenge, challenge) || original.type !== 'authorization' ||
		original.from.toLowerCase() !== signer.address.toLowerCase() || original.to !== recipient ||
		original.value !== terms.amount || !timestamp(original.validAfter) || !timestamp(original.validBefore) ||
		BigInt(original.validAfter) >= now || BigInt(original.validBefore) <= now ||
		typeof original.signature !== 'string' || !/^0x[0-9a-fA-F]{130}$/.test(original.signature))
		throw new Error('Unexpected EVM authorization')
	for (const [name, delta] of Object.entries({
		recipient: { to: currency as Hex }, amount: { value: '1000001' },
		future: { validAfter: String(now + 60) }, expired: { validBefore: String(now - 1) },
		signer: {},
	})) {
		// Re-sign changed terms so a signature check alone cannot pass the test.
		const payload = { ...original, ...delta }
		const account = name === 'signer' ? privateKeyToAccount(generatePrivateKey()) : signer
		const { from, to, value, validAfter, validBefore, nonce } = payload
		payload.signature = await account.signTypedData({
			domain: { ...authorization, chainId: 8453, verifyingContract: currency },
			types: { TransferWithAuthorization: [
				{ name: 'from', type: 'address' }, { name: 'to', type: 'address' },
				{ name: 'value', type: 'uint256' }, { name: 'validAfter', type: 'uint256' },
				{ name: 'validBefore', type: 'uint256' }, { name: 'nonce', type: 'bytes32' },
			] },
			primaryType: 'TransferWithAuthorization',
			message: { from, to, value: BigInt(value), validAfter: BigInt(validAfter), validBefore: BigInt(validBefore), nonce },
		})
		const result = await route(request(Credential.serialize({ ...credential, payload })))
		if (result.status !== 402 || result.challenge.headers.has('Payment-Receipt')) throw new Error('Expected refusal')
		const retry = Challenge.fromResponse(result.challenge)
		if (retry.method !== 'evm' || retry.intent !== 'charge') throw new Error('Missing retry Challenge')
		events.push(name + ':402:' + settlements)
	}
	const paid = await route(request(encoded))
	if (paid.status !== 200) throw new Error('Expected success after refusals')
	const receipt = Receipt.fromResponse(paid.withReceipt(new Response('ok')))
	if (receipt.method !== 'evm' || receipt.status !== 'success' || receipt.reference !== 'test-settlement')
		throw new Error('Invalid settlement Receipt')
	events.push('valid:200:' + settlements)
	return adapterSuccess({ events })
}

async function discoveryOperations(document: unknown): Promise<AdapterResponse> {
	const { listOperations, validate } = await import('mppx/discovery')
	const valid = !validate(document).some((issue) => issue.severity === 'error')
	return adapterSuccess({ valid, operations: valid ? listOperations(document) : [] })
}

async function mcpRace({ method }: { method: string }): Promise<AdapterResponse> {
	const keys = new Set<string>()
	const client = {
		paymentIntents: {
			async create(params: Record<string, unknown>, options: { idempotencyKey?: string } = {}) {
				const key = options.idempotencyKey
				if (!key || params.shared_payment_granted_token !== 'spt_test') throw new Error('Invalid payment')
				const repeated = keys.has(key)
				keys.add(key)
				return {
					id: 'pi_test', status: 'succeeded',
					lastResponse: { headers: repeated ? { 'idempotent-replayed': 'true' } : {} },
				}
			},
		},
	}
	const server = Mppx.create({
		methods: [stripe.charge({
			client: client as never, currency: 'usd', networkId: 'conformance', decimals: 0, paymentMethodTypes: ['card'],
		})],
		realm: 'shop.example', secretKey: 'synthetic-conformance-local-test-only', transport: Transport.mcp(),
	})
	const route = server.stripe.charge({ amount: '100' })
	const params = method === 'resources/read' ? { uri: 'file:///sample' } : { name: 'lookup' }
	const input = { jsonrpc: '2.0' as const, method, params }
	const start = await route({ ...input, id: 1 })
	if (start.status !== 402 || start.challenge.error?.code !== -32042) throw new Error('Missing initial Challenge')
	const challenge = start.challenge.error.data?.challenges[0]
	if (!challenge?.id || keys.size) throw new Error('Unexpected initial payment')
	let handled = 0
	const pay = async (id: number) => {
		const credential = { challenge, payload: { spt: 'spt_test' } }
		const result = await route({
			...input, id, params: { ...params, _meta: { 'org.paymentauth/credential': credential } },
		})
		if (result.status === 402) {
			const reply = result.challenge
			if (reply.id !== id || reply.error?.code !== -32043 || JSON.stringify(reply).includes('"org.paymentauth/receipt"'))
				throw new Error('Invalid replay response')
			return 'refused'
		}
		if (result.status !== 200) throw new Error('Unexpected payment status')
		handled++
		const content = method === 'tools/call' ? { content: [] } : method === 'resources/read' ? { contents: [] } : { messages: [] }
		const response = await result.withReceipt({ jsonrpc: '2.0', id, result: content })
		const receipt = response.result?._meta?.['org.paymentauth/receipt']
		if (response.id !== id || receipt?.challengeId !== challenge?.id || receipt?.method !== 'stripe' ||
			receipt.status !== 'success' || receipt.reference !== 'pi_test') throw new Error('Unexpected Receipt')
		return 'paid'
	}
	const race = await Promise.all([pay(2), pay(3)])
	const replay = await pay(4)
	return adapterSuccess({ race: race.sort(), replay, handled, settlements: keys.size })
}

async function runAdapterRequest(request: { op: string; input: unknown }): Promise<AdapterResponse> {
	if (request.op === 'tempo.session.access_node') {
		try {
			const { sessionAccess } = await import('./session.ts')
			return adapterSuccess(await sessionAccess(request.input as { rpcUrl: string }, tempoClientPrivateKey))
		} catch {
			return adapterError('Cannot check channel caller roles', 'verification_error')
		}
	}
	if (request.op === 'tempo.session.settle_node') {
		try {
			const { sessionSettle } = await import('./session.ts')
			return adapterSuccess(await sessionSettle(request.input as Parameters<typeof sessionSettle>[0], tempoClientPrivateKey))
		} catch {
			return adapterError('Cannot simulate session settlement', 'verification_error')
		}
	}
	if (request.op === 'tempo.session.top_up_node') {
		try {
			const { sessionTopUp } = await import('./session.ts')
			return adapterSuccess(await sessionTopUp(request.input as { rpcUrl: string }, tempoClientPrivateKey))
		} catch {
			return adapterError('Cannot verify session top-up', 'verification_error')
		}
	}
	if (request.op === 'tempo.session.open_node') {
		try {
			const { sessionOpen } = await import('./session.ts')
			return adapterSuccess(await sessionOpen(request.input as Parameters<typeof sessionOpen>[0], tempoClientPrivateKey))
		} catch {
			return adapterError('Cannot inspect session open', 'verification_error')
		}
	}
	if (request.op === 'tempo.session.sequence') {
		try {
			const { sessionSequence } = await import('./session.ts')
			return adapterSuccess(await sessionSequence(request.input as Parameters<typeof sessionSequence>[0]))
		} catch {
			return adapterError('Cannot run session sequence', 'verification_error')
		}
	}
	if (request.op === 'mcp.payment.choice') {
		try {
			return await mcpChoice(request.input as McpChoice)
		} catch {
			return adapterError('Unexpected MCP offer selection or binding result', 'verification_error')
		}
	}
	if (request.op === 'evm.charge.authorization') {
		try {
			return await evmAuthorization(request.input as EvmAuthorization)
		} catch {
			return adapterError('Unexpected EVM authorization outcome', 'verification_error')
		}
	}
	if (request.op === 'discovery.pricing') {
		try {
			return await discoveryPricing(request.input as DiscoveryPricing)
		} catch {
			return adapterError('Unexpected discovery pricing outcome', 'verification_error')
		}
	}
	if (request.op === 'evm.charge.verification') {
		try {
			return await evmVerification()
		} catch {
			return adapterError('Unexpected EVM authorization outcome', 'verification_error')
		}
	}
	if (request.op === 'discovery.operations') return discoveryOperations(request.input)
	if (request.op === 'http.payment_redirect') return runPaymentRedirect(request.input as PaymentRedirect)
	if (request.op === 'http.payment_request') return runHttpPaymentRequest(request.input as HttpPaymentRequest)
	if (request.op === 'mcp.payment.sequence') {
		try {
			return await mcpSequence(request.input as { method: string })
		} catch {
			return adapterError('Unexpected MCP payment sequence', 'verification_error')
		}
	}
	if (request.op === 'mcp.payment.race') {
		try {
			return await mcpRace(request.input as { method: string })
		} catch {
			return adapterError('Unexpected MCP payment sequence', 'verification_error')
		}
	}
	if (request.op === 'mcp.credential.format') {
		try {
			const header = Credential.serialize(request.input as Credential.Credential)
			const call = Client.Transport.mcp().setCredential({ method: 'tools/call', params: { name: 'lookup' } }, header)
			return adapterSuccess(call.params?._meta)
		} catch {
			return adapterError('Cannot encode MCP Credential', 'format_error')
		}
	}
	if (request.op === 'http.server') return startHttpServer(request.input as HttpServerInput)
	if (request.op === 'tempo.session.need_voucher') {
		const { Sse } = await import('mppx/tempo/server')
		const event = Sse.parseEvent((request.input as { block: string }).block)
		return adapterSuccess({ event: event?.type === 'payment-need-voucher' ? event.data : null })
	}
	if (request.op === 'tempo.subscription.activation') {
		try {
			return await subscriptionActivation(request.input as ActivationInput)
		} catch {
			return adapterError('Unexpected subscription activation outcome', 'verification_error')
		}
	}
	if (request.op === 'tempo.subscription.terms') {
		try {
			return await subscriptionTerms(request.input as SubscriptionTerms)
		} catch {
			return adapterError('Cannot check subscription terms', 'verification_error')
		}
	}
	if (request.op === 'tempo.receipt.verify') return verifyTempoReceipt(request.input as TempoReceiptVerifyInput)
	if (request.op === 'tempo.receipt.verify_sequence')
		return verifyTempoReceiptSequence(request.input as TempoReceiptVerifySequenceInput)
	if (request.op === 'tempo.charge.validate_transaction')
		return validateTempoChargeTransaction(request.input as TempoChargeValidateTransactionInput)
	if (request.op === 'tempo.proof.verify') return verifyTempoProof(request.input as TempoProofVerifyInput)
	if (request.op === 'tempo.session.voucher_digest') {
		const { Session } = await import('mppx/tempo')
		const { Protocol, Voucher } = Session.Precompile
		const { channelId, cumulativeAmount, escrow, chainId } = request.input as {
			channelId: Hex; cumulativeAmount: string; chainId: number; escrow: Hex
		}
		let message
		try {
			message = { channelId, cumulativeAmount: Protocol.uint96(BigInt(cumulativeAmount)) }
		} catch {
			return adapterError('Invalid voucher input', 'format_error')
		}
		try {
			const domain = Voucher.getVoucherDomain(escrow, chainId)
			const types = Voucher.voucherTypes
			if (!isDeepStrictEqual(domain, { name: 'TIP20 Channel Reserve', version: '1', chainId, verifyingContract: escrow }) ||
				!isDeepStrictEqual(types, { Voucher: [
					{ name: 'channelId', type: 'bytes32' },
					{ name: 'cumulativeAmount', type: 'uint96' },
				] })) throw new Error('Unexpected v2 voucher typed data')
			const digest = hashTypedData({ domain, types, primaryType: 'Voucher', message })
			// Exercise the actual signer against the pinned digest, not just a local hash.
			const signer = privateKeyToAccount(generatePrivateKey())
			const client = createClient({ transport: custom({ async request() { throw new Error('Unexpected RPC') } }) })
			const signature = await Voucher.signVoucher(client, signer, message, escrow, chainId)
			const signed = { ...message, signature }
			const otherAmount = Protocol.uint96(message.cumulativeAmount === 0n ? 1n : 0n)
			const otherChannel = ('0x' + (BigInt(channelId) ^ 1n).toString(16).padStart(64, '0')) as Hex
			if (!/^0x[0-9a-f]{128}1[bc]$/.test(signature) ||
				!isAddressEqual(await recoverAddress({ hash: digest, signature }), signer.address) ||
				!Voucher.verifyVoucher(escrow, chainId, signed, signer.address) ||
				Voucher.verifyVoucher(escrow, chainId, { ...signed, cumulativeAmount: otherAmount }, signer.address) ||
				Voucher.verifyVoucher(escrow, chainId, { ...signed, channelId: otherChannel }, signer.address) ||
				Voucher.verifyVoucher(escrow, chainId + 1, signed, signer.address) ||
				Voucher.verifyVoucher(escrow === zeroAddress ? signer.address : zeroAddress, chainId, signed, signer.address))
				throw new Error('Unexpected v2 voucher verification')
			return adapterSuccess(digest)
		} catch {
			return adapterError('Voucher signing or verification failed', 'verification_error')
		}
	}
	if (request.op === 'tempo.session.channel_id') {
		try {
			const { Session, SessionLegacy } = await import('mppx/tempo')
			if ((request.input as { sessionProtocol?: string }).sessionProtocol === 'v1') {
				const legacy = SessionLegacy.Session.Channel.computeId
				const { payer, payee, token, salt, authorizedSigner, escrow, chainId } = request.input as
					Omit<Parameters<typeof legacy>[0], 'escrowContract'> & { escrow: Hex }
				return adapterSuccess(legacy({ payer, payee, token, salt, authorizedSigner, escrowContract: escrow, chainId }))
			}
			const compute = Session.Precompile.Channel.computeId
			return adapterSuccess(compute(request.input as Parameters<typeof compute>[0]))
		} catch {
			return adapterError('Invalid channel descriptor', 'format_error')
		}
	}
	if (request.op === 'tempo.charge.credential')
		return createTempoChargeCredential(request.input as TempoChargeCredentialInput)
	if (request.op === 'tempo.charge.sponsored_node') {
		try {
			return await sponsoredSplits(request.input as { rpcUrl: string })
		} catch {
			return adapterError('Sponsored split sequence failed', 'verification_error')
		}
	}
	if (request.op === 'tempo.charge.http_node') return tempoChargeHttpNode(request.input as TempoChargeHttpNodeInput)
	if (request.op === 'tempo.charge.credential_node')
		return createTempoChargeCredentialNode(request.input as TempoChargeCredentialNodeInput)
	if (request.op === 'tempo.subscription.reuse') {
		try {
			return await subscriptionReuse((request.input as { end: SubscriptionEnd }).end)
		} catch {
			return adapterError('Unexpected subscription reuse outcome', 'verification_error')
		}
	}
	if (request.op === 'tempo.subscription.renew_sequence') return renewalSequence(request.input as RenewalInput)
	if (request.op === 'stripe.charge.authorize') return authorizeStripeCharge(request.input as StripeAuthorizeInput)
	if (request.op === 'stripe.charge.verify') return verifyStripeCharge(request.input as StripeChargeVerifyInput)
	const command = OP_TO_COMMAND[request.op]
	if (!command) return adapterError(`Unknown operation: ${request.op}`, 'unsupported_operation')
	const result = await runCommand(command, commandInputForRequest(request.op, request.input))
	if (!result.success) return adapterError(result.error, result.error_type)
	return adapterSuccess(responseValueForOperation(request.op, result.result))
}

// Answers one JSON request per stdin line, for runners that keep the adapter alive.
async function serve(): Promise<void> {
	for await (const line of createInterface({ input: process.stdin, crlfDelay: Number.POSITIVE_INFINITY })) {
		if (!line.trim()) continue
		let response: AdapterResponse
		try {
			response = await runAdapterRequest(JSON.parse(line))
		} catch (err) {
			response = adapterError(err instanceof Error ? err.message : String(err))
		}
		process.stdout.write(`${JSON.stringify(response)}\n`)
	}
}

async function main(): Promise<void> {
	const command = process.argv[2]

	if (command === '--serve') return serve()

	if (!command) {
		const stdin = await readStdin()
		const request = JSON.parse(stdin)
		console.log(JSON.stringify(await runAdapterRequest(request)))
		return
	}

	const stdin = await readStdin()
	const result = await runCommand(command, stdin)
	console.log(JSON.stringify(result))
}

main().catch((err) => {
	console.log(JSON.stringify(error(err.message, 'unknown_error')))
	process.exit(1)
})
