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
import { McpClient } from 'mppx/mcp/client'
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
	keccak256,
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

type IdInput = {
	secretKey: string
	realm?: string
	method?: string
	intent?: string
	request?: Record<string, unknown>
	expires?: string
	digest?: string
	header?: string
	opaque?: string
}

function generateConformanceChallengeId(params: IdInput): string {
	if (Buffer.byteLength(params.secretKey, 'utf8') < minimumSecretKeyBytes)
		throw new Error(`secretKey must be at least ${minimumSecretKeyBytes} bytes`)

	const issued = Challenge.from({
		...params,
		realm: params.realm ?? '',
		method: params.method ?? '',
		intent: params.intent ?? '',
		request: params.request ?? {},
	})
	if (!issued.header || issued.header === params.header) return issued.id

	// The issuer canonicalizes its configured header. A received challenge binds
	// the original spelling. mppx exposes verification, not issuance, for that case.
	const id = expectedChallengeId(params)
	if (!Challenge.verify({ ...issued, header: params.header, id }, { secretKey: params.secretKey }))
		throw new Error('SDK rejected the received challenge binding')
	if (Challenge.verify({ ...issued, header: params.header }, { secretKey: params.secretKey }))
		throw new Error('SDK accepted the issuer ID after changing the received header')
	return id
}

// Independent fixture candidate for verification, not a substitute for SDK issuance.
function expectedChallengeId(params: IdInput): string {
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
			stripe.spt({
				store: Store.memory(),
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
		const receipt = await mppx.broadcastCredential(credential)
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
		methods: [stripe.spt({
			store: Store.memory(),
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
	const { transferData, ...settings } = input.connect ?? {}
	const connect = input.connect && {
		...settings,
		...(transferData ? { transferData: { ...transferData, destination: transferData.destination as string } } : {}),
	}
	const mppx = Mppx.create({
		realm,
		secretKey,
		methods: [
			stripe.spt({
				store: Store.memory(),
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
	const balanceCall = encodeFunctionData({ abi: erc20Abi, functionName: 'balanceOf', args: [feePayer.address] })
	// Only the seller’s RPC reads count, not the fixture’s balance assertions.
	let checkedBalance = false
	let submitted = false
	const sponsorClient = createClient({
		chain: client.chain,
		transport: http(rpcUrl, {
			retryCount: 0, fetchOptions: { redirect: 'error' },
			async onFetchRequest(request) {
				const { method, params } = await request.clone().json()
				if (method === 'eth_sendRawTransaction' || method === 'eth_sendRawTransactionSync') submitted = true
				if (!submitted && method === 'eth_call' && params[0].to?.toLowerCase() === currency && params[0].data === balanceCall)
					checkedBalance = true
			},
		}),
	})
	const sponsor = { feePayer, allowedFeeTokens: [currency], getClient: () => sponsorClient } as const
	const seller = tempo.charge({ ...sponsor, store: Store.memory() })
	let singleLimit = 0n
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
		checkedBalance = false
		submitted = false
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
			if (!checkedBalance || !refused || await balance(recipient) !== before) throw new Error('Expected refusal without payment')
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
		if (count === 10) {
			// Hold the signed payment fixed and vary only the seller's gas budget.
			const [limited] = tempo.charge({ ...sponsor, store: Store.memory(), feePayerPolicy: { maxGas: singleLimit } })
			let overBudget = false
			try {
				await limited.broadcast({ credential, request } as never)
			} catch (error) {
				overBudget = error instanceof Error && 'reason' in error &&
					error.reason === 'fee-sponsored transaction gas exceeds sponsor policy'
			}
			if (!overBudget || submitted) throw new Error('Expected sponsor gas refusal before submission')
			checkedBalance = false
		}
		const funds = await balance(feePayer.address)
		const receipt = await method.broadcast({ credential, request })
		const tx = await client.request({ method: 'eth_getTransactionReceipt', params: [receipt.reference as Hex] })
		if (!tx || tx.status !== '0x1' || receipt.status !== 'success') throw new Error('Settlement failed')
		if (!checkedBalance) throw new Error('Expected sponsor balance check')
		const mined = await client.request({ method: 'eth_getTransactionByHash', params: [receipt.reference as Hex] })
		if (!mined) throw new Error('Missing sponsored transaction')
		if (!count) singleLimit = BigInt(mined.gas)
		else if (BigInt(mined.gas) <= singleLimit) throw new Error('Expected a larger split gas budget')
		if (count === 10 && BigInt(tx.gasUsed) <= singleLimit) throw new Error('Expected ten splits to exceed the single-transfer limit')
		// Dev pathUSD uses six decimals; gas prices use eighteen. Round up to the next token unit.
		const fee = (BigInt(tx.gasUsed) * BigInt(tx.effectiveGasPrice) + 10n ** 12n - 1n) / 10n ** 12n
		if (fee <= 0n || funds < fee || await balance(feePayer.address) !== funds - fee)
			throw new Error('Expected the sponsor to cover the mined fee')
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

type TempoChargeRaceNodeInput = {
	rpcUrl: string
	mode: 'push' | 'pull'
	authorization?: string
	order: 'external' | 'concurrent' | 'sequential' | 'hash-after-settlement' | 'included' | 'recover' | 'shared-memo'
	recipient: Hex
}

// A server-specified memo can recur on later sponsored Challenges.
async function sharedMemo(input: TempoChargeRaceNodeInput): Promise<AdapterResponse> {
	const currency = '0x20c0000000000000000000000000000000000000'
	const memo = ('0x' + '11'.repeat(32)) as Hex
	const request = { amount: '1000', currency, recipient: input.recipient,
		methodDetails: { chainId: 1337, feePayer: true, memo, supportedModes: ['pull'] } }
	const node = createClient({ chain: { ...tempoChain, id: 1337 }, transport: http(input.rpcUrl, {
		retryCount: 0, fetchOptions: { redirect: 'error' },
	}) })
	if (await node.request({ method: 'eth_chainId' }) !== '0x539') throw new Error('Expected dev chain')
	const getClient = () => node
	const store = Store.memory()
	const buyer = Client.tempo.charge({ account: privateKeyToAccount(tempoClientPrivateKey), getClient })
	const feePayer = privateKeyToAccount(generatePrivateKey())
	await sendTransactionSync(node, {
		account: privateKeyToAccount(tempoClientPrivateKey), chain: node.chain, type: 'tempo',
		feeToken: currency, throwOnReceiptRevert: true,
		calls: [{ to: currency, data: encodeFunctionData({ abi: erc20Abi, functionName: 'transfer', args: [feePayer.address, 10_000_000n] }) }],
	})
	const [seller] = tempo.charge({ getClient, store, feePayer, allowedFeeTokens: [currency] })
	const now = Date.now()
	const hashes = new Set<string>()
	const settlements = []
	const later = 3_600_000
	for (const ttl of [120_000, later]) {
		const offer = Challenge.from({ id: 'order-' + ttl, realm: 'shop.example', method: 'tempo', intent: 'charge',
			expires: new Date(now + ttl).toISOString(), request })
		const header = await buyer.createCredential({ challenge: offer } as never)
		const proof = Credential.deserialize(header)
		const receipt = await seller.broadcast({ credential: proof, request } as never)
		const hash = receipt.reference as Hex
		const tx = await node.request({ method: 'eth_getTransactionReceipt', params: [hash] })
		if (tx?.status !== '0x1' || !tx.logs.some(log => log.address.toLowerCase() === currency &&
			[...log.topics, log.data].includes(memo))) throw new Error('Missing memo transfer')
		hashes.add(hash)
		settlements.push(receipt.status)
	}
	if (hashes.size !== 2) throw new Error('Expected two distinct transfers')
	for (const hash of hashes) {
		const claim = await store.get('mppx:charge:' + hash.toLowerCase()) as { expires: number } | null
		if (!claim || !(claim.expires >= now + later)) throw new Error('Transfer record expires too soon')
	}
	return adapterSuccess({ results: settlements })
}

// Two mppx servers behind a load balancer: separate tempo.charge methods and
// Mppx instances with the same secret key and realm, sharing one
// Store.memory(). Instance A issues the challenge, mppx's client Tempo charge
// pays it as tempoClientPrivateKey on the local node (in push mode it
// broadcasts the payment), and both instances' routes get the same credential.
// POST, without a body digest, so neither route recovers a settled payment's
// receipt for a credential sent again (mppx does that for GET and HEAD).
async function chargeRaceNode(input: TempoChargeRaceNodeInput): Promise<AdapterResponse> {
	const getClient = ({ chainId }: { chainId?: number }) =>
		createClient({ chain: { ...tempoChain, id: chainId ?? 1337 }, transport: http(input.rpcUrl, { retryCount: 0, fetchOptions: { redirect: 'error' } }) })
	const store = Store.memory()
	const byHash = input.order === 'hash-after-settlement'
	const instance = (record = store, rpc: (args: { chainId?: number }) => import('viem').Client = getClient) => {
		const charge = tempo.charge({
			getClient: rpc, store: record, chainId: 1337,
			...(input.order === 'recover' ? { confirmationTimeoutMs: 3000 } : {}),
			currencies: ['0x20c0000000000000000000000000000000000000'],
			recipient: input.recipient, decimals: 6, supportedModes: byHash ? ['pull', 'push'] : [input.mode],
		})
		const server = Mppx.create({ methods: [charge], realm: 'shop.example', secretKey: 'synthetic-conformance-local-test-only' })
		return server.tempo.charge({ amount: '0.001' })
	}
	const [a, b] = [instance(), instance()]
	const url = 'https://shop.example/paid'
	const present = async (route: typeof a, authorization?: string, problem?: string, reference?: Hex) => {
		const result = await route(new Request(url, { method: 'POST', ...(authorization ? { headers: { Authorization: authorization } } : {}) }))
		const response = result.status === 200 ? await result.withReceipt(new Response('ok')) : result.challenge
		if (reference && Receipt.fromResponse(response).reference.toLowerCase() !== reference)
			throw new Error('Unexpected payment reference')
		const actual = problem ? (await response.json()).type : undefined
		if (problem && actual !== 'https://paymentauth.org/problems/' + problem)
			throw new Error('Unexpected transfer problem')
		return { status: response.status, receipt: response.headers.has('Payment-Receipt') }
	}
	try {
		if (input.order === 'external') {
			const authorization = input.authorization
			if (!authorization) {
				const issued = await a(new Request(url, { method: 'POST' }))
				if (issued.status !== 402) return adapterError('Expected a challenge', 'verification_error')
				return adapterSuccess({ status: issued.status, challenge: issued.challenge.headers.get('WWW-Authenticate') })
			}
			const submit = async (route: typeof a) => {
				const result = await route(new Request(url, { method: 'POST', headers: { Authorization: authorization } }))
				const response = result.status === 200 ? await result.withReceipt(new Response('ok')) : result.challenge
				return { status: response.status, receipt: response.headers.get('Payment-Receipt') }
			}
			const first = await submit(a)
			if (first.status !== 200) return adapterSuccess({ first })
			return adapterSuccess({ first, replay: await submit(b) })
		}
		if (['included', 'recover', 'shared-memo'].includes(input.order)) {
			const url = new URL(input.rpcUrl)
			if (input.mode !== 'pull' || url.protocol !== 'http:' || !['localhost', '127.0.0.1', '[::1]'].includes(url.hostname))
				throw new Error('Expected a local pull payment')
			if (input.order === 'shared-memo') return await sharedMemo(input)
			if (await getClient({ chainId: 1337 }).request({ method: 'eth_chainId' }) !== '0x539') throw new Error('Expected dev chain')
		}
		const issued = await a(new Request(url, { method: 'POST' }))
		if (issued.status !== 402) return adapterError('Expected a challenge', 'verification_error')
		const challenge = Challenge.fromResponse(issued.challenge)
		const client = Client.tempo.charge({ account: privateKeyToAccount(tempoClientPrivateKey), getClient, ...(byHash ? { mode: input.mode } : {}) } as never)
		const method = (Array.isArray(client) ? client[0] : client) as unknown as {
			createCredential(parameters: { challenge: unknown }): Promise<string>
		}
		const credential = await method.createCredential({ challenge })
		if (input.order === 'included' || input.order === 'recover') {
			const payload = Credential.deserialize<{ type: string; signature: Hex }>(credential).payload
			if (payload.type !== 'transaction') throw new Error('Expected signed transaction')
			const hash = keccak256(payload.signature)
			const node = getClient({ chainId: 1337 })
			const pending = 'mppx:charge:broadcast:' + hash
			let fault: 'reject' | 'disconnect' | undefined
			let sends = 0
			let lookedUp = false
			let recorded = false
			// Intercept only the seller's client. The independent node read below must
			// see a real mined transaction, even when the seller loses its response.
			const observed = createClient({ chain: node.chain, transport: custom({
				async request(args) {
					if (args.method === 'eth_getTransactionReceipt' && args.params?.[0] === hash) {
						lookedUp = true
						if (fault === 'disconnect' && sends) return null
					}
					if (args.method === 'eth_sendRawTransactionSync' || args.method === 'eth_sendRawTransaction') {
						sends++
						const marker = await store.get(pending) as { challengeId: string } | null
						recorded = lookedUp && marker?.challengeId === challenge.id
						if (fault === 'reject') throw Object.assign(new Error('invalid params'), { code: -32602 })
						const result = await node.request(args as never)
						if (fault === 'disconnect') throw new DOMException('Lost response', 'TimeoutError')
						return result
					}
					return node.request(args as never)
				},
			}, { retryCount: 0 }) })
			const seller = instance(store, () => observed)
			if (input.order === 'recover') {
				fault = 'reject'
				// A permanent RPC rejection must not leave permission to recover.
				const [rejecting] = tempo.charge({ getClient: () => observed, store })
				const refused = await rejecting.broadcast({
					credential: Credential.deserialize(credential), request: challenge.request,
				} as never).then(() => false, () => true)
				if (!recorded || sends !== 1 || !refused || await store.get(pending))
					throw new Error('Expected rejection to release pending record')
				fault = 'disconnect'
				sends = 0
				recorded = lookedUp = false
			}
			const first = await present(seller, credential, fault ? 'payment-outcome-unknown' : undefined, fault ? undefined : hash)
			if (!recorded || sends !== 1) throw new Error('Expected receipt lookup and record before broadcast')
			const mined = await node.request({ method: 'eth_getTransactionReceipt', params: [hash] })
			if (mined?.status !== '0x1' || mined.transactionHash !== hash) throw new Error('Expected mined payment')
			fault = undefined
			lookedUp = false
			const fresh = await present(instance(Store.memory(), () => observed), credential, 'invalid-challenge')
			if (!lookedUp || sends !== 1 || fresh.status !== 402 || fresh.receipt) throw new Error('Expected refusal before broadcast')
			if (input.order === 'included') return adapterSuccess({ results: [first, fresh], problem: 'invalid-challenge' })
			const accepted = 'mppx:charge:' + hash
			if (!await store.get(pending) || await store.get(accepted)) throw new Error('Expected pending payment only')
			// Retain a copy of the pending marker to exercise a recovery racing
			// with an existing transfer claim, independently of the POST replay.
			const conflict = Store.memory()
			await conflict.put(pending, await store.get(pending))
			const recovered = await present(instance(store, () => observed), credential, undefined, hash)
			if (await store.get(pending)) throw new Error('Expected recovery to consume pending record')
			await conflict.put(accepted, await store.get(accepted))
			const conflictResult = await present(instance(conflict, () => observed), credential)
			if (conflictResult.status !== 402 || conflictResult.receipt) throw new Error('Counted transfer settled twice')
			if (sends !== 1 || !await store.get(accepted)) throw new Error('Expected recovery without rebroadcast')
			const duplicate = await present(seller, credential)
			if (sends !== 1 || duplicate.status !== 402 || duplicate.receipt) throw new Error('Expected only one settlement')
			return adapterSuccess({ results: [first, recovered] })
		}

		if (byHash) {
			const paid = Credential.deserialize(credential)
			const payload = paid.payload as { type: 'transaction'; signature: Hex } | { type: 'hash'; hash: Hex }
			if (payload.type !== (input.mode === 'pull' ? 'transaction' : 'hash')) throw new Error('Unexpected payment mode')
			const hash = payload.type === 'transaction' ? keccak256(payload.signature) : payload.hash
			const first = await a(new Request(url, { method: 'POST', headers: { Authorization: credential } }))
			if (first.status !== 200) throw new Error('Payment refused')
			// mppx uses the stricter whole-hash record. Check it before releasing the Receipt.
			const marker = await store.get(`mppx:charge:${hash.toLowerCase()}`) as { expires: number } | null
			if (!marker || !(marker.expires >= Date.parse(challenge.expires ?? ''))) throw new Error('Missing transfer record')
			const response = await first.withReceipt(new Response('ok'))
			if (Receipt.fromResponse(response).reference.toLowerCase() !== hash.toLowerCase()) throw new Error('Wrong transfer')
			const proof = Credential.serialize(Credential.from({ ...paid, payload: { type: 'hash', hash } }))
			const replay = await present(b, proof)
			// Rule out a malformed proof, a mode mismatch or a missing on-chain payment.
			const control = await present(instance(Store.memory()), proof)
			if (control.status !== 200 || !control.receipt) throw new Error('Hash control refused')
			return adapterSuccess({ results: [{ status: response.status, receipt: response.headers.has('Payment-Receipt') }, replay] })
		}
		const results = input.order === 'concurrent'
			? await Promise.all([present(a, credential), present(b, credential)])
			: [await present(a, credential), await present(b, credential)]
		return adapterSuccess({ results: results.sort((x, y) => x.status - y.status) })
	} catch {
		return adapterError('Unexpected charge settlement outcome', 'verification_error')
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
	includePayer?: boolean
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
	includePayer = false,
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
		const [method] = charge
		const { challenge: challengeData, payload, source } = credentialInput
		const challenge = Challenge.from(challengeData)
		const credential = Credential.from({ challenge, payload, ...(source === undefined ? {} : { source }) })
		let result: AdapterResponse
		try {
			const params = { credential, request: challengeData.request } as never
			const validated = includePayer ? await method.validate?.(params) : undefined
			if (includePayer && !validated?.payer) return adapterError('Expected a single payer', 'verification_error')
			const receipt = await method.broadcast(params)
			result = adapterSuccess({
				status: receipt.status,
				reference: receipt.reference,
				...(validated?.payer ? { payer: validated.payer.toLowerCase() } : {}),
			})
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

async function subscriptionActivation({ subscriptionId }: { subscriptionId: string }): Promise<AdapterResponse> {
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
		getClient, store, recipient, currencies: [currency], decimals: 6, chainId: 42431, requireCredential: true,
		resolve: () => ({ key: 'lookup', accessKey }),
		async activate({ request, source }) {
			activations++
			if (!source || !isAddressEqual(source.address, account.address)) throw new Error('Unexpected payer')
			const now = new Date().toISOString()
			const subscription = {
				...request, chainId: 42431, lookupKey: 'lookup', subscriptionId,
				reference: ('0x' + '11'.repeat(32)) as Hex, billingAnchor: now, timestamp: now,
				lastChargedPeriod: 0, payer: source,
			}
			return { subscription, receipt: Subscription.fromRecord(subscription) }
		},
	})
	const server = Mppx.create({ methods: [method], realm: 'shop.example', secretKey: 'synthetic-conformance-local-test-only' })
	const route = server.tempo.subscription({
		amount: '1', periodUnit: 'day', periodCount: '1', subscriptionExpires: '2030-01-01T00:00:00Z',
	})
	const url = 'https://shop.example/api'
	const first = await route(new Request(url))
	if (first.status !== 402) throw new Error('Expected subscription Challenge')
	const challenge = Challenge.fromResponse(first.challenge, { methods: [method[0]] })
	const buyer = Client.tempo.subscription({ account, getClient })
	const header = await buyer.createCredential({ challenge, context: {} })
	const pay = () => route(new Request(url, { headers: { Authorization: header } }))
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
	return adapterSuccess({ activations, responses, active: active?.subscriptionId ?? null })
}

type SubscriptionTerms = {
	periodCount: string
	periodUnit: string
	change?: 'amount' | 'currency' | 'recipient' | 'period' | 'expiry' | 'chain' | 'address' | 'keyType' | 'challenge'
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
		amount: '1',
		chainId,
		currency: '0x20c0000000000000000000000000000000000000',
		decimals: 6,
		periodCount: input.periodCount,
		periodUnit: input.periodUnit,
		recipient: '0x2222222222222222222222222222222222222222',
		subscriptionExpires: '2099-01-01T00:00:00Z',
	})
	if (!parsed.success) return adapterSuccess({ status: 'invalidPeriod' })
	const request = parsed.data
	const periodSeconds = Subscription.toSubscriptionPeriodSeconds(request)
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
		return adapterSuccess({ status: 'verified', periodSeconds })
	} catch (error) {
		if (!(error instanceof Errors.VerificationFailedError)) throw error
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
	}, store, input.includePayer)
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

type ServerVerifyInput = {
	method: string
	intent: 'charge'
	realm: string
	secretKey: string
	request: { amount: string; currency: string; recipient: string }
	expires?: string
	credential: Credential.Credential
	verificationError?: string
}

// Only the payment method is synthetic. The SDK route verifies the supplied echo
// and produces the Problem Details or Receipt consumed by the adapter.
async function serverVerify(input: ServerVerifyInput): Promise<AdapterResponse> {
	const method = Method.toServer(Method.from({
		name: input.method,
		intent: input.intent,
		schema: {
			credential: { payload: z.record(z.string(), z.unknown()) },
			request: z.object({ amount: z.string(), currency: z.string(), recipient: z.string() }),
		},
	}), {
		async broadcast() {
			if (input.verificationError) throw new Errors.VerificationFailedError()
			return Receipt.from({
				method: input.method, status: 'success', reference: 'conformance-receipt',
				timestamp: '2026-01-29T12:00:00Z',
			})
		},
	})
	const server = Mppx.create({ methods: [method], realm: input.realm, secretKey: input.secretKey })
	const route = server[input.intent]({ ...input.request, expires: input.expires })
	const result = await route(new Request('https://api.example.com/', {
		headers: { Authorization: Credential.serialize(input.credential) },
	}))
	if (result.status === 200) {
		const response = await result.withReceipt(new Response(null))
		return adapterSuccess({ ok: true, receipt: Receipt.fromResponse(response) })
	}
	const problem = await result.challenge.json() as { type: string }
	const errorType = problem.type.split('/').at(-1)?.replaceAll('-', '_')
	return adapterSuccess({ ok: false, errorType })
}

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
		async broadcast() {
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
	// An advertised method is neither authority to pay nor a restriction on the actual offer.
	const advertised = supported === 'tempo' ? 'stripe' : 'tempo'
	const actual = { ...offer, id: 'lookup-offer' }
	const methods = [advertised, supported].map(name => Method.toClient(base(name), {
		async createCredential({ challenge }) {
			events.push('wrap:' + name)
			return Credential.serialize(Credential.from({ challenge, payload: { approved: true } }))
		},
	}))
	const wrapped = McpClient.wrap({
		getServerCapabilities: () => ({ experimental: { payment: { methods: { [advertised]: { intents: ['charge'] } } } } }),
		async callTool(params: { name: string; _meta?: Record<string, unknown> }) {
			const paid = params._meta?.['org.paymentauth/credential']
			events.push(params.name + (paid ? ':paid' : ':unpaid'))
			if (params.name === 'lookup' && !paid)
				throw { code: -32042, message: 'Payment Required', data: { httpStatus: 402, challenges: [actual] } }
			const expected = { ...selected, challenge: { ...selected.challenge, id: actual.id } }
			if (paid && !isDeepStrictEqual(paid, expected)) throw new Error('Wrong MCP retry Credential')
			return { content: [] }
		},
	}, { methods, requireHttps: false })
	await wrapped.callTool({ name: 'free' })
	await wrapped.callTool({ name: 'lookup' })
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


type SubscriptionEnd = 'canceled' | 'revoked' | 'expired'

async function subscriptionReuse(end: SubscriptionEnd): Promise<AdapterResponse> {
	const { Subscription } = await import('mppx/tempo')
	const store = Store.memory()
	const records = Subscription.fromStore(store)
	const now = Math.floor(Date.now() / 1000) * 1000
	const at = (days: number) => new Date(now + days * 86_400_000).toISOString()
	const currency = '0x20c0000000000000000000000000000000000000'
	const recipient = '0x1111111111111111111111111111111111111111'
	const subscriptionId = 'c3Vi'
	// Period 3 is due. Expiry falls within that same period, so a refusal
	// at the boundary cannot be explained by crossing into another period.
	const subscriptionExpires = at(0.25)
	await records.put({
		subscriptionId, lookupKey: 'owner', amount: '1000000', billingAnchor: at(-3.5),
		periodUnit: 'day', periodCount: '1', chainId: 42431, currency, recipient,
		reference: '0x' + '22'.repeat(32), timestamp: at(-3.5), lastChargedPeriod: 0, subscriptionExpires,
	})
	const events: string[] = []
	let identity = 'owner'
	const method = tempo.subscription({
		store, recipient, currencies: [currency], chainId: 42431, decimals: 6,
		// Stand in for the application's authenticated session, not a client-supplied ID.
		resolve: () => ({ key: identity }),
		async renew({ subscription, periodIndex }) {
			events.push('renew:' + periodIndex)
			const next = {
				...subscription, lastChargedPeriod: periodIndex,
				reference: ('0x' + '33'.repeat(32)) as Hex, timestamp: at(0),
			}
			return { subscription: next, receipt: Subscription.fromRecord(next) }
		},
	})
	const server = Mppx.create({ methods: [method], realm: 'shop.example', secretKey: 'synthetic-conformance-local-test-only' })
	const responses: { label: string; status: number; period: number; receipt: string | null | undefined }[] = []
	const visit = async (label: string, amount = '1') => {
		const route = server.tempo.subscription({ amount, periodUnit: 'day', periodCount: '1', subscriptionExpires })
		const result = await route(new Request('https://shop.example/api'))
		const stored = await records.get(subscriptionId)
		if (!stored) throw new Error('Missing subscription')
		if (result.status === 200) events.push('serve:' + label + ':' + stored.lastChargedPeriod)
		const response = result.status === 200 ? await result.withReceipt(new Response('ok')) : result.challenge
		responses.push({
			label, status: response.status, period: stored.lastChargedPeriod,
			receipt: response.headers.has('Payment-Receipt') ? Receipt.fromResponse(response).subscriptionId : null,
		})
	}
	identity = 'other'
	await visit('unrelated')
	identity = 'owner'
	await visit('differentPrice', '2')
	await visit('due')
	await visit('retry')
	const active = await records.get(subscriptionId)
	if (!active) throw new Error('Missing renewal')
	if (end === 'expired') {
		// The adapter process handles only this vector. Restore the clock even on failure.
		const realNow = Date.now
		try {
			Date.now = () => Date.parse(subscriptionExpires) - 1
			await visit('beforeExpiry')
			Date.now = () => Date.parse(subscriptionExpires)
			await visit(end)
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

function sequencePayment() {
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
			async broadcast({ credential }) {
				verified.push(credential.payload.approved)
				if (!credential.payload.approved) throw new Errors.VerificationFailedError({ reason: 'declined' })
				return Receipt.from({
					method: 'tempo', status: 'success', reference: 'sample', timestamp: '2026-01-01T00:00:00Z',
				})
			},
		},
	)
	return { payment, verified }
}

// Send the same valid Credential to an ungated tool and its paid control.
async function checkFreeTool() {
	const { Client } = await import('@modelcontextprotocol/sdk/client/index.js')
	const { InMemoryTransport } = await import('@modelcontextprotocol/sdk/inMemory.js')
	const { McpServer } = await import('@modelcontextprotocol/sdk/server/mcp.js')
	const { Transport } = await import('mppx/mcp/server')
	const { payment, verified } = sequencePayment()
	const server = Mppx.create({
		methods: [payment], realm: 'shop.example', secretKey: 'synthetic-conformance-local-test-only',
		transport: Transport.mcpSdk(),
	})
	const route = server.tempo.charge({ amount: '1', currency: 'USD' })
	const [a, b] = InMemoryTransport.createLinkedPair()
	const client = new Client({ name: 'buyer', version: '1' })
	// The merchant gates only the paid handler. Exercise the same payment-aware
	// client and MCP dispatch for both calls, with no automatic second payment.
	McpClient.wrap(client, { methods: [], requireHttps: false })
	const tools = new McpServer({ name: 'seller', version: '1' })
	let received: unknown
	tools.registerTool('free', {}, async extra => {
		received = extra._meta?.['org.paymentauth/credential']
		return { content: [{ type: 'text', text: 'free' }] }
	})
	tools.registerTool('paid', {}, async extra => {
		const result = await route({ _meta: extra._meta })
		if (result.status === 402) throw result.challenge
		return result.withReceipt({ content: [{ type: 'text', text: 'paid' }] })
	})
	try {
		await Promise.all([client.connect(a), tools.connect(b)])
		const offer = await route({})
		if (offer.status !== 402) throw new Error('Expected paid tool Challenge')
		const data = offer.challenge.data as { challenges: Challenge.Challenge[] }
		const challenge = data.challenges[0]
		const _meta = { 'org.paymentauth/credential': { challenge, payload: { approved: true } } }
		const free = await client.callTool({ name: 'free', arguments: {}, _meta })
		if (!isDeepStrictEqual(received, _meta['org.paymentauth/credential']) ||
			free.isError || verified.length || free._meta?.['org.paymentauth/receipt'] !== undefined ||
			!isDeepStrictEqual(free.content, [{ type: 'text', text: 'free' }])) throw new Error('Expected free tool')
		const paid = await client.callTool({ name: 'paid', arguments: {}, _meta })
		const receipt = paid._meta?.['org.paymentauth/receipt'] as { challengeId?: string } | undefined
		if (paid.isError || !challenge.id || receipt?.challengeId !== challenge.id || !isDeepStrictEqual(verified, [true]))
			throw new Error('Expected paid tool Receipt')
	} finally {
		await Promise.all([client.close(), tools.close()])
	}
}

async function mcpSequence({ method }: { method: string }): Promise<AdapterResponse> {
	if (method === 'tools/call') await checkFreeTool()
	const { payment, verified } = sequencePayment()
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
			challenge.id !== expectedChallengeId({ ...challenge, secretKey }))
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
		const _meta = { 'org.paymentauth/credential': credential }
		const id = !approved ? 2 : method === 'tools/call' ? 3 : method === 'resources/read' ? 'read' : 0
		if (approved && method === 'tools/call') {
			const notification = await route({ ...input, params: { ...params, _meta } })
			if (notification.status !== 402 || notification.challenge.error?.code !== -32042 ||
				!notification.challenge.error.data?.challenges[0]?.id ||
				JSON.stringify(notification.challenge).includes('"org.paymentauth/receipt"') ||
				!isDeepStrictEqual(verified, [false])) throw new Error('Expected unprocessed notification')
			attempt = await route({ ...input, id, _meta })
		} else {
			attempt = await route({ ...input, id, params: { ...params, _meta } })
		}
		if (!approved) continue
		if (attempt.status !== 200) throw new Error('Expected successful retry')
		const content = method === 'tools/call' ? { content: [] } : method === 'resources/read' ? { contents: [] } : { messages: [] }
		const response = await attempt.withReceipt({
			jsonrpc: '2.0', id, result: { ...content, _meta: { trace: 'kept' } },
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
		async broadcast({ credential }) {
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
	const signer = privateKeyToAccount(generatePrivateKey())
	const client = buyer({ account: signer, authorization, networks: [8453], currencies: [currency] })
	const encoded = await client.createCredential({ challenge: challenge as Parameters<typeof client.createCredential>[0]['challenge'], context: {} })
	const credential = Credential.deserialize(encoded)
	const original = credential.payload as {
		from: Hex; to: Hex; value: string; validAfter: string; validBefore: string; nonce: Hex; signature: Hex
	}
	const events: string[] = []
	const now = Math.floor(Date.now() / 1000)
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
	const secretKey = 'synthetic-conformance-local-test-only'
	const server = Mppx.create({
		methods: [stripe.spt({
			store: Store.memory(),
			client: client as never, currency: 'usd', networkId: 'conformance', decimals: 0, paymentMethodTypes: ['card'],
		})],
		realm: 'shop.example', secretKey, transport: Transport.mcp(),
	})
	const route = server.stripe.charge({ amount: '100' })
	const params = method === 'resources/read' ? { uri: 'file:///sample' } : { name: 'lookup' }
	const input = { jsonrpc: '2.0' as const, method, params }
	const start = await route({ ...input, id: 1 })
	if (start.status !== 402 || start.challenge.error?.code !== -32042) throw new Error('Missing initial Challenge')
	// Serialize as MCP would, dropping undefined optional fields before signing.
	const wire = JSON.parse(JSON.stringify(start.challenge)) as typeof start.challenge
	const challenge = wire.error?.data?.challenges[0]
	if (!challenge?.id || keys.size) throw new Error('Unexpected initial payment')
	if (expectedChallengeId({ ...challenge, secretKey }) !== challenge.id)
		throw new Error('Unexpected challenge binding')
	const refuse = async (id: number, offered: typeof challenge) => {
		const credential = { challenge: offered, payload: { spt: 'spt_test' } }
		const result = await route({
			...input, id, params: { ...params, _meta: { 'org.paymentauth/credential': credential } },
		})
		if (result.status !== 402 || keys.size) throw new Error('Unexpected settlement')
		const reply = result.challenge
		const next = reply.error?.data?.challenges[0]?.id
		if (reply.id !== id || reply.error?.code !== -32043 || !next || next === offered.id ||
			JSON.stringify(reply).includes('"org.paymentauth/receipt"')) throw new Error('Unexpected challenge refusal')
		return reply.error.data?.problem?.type
	}
	const unknown = await refuse(5, { ...challenge, id: 'unknown' })
	const expires = '2000-01-01T00:00:00.000Z'
	const expired = await refuse(6, { ...challenge, expires, id: generateConformanceChallengeId({ ...challenge, expires, secretKey }) })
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
	return adapterSuccess({ race: race.sort(), unknown, expired, replay, handled, settlements: keys.size })
}

async function runAdapterRequest(request: { op: string; input: unknown }): Promise<AdapterResponse> {
	if (request.op === 'tempo.session.access_node') {
		try {
			const { sessionAccess } = await import('./session.ts')
			return adapterSuccess(await sessionAccess(request.input as Parameters<typeof sessionAccess>[0], tempoClientPrivateKey))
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
			return adapterSuccess(await sessionTopUp(request.input as Parameters<typeof sessionTopUp>[0], tempoClientPrivateKey))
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
	if (request.op === 'tempo.session.lifecycle_node') {
		try {
			const { sessionLifecycle } = await import('./session.ts')
			return adapterSuccess(await sessionLifecycle(request.input as Parameters<typeof sessionLifecycle>[0], tempoClientPrivateKey))
		} catch {
			return adapterError('Cannot run session lifecycle', 'verification_error')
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
	if (request.op === 'server.verify') {
		try {
			return await serverVerify(request.input as ServerVerifyInput)
		} catch {
			return adapterError('Server verification failed to run', 'verification_error')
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
			return await subscriptionActivation(request.input as { subscriptionId: string })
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
			const { Session } = await import('mppx/tempo')
			if ((request.input as { sessionProtocol?: string }).sessionProtocol === 'v1')
				return adapterError('Legacy channel IDs are not supported by mppx', 'format_error')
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
	if (request.op === 'tempo.charge.server_node') return chargeRaceNode({ ...request.input as TempoChargeRaceNodeInput, order: 'external' })
	if (request.op === 'tempo.charge.race_node') return chargeRaceNode(request.input as TempoChargeRaceNodeInput)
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
