import { isDeepStrictEqual } from 'node:util'
import { Mppx, tempo as serverTempo } from 'mppx/server'
import { Challenge, Credential, Store } from 'mppx'
import { Mppx as Client, tempo } from 'mppx/client'
import { Methods, Session } from 'mppx/tempo'
import { ChannelStore, Sse } from 'mppx/tempo/server'
import { createClient, custom, encodeAbiParameters, formatUnits, fromRlp, hashTypedData, http, parseAbi, ContractFunctionRevertedError, isHex, keccak256, recoverAddress, toFunctionSelector, toEventSelector, toRlp, type Hex, type EIP1193Parameters, type PublicRpcSchema, zeroAddress } from 'viem'
import { Actions, Transaction } from 'viem/tempo'
import { readContract, simulateBlocks, simulateContract } from 'viem/actions'
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts'
import { tempo as tempoChain, tempoModerato } from 'viem/chains'

async function checkAmountOverflow(credential: Credential.Credential<Record<string, unknown>>,
	send: (header: string) => Promise<{ status: 200 } | { status: 402; challenge: Response }>) {
	const field = credential.payload.action === 'topUp' ? 'additionalDeposit' : 'cumulativeAmount'
	const payload = { ...credential.payload, [field]: String(1n << 96n) }
	const refused = await send(Credential.serialize({ ...credential, payload }))
	if (refused.status !== 402 ||
		await checkSessionProblem(refused.challenge.clone()) !== 'https://paymentauth.org/problems/verification-failed' ||
		!(await refused.challenge.json()).detail?.includes('uint96'))
		throw new Error('Expected uint96 verification failure')
}

async function checkSessionProblem(response: Response) {
	if (response.status !== 402 || response.headers.has('Payment-Receipt') ||
		response.headers.get('content-type')?.split(';')[0] !== 'application/problem+json')
		throw new Error('Expected HTTP payment problem without a Receipt')
	const problem = await response.json()
	if (problem.status !== response.status || typeof problem.type !== 'string' || !problem.type.trim() ||
		typeof problem.title !== 'string' || !problem.title.trim())
		throw new Error('Expected Problem Details for the refused session action')
	return problem.type
}

function highSTwin(good: Hex): Hex {
	const order = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n
	const s = BigInt('0x' + good.slice(66, 130))
	const v = Number.parseInt(good.slice(130), 16)
	if (good.length !== 132 || s === 0n || s > order / 2n || ![0, 1, 27, 28].includes(v))
		throw new Error('Expected a canonical signature')
	// Reflect s and invert the recovery bit so the twin still recovers the signer.
	const flipped = v < 2 ? 1 - v : 55 - v
	return (good.slice(0, 66) + (order - s).toString(16).padStart(64, '0') +
		flipped.toString(16).padStart(2, '0')) as Hex
}

type Step =
	| { action: 'amountBounds'; amount: string }
	| { action: 'voucherDuringCharge' | 'chargeDuringVoucher'; amount: string; cumulativeAmount: string }
	| { action: 'invalidPayloads'; escrow?: Hex }
	| { action: 'negotiate' }
	| { action: 'recover'; change?: 'empty' | 'closing' | 'exhausted' | 'exact' | 'salt' | 'channelId' | 'chainId' | 'escrow' }
	| { action: 'stream' | 'cancelStream'; amount: string }
	| { action: 'extensions' }
	| { action: 'quoteClose'; amount: string; settled: string; deposit: string }
	| { action: 'load'; change?: 'payer' | 'payee' | 'operator' | 'token' | 'authorizedSigner' | 'salt' | 'expiringNonceHash' | 'chainId' | 'escrow' }
	| { action: 'voucher' | 'failVoucher' | 'wrongSigner' | 'highS' | 'closing'; amount: string }
	| { action: 'needVoucher'; amount: string }
	| { action: 'credit' | 'raceCredit'; amount: string; key: string }
	| { action: 'charge' | 'failCharge' | 'loseChargeAck' | 'race'; amount: string; key?: string }

type SequenceInput = { delegated?: boolean; deposit: string; minVoucherDelta?: string; steps: Step[] }

/** Stream tests observe committed state from outside the writer connection. */
export async function sessionSequence(input: SequenceInput) {
	if (!input.steps.some(step => step.action === 'stream')) return runSequence(input, Store.memory())
	const { DatabaseSync } = await import('node:sqlite')
	const { mkdtempSync, rmSync } = await import('node:fs')
	const { tmpdir } = await import('node:os')
	const { join } = await import('node:path')
	const dir = mkdtempSync(join(tmpdir(), 'mpp-stream-'))
	try {
		const path = join(dir, 'channel.db')
		const writer = new DatabaseSync(path)
		try {
			return await runSequence(input, Store.sqlite(writer), async channelId => {
				const reader = new DatabaseSync(path)
				try {
					return await ChannelStore.fromStore(Store.sqlite(reader)).getChannel(channelId)
				} finally {
					reader.close()
				}
			})
		} finally {
			writer.close()
		}
	} finally {
		rmSync(dir, { recursive: true, force: true })
	}
}

async function runSequence(input: SequenceInput, memory: Store.AtomicStore,
	readCommitted?: ReturnType<typeof ChannelStore.fromStore>['getChannel']) {
	const { Channel, Constants, Voucher } = Session.Precompile
	const payer = privateKeyToAccount(generatePrivateKey())
	const signer = input.delegated ? privateKeyToAccount(generatePrivateKey()) : payer
	const other = privateKeyToAccount(generatePrivateKey())
	const invalidSigner = input.delegated ? payer : other
	const chainId = 42431
	const escrowContract = Constants.tip20ChannelEscrow
	const descriptor = {
		payer: payer.address, payee: other.address, operator: zeroAddress,
		token: '0x20c0000000000000000000006a37DA5C996874BE',
		salt: `0x${'11'.repeat(32)}` as Hex, authorizedSigner: input.delegated ? signer.address : zeroAddress,
		expiringNonceHash: `0x${'22'.repeat(32)}` as Hex,
	} as const
	const channelId = Channel.computeId({ ...descriptor, chainId, escrow: escrowContract })
	const failure = new Error('Simulated session write failure')
	let failWrite = false
	const lostAck = new Error('Simulated lost acknowledgment')
	let loseAck = false
	// Commit the competing operation just before the outer atomic update.
	// Disarm first: the competing operation uses this same backing store.
	let interleave: (() => Promise<void>) | undefined
	const update: typeof memory.update = async (key, fn) => {
		if (interleave) {
			if (key !== channelId.toLowerCase()) throw new Error('Expected the lowercase channel key')
			const run = interleave
			interleave = undefined
			await run()
		}
		let wrote = false
		const result = await memory.update(key, (current) => {
			const change = fn(current)
			wrote = change.op === 'set'
			if (failWrite && wrote) throw failure
			return change
		})
		if (loseAck && wrote) throw lostAck
		return result
	}
	const connect = () => ChannelStore.fromStore({ ...memory, update })
	let store = connect()
	const deposit = BigInt(input.deposit)
	await store.updateChannel(channelId, () => ({
		...descriptor, descriptor, backend: 'precompile', chainId, channelId, escrowContract,
		authorizedSigner: signer.address, deposit, settledOnChain: 0n, highestVoucher: null,
		highestVoucherAmount: 0n, spent: 0n, units: 0, closeRequestedAt: 0n, finalized: false,
		createdAt: '2026-01-01T00:00:00Z',
	}))
	async function submit(amount: bigint, action: string) {
		const message = { channelId, cumulativeAmount: amount }
		const canonical = await (action === 'wrongSigner' ? invalidSigner : signer).signTypedData({
			domain: Voucher.getVoucherDomain(escrowContract, chainId), types: Voucher.voucherTypes,
			primaryType: 'Voucher', message,
		})
		const signature = action === 'highS' ? highSTwin(canonical) : canonical
		if (action === 'highS') {
			const hash = hashTypedData({
				domain: Voucher.getVoucherDomain(escrowContract, chainId), types: Voucher.voucherTypes,
				primaryType: 'Voucher', message,
			})
			if ((await recoverAddress({ hash, signature })) !== signer.address) throw new Error('Invalid high-s control')
		}
		const channel = await store.getChannel(channelId)
		if (!channel) throw new Error('Missing session channel')
		return ChannelStore.verifyAndAcceptVoucher({
			store, challenge: { id: 'test', method: 'tempo', intent: 'session', realm: 'example.com', request: {} },
			channel, voucher: { ...message, signature }, minVoucherDelta: BigInt(input.minVoucherDelta ?? '1'),
			channelState: { deposit, settled: 0n, closeRequestedAt: action === 'closing' ? 1 : 0 },
			methodDetails: { chainId, escrowContract },
		})
	}
	const results = []
	for (const step of input.steps) {
		const { action } = step
		failWrite = action === 'failVoucher' || action === 'failCharge'
		loseAck = action === 'loseChargeAck'
		let outcome: string
		if (action === 'amountBounds') {
			const { Chain } = Session.Precompile
			const amount = BigInt(step.amount)
			const overflow = amount >= 1n << 96n
			let calls = 0
			const client = createClient({ account: payer, chain: tempoModerato, transport: custom({
				async request() {
					calls++
					throw new Error('Boundary probe stopped at RPC')
				},
			}, { retryCount: 0 }) })
			const buyer = tempo.session({ account: payer, getClient: () => client, autoSwap: false, allowedChainIds: [chainId] })
			const challenge = {
				id: 'bounds', realm: 'example.com', method: 'tempo', intent: 'session',
				request: { amount: '1', currency: descriptor.token, recipient: descriptor.payee, unitType: 'item',
					methodDetails: { chainId, escrowContract, sessionProtocol: 'v2' } },
			} as const
			const signature = ('0x' + '11'.repeat(65)) as Hex
			// Stop submission at the first RPC. Vouchers and close credentials are local.
			const checks = {
				open: () => buyer.createCredential({ challenge, context: { depositRaw: step.amount } }),
				topUp: () => buyer.createCredential({ challenge, context: {
					action: 'topUp', channelId, descriptor, additionalDepositRaw: step.amount,
				} }),
				voucher: () => buyer.createCredential({ challenge, context: {
					action: 'voucher', channelId, descriptor, cumulativeAmountRaw: step.amount,
				} }),
				close: () => buyer.createCredential({ challenge, context: {
					action: 'close', channelId, descriptor, cumulativeAmountRaw: step.amount,
				} }),
				deposit: () => Chain.topUpOnChain(client, descriptor, amount),
				settle: () => Chain.settleOnChain(client, descriptor, amount, signature),
				final: () => Chain.closeOnChain(client, descriptor, amount, 1n, signature),
				capture: () => Chain.closeOnChain(client, descriptor, 1n, amount, signature),
			}
			const observations = []
			for (const [name, run] of Object.entries(checks)) {
				const local = name === 'voucher' || name === 'close'
				calls = 0
				let header
				try {
					header = await run()
				} catch (error) {
					if (!(error instanceof Error)) throw error
					if (overflow && !calls && /uint96 (bounds|range)/.test(error.message)) observations.push('rejected')
					else if (!overflow && !local && calls && error.message.includes('Boundary probe stopped at RPC')) observations.push('rpc')
					else throw error
					continue
				}
				if (overflow || !local || calls) throw new Error('Unexpected amount acceptance')
				checkWirePayload(Credential.deserialize<Record<string, unknown>>(header).payload, name, step.amount)
				observations.push('signed')
			}
			outcome = observations.join(',')
		} else if (action === 'invalidPayloads') {
			let calls = 0
			const seller = Mppx.create({
				methods: [serverTempo.session({
					account: other, store: Store.memory(), recipient: descriptor.payee,
					currencies: [descriptor.token], decimals: 6, chainId,
					...(step.escrow ? { escrowContract: step.escrow } : {}),
					getClient: () => createClient({
						chain: tempoModerato,
						transport: custom({ async request() {
							calls++
							throw new Error('Unexpected session RPC')
						} }, { retryCount: 0 }),
					}),
				})],
				realm: 'example.com', secretKey: crypto.randomUUID(),
			})
			const route = seller.tempo.session({ amount: '0.000001', unitType: 'item' })
			const url = 'https://example.com/paid'
			const initial = await route(new Request(url))
			if (initial.status !== 402) throw new Error('Expected a session challenge')
			let challenge = Challenge.fromResponse(initial.challenge)
			const details = challenge.request.methodDetails as Record<string, unknown> | undefined
			const expected = step.escrow ?? '0x4d50500000000000000000000000000000000000'
			if (details?.sessionProtocol !== 'v2' || details.chainId !== chainId ||
				typeof details.escrowContract !== 'string' || details.escrowContract.toLowerCase() !== expected.toLowerCase())
				throw new Error('Incorrect session challenge domain')
			const seen = new Set([challenge.id])
			for (const payload of [{}, { action: 'unknown' }, { action: 'voucher' }, { action: 'close' },
				{ action: 'topUp' }, { action: 'open' }]) {
				const authorization = Credential.serialize({ challenge, payload })
				const result = await route(new Request(url, { headers: { authorization } }))
				if (result.status !== 402) throw new Error('Expected refusal')
				const response = result.challenge
				if (await checkSessionProblem(response) !== 'https://paymentauth.org/problems/invalid-payload')
					throw new Error('Expected invalid payload problem')
				challenge = Challenge.fromResponse(response)
				if (seen.has(challenge.id) || challenge.realm !== 'example.com' || challenge.method !== 'tempo' ||
					challenge.intent !== 'session' || challenge.request.amount !== '1' ||
					challenge.request.currency !== descriptor.token || challenge.request.recipient !== descriptor.payee ||
					calls !== 0) throw new Error('Expected a fresh challenge for the same terms before RPC')
				seen.add(challenge.id)
			}
			outcome = 'refused:' + (seen.size - 1)
		} else if (action === 'recover' || action === 'negotiate') {
			const state = await store.getChannel(channelId)
			if (!state?.highestVoucher || input.delegated) throw new Error('Expected a payer voucher')
			const acceptedCumulative = String(state.highestVoucherAmount)
			const requiredCumulative = String(state.highestVoucherAmount + 1n)
			const snapshot = {
				acceptedCumulative, chainId, channelId, deposit: input.deposit, descriptor: { ...descriptor },
				escrow: escrowContract as Hex, requiredCumulative, settled: '0', spent: String(state.spent),
				highestVoucher: { channelId, cumulativeAmount: acceptedCumulative, signature: state.highestVoucher.signature },
			}
			const change = action === 'recover' ? step.change : undefined
			if (change === 'salt') snapshot.descriptor.salt = `0x${'33'.repeat(32)}`
			if (change === 'channelId') snapshot.channelId = `0x${'44'.repeat(32)}`
			if (change === 'chainId' || change === 'escrow')
				snapshot.channelId = Channel.computeId({
					...descriptor, chainId: change === 'chainId' ? 4217 : chainId,
					escrow: change === 'escrow' ? zeroAddress : escrowContract,
				})
			const settled = change === 'exhausted' || change === 'exact' || change === 'closing' ? state.highestVoucherAmount : 0n
			const balance = change === 'empty' ? 0n : change === 'exhausted' ? settled :
				change === 'exact' || change === 'closing' ? settled + 1n : deposit
			const reason = change === 'empty' ? 'closed or not found' : change === 'closing' ? 'pending close request' :
				change === 'exhausted' ? 'exceeds on-chain channel deposit' : undefined
			let reads = 0
			let signs = 0
			const client = createClient({
				chain: tempoModerato,
				transport: custom({
					async request({ method, params }) {
						reads++
						if (method !== 'eth_call' || params[0].to.toLowerCase() !== escrowContract.toLowerCase() ||
							!params[0].data.endsWith(channelId.slice(2))) throw new Error('Unexpected channel read')
						return encodeAbiParameters([{ type: 'uint96' }, { type: 'uint96' }, { type: 'uint32' }], [settled, balance, change === 'closing' ? 1 : 0])
					},
				}, { retryCount: 0 }),
			})
			// A new buyer cannot reuse a cached channel from another attempt.
			const buyer = tempo.session({
				account: { ...payer, sign(args) { signs++; return payer.sign(args) },
					signTypedData(args) { signs++; return payer.signTypedData(args) } },
				origin: 'https://example.com', allowedChainIds: [chainId], getClient: () => client,
			})
			const challenge = {
				id: 'test', realm: 'example.com', method: 'tempo', intent: 'session',
				request: { amount: '1', currency: descriptor.token, recipient: descriptor.payee, unitType: 'item',
					methodDetails: { chainId, escrowContract, sessionSnapshot: snapshot } },
			} as const
			let header: string | undefined
			if (action === 'negotiate') {
				const client = Client.create({ methods: [buyer], polyfill: false })
				const offer = (version: string) => Challenge.serialize({
					...challenge, id: version, request: { ...challenge.request,
						methodDetails: { ...challenge.request.methodDetails, sessionProtocol: version } },
				})
				const response = (...versions: string[]) => new Response(null, {
					status: 402, headers: { 'WWW-Authenticate': versions.map(offer).join(', ') },
				})
				try {
					await client.createCredential(response('v1', 'v3'))
					throw new Error('Selected an unsupported protocol')
				} catch (error) {
					if (!(error instanceof Error) || !error.message.includes('No method found') || reads || signs) throw error
				}
				header = await client.createCredential(response('v1', 'v3', 'v2'))
				if (Credential.deserialize(header).challenge.id !== 'v2') throw new Error('Wrong session protocol')
			} else try {
				header = await buyer.createCredential({ challenge, context: {} })
			} catch (error) {
				if (!change || !(error instanceof Error) || !error.message.includes(reason ?? 'channelId does not match descriptor') ||
					reads !== (reason ? 1 : 0) || signs !== 0) throw error
			}
			if (change && change !== 'exact') {
				if (header !== undefined) throw new Error('Recovered a mismatched channel')
				outcome = 'refused'
			} else {
				if (!header) throw new Error('Missing recovered credential')
				const payload = Credential.deserialize(header).payload as Record<string, unknown>
				checkWirePayload(payload, 'voucher', requiredCumulative)
				if (payload.channelId !== channelId ||
					payload.cumulativeAmount !== requiredCumulative || reads !== 1 || signs !== 1 ||
					typeof payload.signature !== 'string' || !Voucher.verifyVoucher(escrowContract, chainId, {
						channelId, cumulativeAmount: BigInt(requiredCumulative), signature: payload.signature as Hex,
					}, payer.address))
					throw new Error('Invalid recovered voucher')
				outcome = 'recovered:' + requiredCumulative
			}
		} else if (action === 'cancelStream') {
			let delivered = 0
			const reader = Sse.serve({
				store, channelId, challengeId: 'test', tickCost: BigInt(step.amount),
				signal: AbortSignal.timeout(10_000),
				async *generate(session) {
					for (const item of ['first', 'second']) {
						await session.charge()
						delivered++
						yield item
					}
				},
			}).getReader()
			let pending = ''
			const decoder = new TextDecoder()
			const nextEvent = async () => {
				for (;;) {
					const boundary = /\r?\n\r?\n/.exec(pending)
					if (boundary) {
						const event = Sse.parseEvent(pending.slice(0, boundary.index))
						pending = pending.slice(boundary.index + boundary[0].length)
						return event
					}
					const { done, value } = await reader.read()
					if (done) throw new Error('Stream ended before cancellation')
					pending += decoder.decode(value, { stream: true })
				}
			}
			try {
				const first = await nextEvent()
				if (first?.type !== 'message' || first.data !== 'first') throw new Error('Expected first message')
				const need = await nextEvent()
				if (need?.type !== 'payment-need-voucher' || need.data.channelId !== channelId ||
					need.data.acceptedCumulative !== step.amount || need.data.requiredCumulative !== String(BigInt(step.amount) * 2n))
					throw new Error('Expected voucher request')
			} finally {
				await reader.cancel()
			}
			outcome = 'cancelled:' + delivered
		} else if (action === 'stream') {
			if (!readCommitted) throw new Error('Missing independent channel reader')
			async function checkCommit(amount: bigint, spent: bigint, units: number) {
				const saved = await readCommitted!(channelId)
				const proof = saved?.highestVoucher
				if (!proof || proof.channelId !== channelId || BigInt(proof.cumulativeAmount) !== amount ||
					saved.highestVoucherAmount !== amount || saved.spent !== spent || saved.units !== units ||
					saved.channelId !== channelId || saved.deposit !== deposit ||
					saved.settledOnChain !== 0n || saved.closeRequestedAt !== 0n)
					throw new Error('Unexpected persisted stream state')
				const digest = hashTypedData({
					domain: Voucher.getVoucherDomain(escrowContract, chainId), types: Voucher.voucherTypes,
					primaryType: 'Voucher', message: { channelId, cumulativeAmount: amount },
				})
				if (await recoverAddress({ hash: digest, signature: proof.signature }) !== signer.address)
					throw new Error('Unexpected persisted voucher signer')
			}
			const cost = BigInt(step.amount)
			const events: string[] = []
			let waits = 0
			const stream = Sse.serve({
				channelId, challengeId: 'test', tickCost: cost,
				signal: AbortSignal.timeout(10_000), pollIntervalMs: 15_000,
				store: {
					...store,
					// Wake the SDK once with an equal voucher, then with a real advance.
					async waitForUpdate() {
						const current = await store.getChannel(channelId)
						if (current?.spent !== cost || current.units !== 1 || ++waits > 2)
							throw new Error('Unexpected paused accounting')
						await submit(waits === 1 ? cost : cost * 2n, 'voucher')
						await checkCommit(cost * BigInt(waits), cost, 1)
					},
				},
				async *generate(session) {
					for (const item of ['first', 'second']) {
						const count = item === 'first' ? 1 : 2
						if (count === 1) await checkCommit(cost, 0n, 0)
						await session.charge()
						await checkCommit(cost * BigInt(count), cost * BigInt(count), count)
						const state = await store.getChannel(channelId)
						if (state?.spent !== cost * BigInt(count) || state.units !== count ||
							state.highestVoucherAmount !== state.spent || (count === 2 && waits !== 2))
							throw new Error('Uncommitted stream delivery')
						yield item
					}
				},
			})
			const body = await new Response(stream).text()
			for (const block of body.trimEnd().split(/\r?\n\r?\n/)) {
				const event = Sse.parseEvent(block)
				if (!event || events.length >= 4) throw new Error('Unexpected stream event')
				if (event.type === 'message') events.push(event.data)
				else if (event.type === 'payment-need-voucher') {
					const data = event.data
					if (data.channelId !== channelId || data.deposit !== input.deposit)
						throw new Error('Invalid voucher request')
					events.push('need:' + data.acceptedCumulative + ':' + data.requiredCumulative)
				} else {
					const data = event.data
					if (data.channelId !== channelId || data.challengeId !== 'test' || data.status !== 'success' ||
						data.acceptedCumulative !== data.spent || data.method !== 'tempo' || data.intent !== 'session')
						throw new Error('Invalid final Receipt')
					events.push('receipt:' + data.spent + ':' + data.units)
				}
			}
			outcome = events.join(';')
		} else if (action === 'extensions') {
			const channel = await store.getChannel(channelId)
			if (!channel?.highestVoucher) throw new Error('Expected a signed voucher')
			const extension = { futureField: { amount: '999', action: 'close' } }
			const request = Methods.session.schema.request.parse({
				amount: '1', unitType: 'item', currency: descriptor.token, decimals: 0, ...extension,
			})
			if (request.amount !== '1' || request.unitType !== 'item' || request.currency !== descriptor.token)
				throw new Error('Changed session request')
			const payload = {
				action: 'voucher', channelId, cumulativeAmount: String(channel.highestVoucherAmount),
				signature: channel.highestVoucher.signature, descriptor, ...extension,
			}
			const codec = Methods.session.schema.credential.payload
			const parsed = codec.parse(payload)
			if (parsed.action !== 'voucher' || parsed.channelId !== channelId ||
				parsed.cumulativeAmount !== payload.cumulativeAmount || parsed.signature !== payload.signature)
				throw new Error('Changed voucher')
			if (codec.safeParse({ ...payload, action: 'futureAction' }).success)
				throw new Error('Accepted an unknown action')
			const receipt = Session.Precompile.Protocol.createSessionReceipt({
				challengeId: 'test', channelId, acceptedCumulative: channel.highestVoucherAmount,
				spent: channel.spent, units: channel.units,
			})
			const encoded = Buffer.from(JSON.stringify({ ...receipt, ...extension })).toString('base64url')
			const decoded = Session.Precompile.Protocol.deserializeSessionReceipt(encoded)
			if (decoded.channelId !== channelId || decoded.challengeId !== 'test' || decoded.spent !== String(channel.spent) ||
				decoded.acceptedCumulative !== payload.cumulativeAmount || decoded.units !== channel.units)
				throw new Error('Changed session Receipt')
			outcome = 'extensionsIgnored;unknownActionRejected'
		} else if (action === 'quoteClose') {
			const channel = await store.getChannel(channelId)
			if (!channel) throw new Error('Missing session channel')
			try {
				const capture = ChannelStore.resolveCloseCaptureAmount({
					spent: channel.spent, cumulativeAmount: BigInt(step.amount),
					onChainSettled: BigInt(step.settled), onChainDeposit: BigInt(step.deposit),
				})
				outcome = 'capture:' + capture
			} catch (error) {
				if (!(error instanceof Error)) throw error
				outcome = error.constructor.name
			}
		} else if (action === 'load') {
			const { change } = step
			const candidate = { ...descriptor }
			if (change === 'salt' || change === 'expiringNonceHash')
				Object.assign(candidate, { [change]: `0x${'33'.repeat(32)}` })
			else if (change && change !== 'chainId' && change !== 'escrow')
				Object.assign(candidate, { [change]: change === 'operator' || change === 'authorizedSigner' ? payer.address : zeroAddress })
			try {
				await ChannelStore.loadPrecompileChannel({
					store, channelId, descriptor: candidate, validateDescriptor: true,
					chainId: change === 'chainId' ? 4217 : chainId,
					escrow: change === 'escrow' ? other.address : escrowContract,
				})
				outcome = 'loaded'
			} catch (error) {
				if (!(error instanceof Error)) throw error
				outcome = error.constructor.name
			}
		} else if (action === 'needVoucher') {
			const { initialState, reduce } = Session.Client.Machine
			const current = await store.getChannel(channelId)
			if (!current) throw new Error('Missing session channel')
			const challengeId = 'test'
			const acceptedCumulative = String(current.highestVoucherAmount)
			const opening = reduce(initialState, { type: 'challenge', challengeId })
			const active = reduce(opening.state, {
				type: 'opened', descriptor, deposit: input.deposit,
				receipt: {
					method: 'tempo', intent: 'session', status: 'success', timestamp: '2026-01-01T00:00:00Z',
					challengeId, channelId, reference: channelId, acceptedCumulative,
					spent: String(current.spent), units: current.units,
				},
			})
			const next = reduce(active.state, {
				type: 'needVoucher', descriptor,
				event: { channelId, acceptedCumulative, requiredCumulative: step.amount, deposit: input.deposit },
			})
			const [effect] = next.effects
			if (next.effects.length !== 1 || !effect) throw new Error('Expected one recovery action')
			if (effect.type === 'topUp' && effect.channelId === channelId && next.state.status === 'toppingUp')
				outcome = 'topUp:' + effect.amount
			else if (effect.type === 'voucher' && next.state.status === 'voucherNeeded' &&
				next.state.requiredCumulative === step.amount && next.state.channelId === channelId)
				outcome = 'voucher'
			else throw new Error('Unexpected voucher recovery action')
		} else if (action === 'voucherDuringCharge' || action === 'chargeDuringVoucher') {
			let accepted: string | undefined
			let charged = false
			const voucher = async () => {
				const receipt = await submit(BigInt(step.cumulativeAmount), 'voucher')
				accepted = String(receipt.acceptedCumulative)
			}
			const debit = async () => {
				// Race the same channel under two spellings, not two different balances.
				const upper: Hex = `0x${channelId.slice(2).toUpperCase()}`
				const result = await ChannelStore.deductFromChannel(store, upper, BigInt(step.amount))
				charged = result.ok && !result.replayed
			}
			interleave = action === 'voucherDuringCharge' ? voucher : debit
			if (action === 'voucherDuringCharge') await debit()
			else await voucher()
			if (!accepted || !charged) throw new Error('Incomplete session interleaving')
			outcome = 'accepted:' + accepted + ';charged:1'
		} else if (action === 'credit' || action === 'raceCredit') {
			const credit = (id: Hex) => ChannelStore.creditChannel(store, id, BigInt(step.amount), {
				idempotencyKey: step.key, units: 1,
			})
			try {
				const upper: Hex = `0x${channelId.slice(2).toUpperCase()}`
				const attempts = action === 'raceCredit' ? await Promise.all([credit(channelId), credit(upper)]) : [await credit(channelId)]
				outcome = attempts.map((result) => {
					if (result.status === 'unknown') throw new Error('Indeterminate credit')
					return result.status + (result.replayed ? ':replayed' : '')
				}).sort().join(';')
			} catch (error) {
				if (!(error instanceof ChannelStore.IdempotencyKeyConflictError)) throw error
				outcome = 'conflict'
			}
		} else if (action === 'charge' || action === 'race' || action === 'failCharge' || action === 'loseChargeAck') {
			const deduct = () => ChannelStore.deductFromChannel(store, channelId, BigInt(step.amount),
				step.key ? { idempotencyKey: step.key } : undefined)
			try {
				const attempts = action === 'race' ? await Promise.all([deduct(), deduct()]) : [await deduct()]
				const charged = attempts.filter((result) => result.ok && !result.replayed).length
				const replayed = attempts.filter((result) => result.ok && result.replayed).length
				outcome = 'charged:' + charged + (step.key ? ';replayed:' + replayed : '')
			} catch (error) {
				if (error === lostAck) {
					store = connect()
					outcome = 'ackLost'
				} else if (error instanceof ChannelStore.IdempotencyKeyConflictError) outcome = 'conflict'
				else if (error === failure) outcome = 'writeFailed'
				else throw error
			}
		} else {
			try {
				const receipt = await submit(BigInt(step.amount), action)
				outcome = 'accepted:' + receipt.acceptedCumulative
			} catch (error) {
				if (!(error instanceof Error)) throw error
				outcome = error === failure ? 'writeFailed' : error.constructor.name
			}
		}
		const state = await store.getChannel(channelId)
		if (!state) throw new Error('Missing session channel')
		results.push({ outcome, highest: String(state.highestVoucherAmount), spent: String(state.spent), units: state.units })
	}
	return { results }
}

async function devClient(rpcUrl: string, reads?: Set<string>) {
	const url = new URL(rpcUrl)
	if (url.protocol !== 'http:' || !['localhost', '127.0.0.1', '[::1]'].includes(url.hostname))
		throw new Error('Expected loopback RPC')
	const chainId = 1337
	const client = createClient({
		chain: { ...tempoChain, id: chainId },
		transport: http(rpcUrl, {
			retryCount: 0, fetchOptions: { redirect: 'error' },
			onFetchRequest: reads && (async request => {
				const { method, params } = await request.clone().json()
				if (method === 'eth_sendRawTransaction' || method === 'eth_sendRawTransactionSync') {
					// Do not count preflight reads as post-broadcast verification.
					reads.clear()
					reads.add('broadcast')
				}
				if (method === 'eth_call' && params[0].to?.toLowerCase() === Session.Precompile.Constants.tip20ChannelEscrow.toLowerCase())
					reads.add(params[0].data.toLowerCase())
			}),
		}),
	})
	if (await client.request({ method: 'eth_chainId' }) !== '0x539') throw new Error('Expected dev chain')
	return client
}

/** Inspect a signed open and optionally verify it against a local server. */
export async function sessionOpen(input: { rpcUrl: string; operator?: Hex; feePayer?: boolean; verify?: boolean; omitOpenEvent?: boolean; readback?: 'empty' | 'closing' | 'settled' | 'insufficient' }, key: Hex) {
	const client = await devClient(input.rpcUrl)
	const chainId = client.chain.id
	const account = privateKeyToAccount(key)
	const buyer = tempo.session({ account, allowedChainIds: [chainId], getClient: () => client, autoSwap: false })
	const escrow = Session.Precompile.Constants.tip20ChannelEscrow
	if (input.omitOpenEvent || input.readback) {
		// Only the server sees the altered RPC result. The buyer and control reads use the real node.
		const opened = toEventSelector('ChannelOpened(bytes32,address,address,address,address,address,bytes32,bytes32,uint96)')
		const selector = toFunctionSelector('getChannel((address,address,address,address,bytes32,address,bytes32))')
		// Leave less than one item without exceeding the opening voucher.
		const deposit = input.readback === 'insufficient' ? 19n : 100n
		const memory = Store.memory()
		let altered = false
		let channelId: Hex
		const serverClient = createClient({ chain: client.chain, transport: custom({
			async request(args: EIP1193Parameters<PublicRpcSchema>) {
				if (input.readback && args.method === 'eth_call' && args.params[0].to?.toLowerCase() === escrow.toLowerCase() &&
					args.params[0].data?.startsWith(selector)) {
					const raw = await client.request(args)
					// getChannel returns seven descriptor words, then settled, deposit and closeRequestedAt.
					const descriptor = args.params[0].data.slice(10)
					const state = (settled: bigint, deposit: bigint, closing: number) =>
						encodeAbiParameters([{ type: 'uint96' }, { type: 'uint96' }, { type: 'uint32' }], [settled, deposit, closing]).slice(2)
					if (descriptor.length !== 7 * 64 || raw !== '0x' + descriptor + state(0n, deposit, 0))
						throw new Error('Unexpected open readback')
					altered = true
					const changes = {
						empty: state(0n, 0n, 0), closing: state(0n, 100n, 1),
						settled: state(11n, 100n, 0), insufficient: state(10n, deposit, 0),
					}
					return '0x' + descriptor + changes[input.readback]
				}
				if (!input.omitOpenEvent || args.method !== 'eth_getTransactionReceipt') return client.request(args)
				const receipt = await client.request(args)
				if (!receipt || receipt.status !== '0x1') return receipt
				const logs = receipt.logs.filter(log => {
					if (log.address.toLowerCase() !== escrow.toLowerCase() || log.topics[0] !== opened) return true
					altered = log.topics[1] === channelId
					return false
				})
				return { ...receipt, logs }
			},
		}) })
		const payee = privateKeyToAccount(generatePrivateKey())
		const method = serverTempo.session({
			account: payee, recipient: payee.address, chainId, currencies: ['0x20c0000000000000000000000000000000000000'],
			getClient: () => serverClient, store: memory,
		})
		const server = Mppx.create({ methods: [method], realm: 'example.com', secretKey: crypto.randomUUID() })
		const route = server.tempo.session({ amount: '0.00001', unitType: 'item', suggestedDeposit: formatUnits(deposit, 6) })
		const url = 'https://example.com/paid'
		const offer = await route(new Request(url))
		if (offer.status !== 402) throw new Error('Expected open challenge')
		const challenge = Challenge.fromResponse(offer.challenge, { methods: [method[0]] })
		const authorization = await buyer.createCredential({ challenge, context: {} })
		const payload = Credential.deserialize<{ channelId: Hex; cumulativeAmount: string }>(authorization).payload
		if (payload.cumulativeAmount !== '10') throw new Error('Unexpected opening voucher amount')
		channelId = payload.channelId
		const result = await route(new Request(url, { headers: { authorization } }))
		if (!altered || result.status !== 402 || await ChannelStore.fromStore(memory).getChannel(channelId))
			throw new Error('Expected refusal without channel initialization')
		const state = await Session.Precompile.Chain.getChannelState(client, channelId)
		return { deposit: String(state.deposit), problem: await checkSessionProblem(result.challenge) }
	}
	const challenge = {
		id: 'test', method: 'tempo', intent: 'session', realm: 'example.com',
		request: {
			amount: '10', currency: '0x20c0000000000000000000000000000000000000',
			recipient: '0x2222222222222222222222222222222222222222', unitType: 'item', suggestedDeposit: '100',
			methodDetails: { chainId, sessionProtocol: 'v2', escrowContract: escrow,
				...(input.operator ? { operator: input.operator } : {}),
				...(input.feePayer !== undefined ? { feePayer: input.feePayer } : {}) },
		},
	} as const
	if (input.verify && input.feePayer) throw new Error('Expected a self-paid open')
	const verified = input.verify ? await fundedSession(input.rpcUrl, key, 'binding', input.operator) : undefined
	const payload = verified?.open ?? Methods.session.schema.credential.payload.parse(Credential.deserialize(await buyer.createCredential({ challenge, context: {} })).payload)
	if (payload.action !== 'open' || !payload.descriptor || !payload.transaction.startsWith(input.feePayer ? '0x78' : '0x76')) throw new Error('Expected client open')
	const fields = fromRlp(`0x${payload.transaction.slice(4)}`)
	if (!Array.isArray(fields)) throw new Error('Expected transaction fields')
	if (input.feePayer) {
		// The sponsor envelope carries the sender address. Reconstruct the sender signing domain.
		const signature = fields.pop()
		if (!isHex(signature) || signature.length !== 132 || fields[11] !== account.address.toLowerCase())
			throw new Error('Expected sponsored open')
		fields[10] = '0x'
		fields[11] = '0x00'
		const hash = keccak256(`0x76${toRlp(fields).slice(2)}`)
		if ((await recoverAddress({ hash, signature })).toLowerCase() !== account.address.toLowerCase())
			throw new Error('Unexpected session sender')
	}
	const calls = fields[4]
	const feeToken = fields[10]
	if (typeof feeToken !== 'string' || feeToken.length !== (input.feePayer ? 2 : 42)) throw new Error('Expected a fee token')
	if (!Array.isArray(calls) || calls.length !== 1 || !Array.isArray(calls[0]) ||
		fields[0] !== '0x0539' || (!input.feePayer && fields[11] !== '0x')) throw new Error('Unexpected transaction')
	const [to, value, data] = calls[0]
	// open(address,address,address,uint96,bytes32,address): operator is the second ABI word.
	if (to !== escrow.toLowerCase() || value !== '0x' || typeof data !== 'string' ||
		data.length !== 394 || !data.startsWith('0xedc53b00')) throw new Error('Expected channel open')
	const channelId = Session.Precompile.Channel.computeId({ ...payload.descriptor, chainId, escrow })
	return {
		operator: payload.descriptor.operator.toLowerCase(), callOperator: '0x' + data.slice(98, 138),
		feeToken, channelBound: payload.channelId === channelId,
		...(verified ? { refusedFields: verified.refusedFields } : {}),
	}
}

// Check the actual wire fields before schema parsing can supply defaults.
function checkWirePayload(payload: Record<string, unknown>, action: 'open' | 'topUp' | 'voucher' | 'close', amount: string) {
	const bytes = (value: unknown, ...sizes: number[]) =>
		typeof value === 'string' && /^0x(?:[0-9a-fA-F]{2})+$/.test(value) &&
		(!sizes.length || sizes.includes((value.length - 2) / 2))
	if (payload.action !== action || !bytes(payload.channelId, 32) ||
		!payload.descriptor || typeof payload.descriptor !== 'object' || Array.isArray(payload.descriptor))
		throw new Error('Invalid v2 session identity')
	const descriptor = payload.descriptor as Record<string, unknown>
	for (const field of ['payer', 'payee', 'token', 'operator', 'authorizedSigner'])
		if (!bytes(descriptor[field], 20)) throw new Error('Invalid descriptor address')
	if (!bytes(descriptor.salt, 32) || !bytes(descriptor.expiringNonceHash, 32))
		throw new Error('Invalid descriptor hash')
	if ((action === 'open' || action === 'topUp') && (payload.type !== 'transaction' || !bytes(payload.transaction)))
		throw new Error('Invalid session transaction')
	if (action === 'topUp' ? payload.additionalDeposit !== amount :
		payload.cumulativeAmount !== amount || !bytes(payload.signature, 64, 65))
		throw new Error('Unexpected session amount or invalid signature')
}

function alteredChannels(payload: Record<string, unknown>) {
	const withoutDescriptor = { ...payload }
	delete withoutDescriptor.descriptor
	const wrongAddress = privateKeyToAccount(generatePrivateKey()).address
	const wrongHash = '0x' + 'ab'.repeat(32)
	return [
		withoutDescriptor,
		{ ...payload, channelId: wrongHash },
		...(payload.action === 'open' ? [{ ...payload, authorizedSigner: wrongAddress }] : []),
		...['payer', 'payee', 'token', 'operator', 'authorizedSigner', 'salt', 'expiringNonceHash'].map(field => ({
			...payload,
			descriptor: { ...(payload.descriptor as Record<string, unknown>), [field]: field === 'salt' || field === 'expiringNonceHash' ? wrongHash : wrongAddress },
		})),
	]
}

async function fundedSession(rpcUrl: string, key: Hex, mode: 'standard' | 'checkOpen' | 'sponsor' | 'binding' = 'standard', operator?: Hex, reads?: Set<string>) {
	const client = await devClient(rpcUrl)
	const sponsor = mode === 'sponsor'
	const account = privateKeyToAccount(sponsor ? generatePrivateKey() : key)
	const recipient = privateKeyToAccount(generatePrivateKey())
	const token = '0x20c0000000000000000000000000000000000000'
	const budget = 10_000_000n
	if (sponsor) {
		// Use isolated accounts so other node cases cannot affect the measured balances.
		for (const to of [account.address, recipient.address])
			await Actions.token.transferSync(client, { account: privateKeyToAccount(key), token, to, amount: budget, feeToken: token })
	}
	const balance = async (owner: Hex) => (await Actions.token.getBalance(client, { account: owner, token })).amount
	if (sponsor && (await balance(account.address) !== budget || await balance(recipient.address) !== budget))
		throw new Error('Expected isolated funded accounts')
	// A rejected transaction must never reach the fee signer, even if it
	// would later revert or never be broadcast. Count calls, not signatures.
	let signatures = 0
	const feeSigner = {
		...recipient,
		sign: async (input: { hash: Hex }) => {
			signatures++
			return recipient.sign(input)
		},
	}
	const getClient = () => client
	const memory = Store.memory()
	const serverClient = reads ? await devClient(rpcUrl, reads) : client
	const method = serverTempo.session({
		account: recipient, recipient: recipient.address, chainId: client.chain.id,
		...(sponsor ? { feePayer: feeSigner } : {}), ...(operator ? { operator } : {}), currencies: [token], getClient: () => serverClient, store: memory,
	})
	const server = Mppx.create({ methods: [method], realm: 'example.com', secretKey: crypto.randomUUID() })
	const route = server.tempo.session({ amount: '0.00001', unitType: 'item', suggestedDeposit: '0.0001' })
	const buyer = tempo.session({ account, getClient, allowedChainIds: [client.chain.id], autoSwap: false })
	const request = (authorization?: string) => new Request('https://example.com/paid', {
		headers: authorization ? { authorization } : {},
	})
	async function challenge(service = route) {
		const result = await service(request())
		if (result.status !== 402) throw new Error('Expected a session challenge')
		return Challenge.fromResponse(result.challenge, { methods: [method[0]] })
	}
	const first = await challenge()
	const header = await buyer.createCredential({ challenge: first, context: {} })
	const decoded = Credential.deserialize<Record<string, unknown>>(header)
	if (!isDeepStrictEqual(decoded.challenge, first)) throw new Error('Expected the opening Challenge echo')
	const open = Methods.session.schema.credential.payload.parse(decoded.payload)
	if (open.action !== 'open' || !open.descriptor) throw new Error('Expected an open descriptor')
	checkWirePayload(decoded.payload, 'open', '10')
	const refusedFields: string[] = []
	if (mode === 'binding') {
		const { Channel, Chain, Constants, Protocol, Voucher } = Session.Precompile
		const chainId = client.chain.id
		const escrow = Constants.tip20ChannelEscrow
		if ((first.request.methodDetails?.operator ?? zeroAddress) !== (operator ?? zeroAddress) ||
			open.descriptor.operator !== (operator ?? zeroAddress)) throw new Error('Unexpected operator')
		const wrongSigner = await Voucher.signVoucher(client, recipient, {
			channelId: open.channelId as Hex, cumulativeAmount: Protocol.uint96(10n),
		}, escrow, chainId)
		const wrongChannel = await Voucher.signVoucher(client, account, {
			channelId: ('0x' + 'ab'.repeat(32)) as Hex, cumulativeAmount: Protocol.uint96(10n),
		}, escrow, chainId)
		for (const signature of [wrongSigner, wrongChannel, highSTwin(open.signature as Hex)]) {
			const refusal = await route(request(Credential.serialize({ ...decoded, payload: { ...decoded.payload, signature } })))
			if (refusal.status !== 402 || await checkSessionProblem(refusal.challenge) !== 'https://paymentauth.org/problems/session/invalid-signature')
				throw new Error('Expected initial voucher refusal')
			if ((await Chain.getChannelState(client, open.channelId as Hex)).deposit !== 0n)
				throw new Error('Invalid initial voucher funded a channel')
		}
		// Recompute the identifier and sign each changed descriptor. A stale
		// identifier or voucher signature must not explain the refusal.
		const other = privateKeyToAccount(generatePrivateKey()).address
		for (const change of [
			{ payee: other }, { token: '0x20c0000000000000000000000000000000000001' as Hex },
			{ operator: operator ? zeroAddress : other }, { expiringNonceHash: ('0x' + 'ab'.repeat(32)) as Hex },
		]) {
			const descriptor = { ...open.descriptor, ...change }
			const channelId = Channel.computeId({ ...descriptor, chainId, escrow })
			if (channelId === open.channelId) throw new Error('Expected a distinct channel')
			const signature = await Voucher.signVoucher(client, account, {
				channelId, cumulativeAmount: Protocol.uint96(BigInt(open.cumulativeAmount)),
			}, escrow, chainId)
			const payload = { ...decoded.payload, descriptor, channelId, signature }
			const refusal = await route(request(Credential.serialize({ ...decoded, payload })))
			if (refusal.status !== 402 || await checkSessionProblem(refusal.challenge) !== 'https://paymentauth.org/problems/verification-failed')
				throw new Error('Expected descriptor verification failure')
			if ((await Chain.getChannelState(client, channelId)).deposit !== 0n ||
				(await Chain.getChannelState(client, open.channelId as Hex)).deposit !== 0n)
				throw new Error('Refused open funded a channel')
			refusedFields.push(Object.keys(change)[0]!)
		}
	}
	if (mode === 'checkOpen' || sponsor) {
		await checkAmountOverflow(decoded, header => route(request(header)))
		const candidates = alteredChannels(decoded.payload)
		if (sponsor) {
			// Keep the server-issued terms and descriptor, but swap in an
			// independently signed open for a different recipient.
			const other = await buyer.createCredential({
				challenge: { ...first, request: { ...first.request, recipient: privateKeyToAccount(generatePrivateKey()).address } },
				context: {},
			})
			const alternate = Credential.deserialize<Record<string, unknown>>(other).payload
			if (!isHex(alternate.transaction) || alternate.transaction === open.transaction)
				throw new Error('Expected a different signed open')
			candidates.push({ ...decoded.payload, transaction: alternate.transaction })
		}
		for (const payload of candidates) {
			const refused = await route(request(Credential.serialize({ ...decoded, payload })))
			if (refused.status !== 402) throw new Error('Expected session refusal')
			const problem = await checkSessionProblem(refused.challenge)
			if ('transaction' in payload && payload.transaction !== decoded.payload.transaction && problem !== 'https://paymentauth.org/problems/verification-failed')
				throw new Error('Expected calldata verification failure')
			const state = await Session.Precompile.Chain.getChannelState(client, open.channelId as Hex)
			if (state.deposit !== 0n) throw new Error('Refused open funded the channel')
		}
	}
	if (sponsor && signatures !== 0) throw new Error('Refused open reached the fee signer')
	const result = await route(request(header))
	if (sponsor && signatures === 0) throw new Error('Expected a sponsored open signature')
	if (result.status !== 200)
		throw new Error('Expected a successful open')
	const response = await result.withReceipt(new Response('paid content'))
	const receipt = Session.Precompile.Protocol.deserializeSessionReceipt(response.headers.get('Payment-Receipt') ?? '')
	if (response.status !== 200 || await response.text() !== 'paid content' ||
		receipt.status !== 'success' || receipt.challengeId !== first.id ||
		receipt.channelId !== open.channelId || receipt.reference !== open.channelId ||
		receipt.spent !== '10' || receipt.acceptedCumulative !== '10' || receipt.units !== 1)
		throw new Error('Unexpected paid open response')
	if (mode === 'binding') {
		const mined = await client.request({ method: 'eth_getTransactionReceipt', params: [keccak256(open.transaction as Hex)] })
		if (mined?.status !== '0x1' || mined.from.toLowerCase() !== account.address.toLowerCase())
			throw new Error('Expected the original self-paid transaction')
		const saved = await ChannelStore.fromStore(memory).getChannel(open.channelId as Hex)
		if (!saved || saved.deposit !== 100n || saved.highestVoucherAmount !== 10n || saved.spent !== 10n ||
			saved.highestVoucher?.signature !== open.signature || saved.finalized || saved.closeRequestedAt !== 0n)
			throw new Error('Expected initialized channel and opening voucher')
	}
	if (mode === 'checkOpen') {
		const resume = server.tempo.session({ amount: '0.000007', unitType: 'item', channelId: open.channelId as Hex })
		const result = await resume(request())
		if (result.status !== 402 || result.challenge.headers.has('Payment-Receipt')) throw new Error('Expected recovery challenge')
		const next = Challenge.fromResponse(result.challenge)
		const details = next.request.methodDetails as Record<string, unknown>
		const snapshot = details.sessionSnapshot as Record<string, unknown>
		const descriptor = snapshot.descriptor as Record<string, unknown>
		const matches = Object.entries(open.descriptor).every(([key, value]) => {
			const actual = descriptor[key]
			return typeof actual === 'string' && actual.toLowerCase() === value.toLowerCase()
		})
		if (next.request.amount !== '7' || next.request.currency !== first.request.currency ||
			next.request.recipient !== recipient.address || details.chainId !== client.chain.id ||
			details.escrowContract !== Session.Precompile.Constants.tip20ChannelEscrow ||
			snapshot.chainId !== client.chain.id || snapshot.escrow !== details.escrowContract ||
			snapshot.channelId !== open.channelId || !matches ||
			snapshot.spent !== '10' || snapshot.acceptedCumulative !== '10' || snapshot.settled !== '0' ||
			snapshot.deposit !== '100' || snapshot.requiredCumulative !== '17')
			throw new Error('Unexpected recovery terms or snapshot')
		const offer = await challenge()
		const channelId = open.channelId as Hex
		const chain = await Session.Precompile.Chain.getChannel(client, open.descriptor)
		const signer = chain.descriptor.authorizedSigner === zeroAddress ? chain.descriptor.payer : chain.descriptor.authorizedSigner
		if (chain.state.deposit !== 100n || signer.toLowerCase() !== account.address.toLowerCase())
			throw new Error('Unexpected on-chain voucher signer')
		const voucher = async (amount: string, challenge = offer) => {
			const header = await buyer.createCredential({
				challenge,
				context: { action: 'voucher', channelId, descriptor: open.descriptor, cumulativeAmountRaw: amount },
			})
			const credential = Credential.deserialize<Record<string, unknown>>(header)
			checkWirePayload(credential.payload, 'voucher', amount)
			return credential
		}
		const good = await voucher('50')
		await checkAmountOverflow(good, header => route(request(header)))
		// Keep the descriptor and amount fixed. The payee cannot sign for the payer.
		const { Voucher, Protocol, Constants } = Session.Precompile
		const signature = await Voucher.signVoucher(client, recipient,
			{ channelId, cumulativeAmount: Protocol.uint96(50n) }, Constants.tip20ChannelEscrow, client.chain.id)
		const wrong = await route(request(Credential.serialize({ ...good, payload: { ...good.payload, signature } })))
		if (wrong.status !== 402) throw new Error('Expected wrong signer rejection')
		await checkSessionProblem(wrong.challenge)
		const paid = await route(request(Credential.serialize(good)))
		if (paid.status !== 200) throw new Error('Expected voucher acceptance')
		const reply = await paid.withReceipt(new Response('paid content'))
		const current = Protocol.deserializeSessionReceipt(reply.headers.get('Payment-Receipt') ?? '')
		if (reply.status !== 200 || current.status !== 'success' || current.channelId !== channelId ||
			current.challengeId !== offer.id || current.acceptedCumulative !== '50' ||
			current.spent !== '20' || current.units !== 2)
			throw new Error('Unexpected voucher receipt')
		// 49 still covers another item. Reject it because it is below 50.
		const stale = await route(request(Credential.serialize(await voucher('49', await challenge()))))
		if (stale.status !== 402) throw new Error('Expected stale voucher rejection')
		await checkSessionProblem(stale.challenge)
	}
	return { server, channels: ChannelStore.fromStore(memory), signatureCount: () => signatures, decoded, refusedFields, balance, budget, client, account, recipient, buyer, route, request, challenge, first, open: { ...open, descriptor: open.descriptor } }
}

// Exercise the real session manager and server in process. Only the loopback node sees transactions.
async function streamTopUp(rpcUrl: string, key: Hex, check?: 'interrupt' | 'account') {
	const store = Store.memory()
	const channels = ChannelStore.fromStore(store)
	const client = await devClient(rpcUrl)
	const account = privateKeyToAccount(key)
	const payee = privateKeyToAccount(generatePrivateKey())
	const method = serverTempo.session({
		account: payee, recipient: payee.address, chainId: client.chain.id,
		currencies: ['0x20c0000000000000000000000000000000000000'], getClient: () => client, store, sse: true,
	})
	const server = Mppx.create({ methods: [method], realm: 'example.com', secretKey: crypto.randomUUID() })
	const route = server.tempo.session({ amount: '0.00001', unitType: 'item', suggestedDeposit: '0.00002' })
	const events: string[] = []
	const buyer = Session.Client.sessionManager({
		account, client, autoSwap: false, allowedChainIds: [client.chain.id], maxDeposit: '0.00003',
		async fetch(input, init) {
			const request = new Request(input, init)
			const header = request.headers.get('Authorization')
			if (!header) {
				const probe = await route(request)
				if (probe.status !== 402) throw new Error('Expected a session challenge')
				return probe.challenge
			}
			const credential = Credential.deserialize(header)
			const payload = Methods.session.schema.credential.payload.parse(credential.payload)
			const checkHeader = (response: Response, phase: string) => {
				const receipt = Session.Precompile.Protocol.deserializeSessionReceipt(response.headers.get('Payment-Receipt') ?? '')
				if (receipt.status !== 'success' || receipt.channelId !== payload.channelId ||
					receipt.challengeId !== credential.challenge.id) throw new Error('Unbound session Receipt')
				events.push([phase, receipt.acceptedCumulative, receipt.spent, receipt.units].join(':'))
			}
			const amount = payload.action === 'topUp' ? payload.additionalDeposit : payload.cumulativeAmount
			if (payload.action === 'voucher') {
				// Confirm the deposit before the server sees the voucher.
				const state = await Session.Precompile.Chain.getChannelState(client, payload.channelId as Hex)
				events.push('deposit:' + state.deposit)
			}
			events.push(payload.action + ':' + amount)
			const result = await route(request)
			if (result.status !== 200) throw new Error('Unexpected stream refusal')
			if (payload.action !== 'open') {
				if (request.method !== 'POST') throw new Error('Expected a management POST')
				const response = await result.withReceipt(new Response())
				if (check) checkHeader(response, 'control')
				return response
			}
			const response = await result.withReceipt(async function* (stream) {
				let units = 0
				for (const item of ['first', 'second', 'third']) {
					await stream.charge()
					units++
					if (check) {
						const saved = await channels.getChannel(payload.channelId as Hex)
						const cost = BigInt(units) * 10n
						if (!saved || saved.spent !== cost || saved.units !== units ||
							saved.highestVoucher?.cumulativeAmount !== cost) throw new Error('Missing charge before delivery')
					}
					yield item
				}
			})
			if (check) checkHeader(response, 'initial')
			return response
		},
	})
	const items = await buyer.sse('https://example.com/paid', {
		signal: AbortSignal.timeout(20_000),
		onReceipt(receipt) {
			if (receipt.channelId !== buyer.channelId || receipt.status !== 'success')
				throw new Error('Unexpected final stream Receipt')
			events.push('receipt:' + receipt.acceptedCumulative + ':' + receipt.spent + ':' + receipt.units)
		},
	})
	for await (const item of items) {
		events.push(item)
		if (check === 'interrupt') break
	}
	return events
}

/** Exercise the management response and check the actual deposit after refusal and acceptance. */
export async function sessionTopUp({ rpcUrl, stream, feePayer, receiptCheck }: { rpcUrl: string; receiptCheck?: 'account' | 'interrupt'; stream?: boolean; feePayer?: boolean }, key: Hex) {
	if (stream && feePayer) throw new Error('Use one top-up mode')
	if (stream) return streamTopUp(rpcUrl, key, receiptCheck)
	const reads = new Set<string>()
	const { channels, signatureCount, client, account, recipient, balance, budget, buyer, route, request, challenge, first, open } =
		await fundedSession(rpcUrl, key, feePayer ? 'sponsor' : 'standard', undefined, reads)
	const checkBalance = async (deposit: bigint) => {
		const channel = await channels.getChannel(open.channelId as Hex)
		if (!channel || channel.finalized || channel.deposit !== deposit || channel.settledOnChain !== 0n || channel.spent !== 10n)
			throw new Error('Unexpected server balance for top-up')
	}
	await checkBalance(100n)
	const openingSignatures = signatureCount()
	const remaining = feePayer ? await balance(recipient.address) : 0n
	if (feePayer && (remaining <= 0n || remaining >= budget || budget - await balance(account.address) !== 100n ||
		!open.transaction.startsWith('0x78') || first.request.methodDetails?.feePayer !== true))
		throw new Error('Expected the server to pay the opening fee')
	const read = async () => String((await Session.Precompile.Chain.getChannelState(client, open.channelId as Hex)).deposit)
	const deposits = [await read()]
	const next = await challenge()
	const signTopUp = (additionalDepositRaw: string) => buyer.createCredential({
		challenge: next,
		context: { action: 'topUp', channelId: open.channelId as Hex, descriptor: open.descriptor, additionalDepositRaw },
	})
	const top = await signTopUp('17')
	const decoded = Credential.deserialize<Record<string, unknown>>(top)
	if (next.id === first.id || !isDeepStrictEqual(decoded.challenge, next))
		throw new Error('Expected a fresh top-up Challenge echo')
	checkWirePayload(decoded.payload, 'topUp', '17')
	if (decoded.payload.channelId !== open.channelId) throw new Error('Wrong top-up channel')
	await checkAmountOverflow(decoded, header => route(request(header)))
	// Vary the channel against a fixed transaction, then try a signed open instead of a top-up.
	const candidates = alteredChannels(decoded.payload)
	if (feePayer) {
		// Keep the correct selector and channel but sign a different deposit.
		const other = await signTopUp('18')
		const { payload } = Credential.deserialize<Record<string, unknown>>(other)
		checkWirePayload(payload, 'topUp', '18')
		if (payload.channelId !== open.channelId || payload.transaction === decoded.payload.transaction)
			throw new Error('Expected a different signed top-up on the same channel')
		candidates.push({ ...decoded.payload, transaction: open.transaction }, { ...decoded.payload, transaction: payload.transaction })
	}
	for (const payload of candidates) {
		const refused = await route(request(Credential.serialize({ ...decoded, payload })))
		if (refused.status !== 402) throw new Error('Expected session refusal')
		const problem = await checkSessionProblem(refused.challenge)
		if ('transaction' in payload && payload.transaction !== decoded.payload.transaction && problem !== 'https://paymentauth.org/problems/verification-failed')
			throw new Error('Expected calldata verification failure')
		if (await read() !== deposits[0]) throw new Error('Refused top-up changed the deposit')
	}
	const unknown = Credential.serialize({ ...decoded, challenge: { ...decoded.challenge, id: 'unknown' } })
	const refusal = await route(request(unknown))
	if (refusal.status !== 402) throw new Error('Expected session refusal')
	await checkSessionProblem(refusal.challenge)
	const replacement = Challenge.fromResponse(refusal.challenge)
	deposits.push(await read())
	if (feePayer && await balance(recipient.address) !== remaining)
		throw new Error('Refused top-up spent sponsor funds')
	if (feePayer && signatureCount() !== openingSignatures) throw new Error('Refused top-up reached the fee signer')
	await checkBalance(100n)
	reads.clear()
	const result = await route(request(top))
	if (feePayer && signatureCount() === openingSignatures) throw new Error('Expected a sponsored top-up signature')
	if (result.status !== 200) throw new Error('Expected top-up acceptance')
	const response = await result.withReceipt(new Response('protected content'))
	if (response.status !== 204 || await response.text() !== '') throw new Error('Expected an empty top-up response')
	const receipt = Session.Precompile.Protocol.deserializeSessionReceipt(response.headers.get('Payment-Receipt') ?? '')
	if (receipt.status !== 'success' || receipt.channelId !== open.channelId || receipt.challengeId !== next.id)
		throw new Error('Unexpected top-up receipt')
	const stateCall = toFunctionSelector('getChannelState(bytes32)') + open.channelId.slice(2).toLowerCase()
	if (!reads.has('broadcast') || !reads.has(stateCall))
		throw new Error('Expected server escrow readback after top-up')
	await checkBalance(117n)
	deposits.push(await read())
	if (feePayer) {
		const after = await balance(recipient.address)
		if (after >= remaining || budget - await balance(account.address) !== 117n ||
			next.request.methodDetails?.feePayer !== true || !isHex(decoded.payload.transaction) ||
			!decoded.payload.transaction.startsWith('0x78')) throw new Error('Expected the server to pay the top-up fee')
		return deposits
	}
	// Look up the exact bytes from each Credential, not a server-provided transaction ID.
	for (const raw of [open.transaction, decoded.payload.transaction]) {
		if (!isHex(raw) || !raw.startsWith('0x76')) throw new Error('Expected a self-paid transaction')
		const fields = fromRlp(`0x${raw.slice(4)}`)
		const hash = keccak256(raw)
		const mined = await client.request({ method: 'eth_getTransactionReceipt', params: [hash] })
		if (!Array.isArray(fields) || fields[10] !== first.request.currency || fields[11] !== '0x' ||
			mined?.status !== '0x1' || mined.transactionHash !== hash || mined.from.toLowerCase() !== account.address.toLowerCase() ||
			BigInt(mined.gasUsed) * BigInt(mined.effectiveGasPrice) <= 0n)
			throw new Error('Expected the client-paid transaction to execute unchanged')
	}
	// Inspect a new sponsored offer locally. Never submit its signed envelope.
	const offer = await challenge()
	const sponsored = await buyer.createCredential({
		challenge: { ...offer, request: { ...offer.request, methodDetails: { ...offer.request.methodDetails, feePayer: true } } },
		context: { action: 'topUp', channelId: open.channelId as Hex, descriptor: open.descriptor, additionalDepositRaw: '17' },
	})
	const payload = Methods.session.schema.credential.payload.parse(Credential.deserialize(sponsored).payload)
	if (payload.action !== 'topUp' || payload.channelId !== open.channelId || payload.additionalDeposit !== '17' ||
		!payload.transaction.startsWith('0x78')) throw new Error('Expected sponsored top-up')
	const fields = fromRlp(`0x${payload.transaction.slice(4)}`)
	if (!Array.isArray(fields) || fields[0] !== '0x0539' || fields[11] !== account.address.toLowerCase())
		throw new Error('Unexpected top-up sender or chain')
	const calls = fields[4]
	if (!Array.isArray(calls) || calls.length !== 1 || !Array.isArray(calls[0])) throw new Error('Expected one call')
	const [to, value, data] = calls[0]
	if (to !== Session.Precompile.Constants.tip20ChannelEscrow.toLowerCase() || value !== '0x' ||
		typeof data !== 'string' || !data.startsWith('0xdc48471e') || data.length !== 522 ||
		BigInt('0x' + data.slice(-64)) !== 17n) throw new Error('Unexpected top-up call')
	const signature = fields.pop()
	if (!isHex(signature) || signature.length !== 132) throw new Error('Expected sender signature')
	const matches = async (domain: Hex, token: Hex, payer: Hex) => {
		const inputs = fields.slice()
		inputs[10] = token
		inputs[11] = payer
		const hash = keccak256(`${domain}${toRlp(inputs).slice(2)}`)
		return (await recoverAddress({ hash, signature })).toLowerCase() === account.address.toLowerCase()
	}
	const senderMatches = await Promise.all([
		matches('0x76', '0x', '0x00'),
		matches('0x78', '0x', '0x00'),
		matches('0x76', '0x', '0x'),
		matches('0x76', '0x20c0000000000000000000000000000000000000', '0x00'),
	])
	if (await read() !== deposits[2]) throw new Error('Unexpected deposit change')
	// A separate, payer-funded top-up must reopen a channel during its close grace period.
	const { Chain, Constants } = Session.Precompile
	const channelId = open.channelId as Hex
	const options = { account, feeToken: '0x20c0000000000000000000000000000000000000' } as const
	const close = await Chain.requestCloseOnChain(client, open.descriptor, undefined, options)
	await Chain.waitForSuccessfulReceipt(client, close)
	const pending = await Chain.getChannelState(client, channelId)
	if (pending.closeRequestedAt <= 0 || pending.deposit !== 117n) throw new Error('Expected pending close')
	const tx = await Chain.topUpOnChain(client, open.descriptor, 19n, undefined, options)
	const mined = await Chain.waitForSuccessfulReceipt(client, tx)
	const topic = toEventSelector('CloseRequestCancelled(bytes32,address,address)')
	const events = mined.logs.filter(log => log.address.toLowerCase() === Constants.tip20ChannelEscrow.toLowerCase() &&
		log.topics[0] === topic && log.topics[1] === channelId)
	const after = await Chain.getChannelState(client, channelId)
	if (after.closeRequestedAt !== 0 || events.length !== 1) throw new Error('Expected close cancellation')
	return { deposits, senderMatches, reopenedDeposit: String(after.deposit), status: response.status, freshChallenge: replacement.id !== next.id }
}

/** Measure settlement and withdrawal, or check settlement and server voucher signatures on funded channels. */
export async function sessionSettle({ rpcUrl, action }: { rpcUrl: string; action?: 'settle' | 'close' | 'settleDeltas' | 'voucherSigners' }, key: Hex) {
	const reads = action === 'voucherSigners' ? new Set<string>() : undefined
	const { client, account, recipient, open, route, request, challenge, decoded } = await fundedSession(rpcUrl, key, 'standard', undefined, reads)
	const { Chain, Constants, Protocol, Voucher } = Session.Precompile
	const escrow = Constants.tip20ChannelEscrow
	const channelId = open.channelId as Hex
	if (reads) {
		const delegate = privateKeyToAccount(generatePrivateKey())
		const chainId = client.chain.id
		const tx = Transaction.deserialize(open.transaction as `0x76${string}`)
		if (tx.type !== 'tempo' || tx.calls.length !== 1) throw new Error('Expected a single open call')
		const { signature: _signature, signatures: _signatures, ...unsigned } = tx
		const call = tx.calls[0]!
		if (!call.data || call.data.length !== 394 || !call.data.startsWith('0xedc53b00'))
			throw new Error('Unexpected open calldata')
		const outcomes = []
		for (const authorizedSigner of [zeroAddress, delegate.address]) {
			// Replace the last ABI word's address, then sign a distinct open as the payer.
			const data = (call.data.slice(0, -40) + authorizedSigner.slice(2)) as Hex
			const transaction = await account.signTransaction({ ...unsigned, calls: [{ ...call, data }] }, { serializer: Transaction.serialize })
			const expiringNonceHash = Session.Precompile.Channel.computeExpiringNonceHash(
				Session.Precompile.Channel.transactionForExpiringNonceHash({ transaction: Transaction.deserialize(transaction as `0x76${string}`) }),
				{ sender: account.address },
			)
			const descriptor = { ...open.descriptor, authorizedSigner, expiringNonceHash }
			const channelId = Session.Precompile.Channel.computeId({ ...descriptor, escrow, chainId })
			const signer = authorizedSigner === zeroAddress ? account : delegate
			const sign = (who: typeof account, amount: bigint) => Voucher.signVoucher(client, who,
				{ channelId, cumulativeAmount: Protocol.uint96(amount) }, escrow, chainId)
			reads.clear()
			const opening = await route(request(Credential.serialize({
				...decoded, challenge: await challenge(),
				payload: { ...open, descriptor, authorizedSigner, channelId, transaction, signature: await sign(signer, 10n) },
			})))
			if (opening.status !== 200) throw new Error('Expected a funded signer channel')
			await opening.withReceipt(new Response('paid'))
			// Only the server's RPC client contributes to this trace, not the control read below.
			const selector = toFunctionSelector('getChannel((address,address,address,address,bytes32,address,bytes32))')
			if (![...reads].some(data => data.startsWith(selector) && data.endsWith(expiringNonceHash.slice(2))))
				throw new Error('Expected the server to read the opened descriptor')
			const current = await Chain.getChannel(client, descriptor)
			if (current.state.deposit !== 100n || current.descriptor.authorizedSigner.toLowerCase() !== authorizedSigner.toLowerCase() ||
				current.descriptor.payer.toLowerCase() !== account.address.toLowerCase()) throw new Error('Unexpected channel roles')
			const offer = await challenge()
			const voucher = async (who: typeof account, claimed = descriptor) => route(request(Credential.serialize({
				...decoded, challenge: offer,
				payload: { action: 'voucher', descriptor: claimed, channelId, cumulativeAmount: '50', signature: await sign(who, 50n) },
			})))
			const wrong = signer === account ? delegate : account
			const forged = await voucher(wrong, { ...descriptor, authorizedSigner: wrong.address })
			if (forged.status !== 402) throw new Error('Expected descriptor refusal')
			await checkSessionProblem(forged.challenge)
			const refused = await voucher(wrong)
			if (refused.status !== 402 || await checkSessionProblem(refused.challenge) !== 'https://paymentauth.org/problems/session/invalid-signature')
				throw new Error('Expected signer refusal')
			const paid = await voucher(signer)
			if (paid.status !== 200) throw new Error('Expected authorized voucher')
			const response = await paid.withReceipt(new Response('paid'))
			const receipt = Protocol.deserializeSessionReceipt(response.headers.get('Payment-Receipt') ?? '')
			if (receipt.status !== 'success' || receipt.channelId !== channelId || receipt.challengeId !== offer.id ||
				receipt.acceptedCumulative !== '50' || receipt.spent !== '20' || receipt.units !== 2)
				throw new Error('Expected exactly one paid retry')
			outcomes.push(forged.status, refused.status, paid.status)
		}
		return outcomes
	}
	if (action === 'settleDeltas') {
		const token = open.descriptor.token
		// Fund the payee's transaction fees separately from the escrowed deposit.
		await Actions.token.transferSync(client, {
			account, token, to: recipient.address, amount: 10_000_000n, feeToken: token,
		})
		const transfers = []
		const settled = []
		const topic = toEventSelector('Transfer(address,address,uint256)')
		const indexed = (address: Hex) => '0x' + address.slice(2).toLowerCase().padStart(64, '0')
		for (const cumulativeAmount of [12n, 37n]) {
			const signature = await Voucher.signVoucher(client, account, {
				channelId, cumulativeAmount: Protocol.uint96(cumulativeAmount),
			}, escrow, client.chain.id)
			const tx = await Chain.settleOnChain(client, open.descriptor, cumulativeAmount, signature, escrow,
				{ account: recipient, feeToken: token })
			const receipt = await Chain.waitForSuccessfulReceipt(client, tx)
			const payouts = receipt.logs.filter(log => log.address.toLowerCase() === token.toLowerCase() &&
				log.topics[0] === topic && log.topics[1] === indexed(escrow) && log.topics[2] === indexed(recipient.address))
			if (payouts.length !== 1) throw new Error('Expected one escrow payout to the payee')
			const state = await Chain.getChannelState(client, channelId)
			if (state.deposit !== 100n || state.closeRequestedAt !== 0) throw new Error('Expected channel to stay open')
			transfers.push(String(BigInt(payouts[0]!.data)))
			settled.push(String(state.settled))
		}
		// Mine the close request, then simulate the entire withdrawal block at
		// the deadline without fast-forwarding the shared development chain.
		const abi = parseAbi([
			'struct Channel { address payer; address payee; address operator; address token; bytes32 salt; address authorizedSigner; bytes32 expiringNonceHash; }',
			'function CLOSE_GRACE_PERIOD() view returns (uint64)',
			'function withdraw(Channel descriptor)',
			'function getChannelState(bytes32 channelId) view returns ((uint96 settled, uint96 deposit, uint32 closeRequestedAt))',
			'function balanceOf(address owner) view returns (uint256)',
		])
		const grace = await readContract(client, { address: escrow, abi, functionName: 'CLOSE_GRACE_PERIOD' })
		const tx = await Chain.requestCloseOnChain(client, open.descriptor, escrow, { account, feeToken: token })
		await Chain.waitForSuccessfulReceipt(client, tx)
		const pending = await Chain.getChannelState(client, channelId)
		if (!pending.closeRequestedAt || grace < 900n) throw new Error('Expected a pending close with a grace period')
		const balance = { to: token, abi, functionName: 'balanceOf', args: [account.address] } as const
		const withdraw = { to: escrow, abi, functionName: 'withdraw', args: [open.descriptor], account: account.address } as const
		const [block] = await simulateBlocks(client, {
			blocks: [{
				blockOverrides: { time: BigInt(pending.closeRequestedAt) + grace },
				calls: [balance, withdraw, balance, { to: escrow, abi, functionName: 'getChannelState', args: [channelId] }, withdraw],
			}],
		})
		const [before, paid, after, final, replay] = block!.calls
		if (before.status !== 'success' || paid.status !== 'success' || after.status !== 'success' ||
			final.status !== 'success' || final.result.deposit !== 0n || replay.status !== 'failure')
			throw new Error('Expected exactly one withdrawal and a finalized channel')
		return { transfers, settled, refund: String(after.result - before.result) }
	}
	const message = { channelId, cumulativeAmount: Protocol.uint96(12n) }
	const sign = (who = account, chainId: number = client.chain.id, domain: Hex = escrow) =>
		Voucher.signVoucher(client, who, message, domain, chainId)
	const good = await sign()
	const twin = highSTwin(good)
	const hash = hashTypedData({
		domain: Voucher.getVoucherDomain(escrow, client.chain.id), types: Voucher.voucherTypes,
		primaryType: 'Voucher', message,
	})
	if ((await recoverAddress({ hash, signature: twin })) !== account.address)
		throw new Error('Invalid high-s control')
	const abi = parseAbi([
		'struct Channel { address payer; address payee; address operator; address token; bytes32 salt; address authorizedSigner; bytes32 expiringNonceHash; }',
		'function settle(Channel descriptor,uint96 cumulativeAmount,bytes signature)',
		'function close(Channel descriptor,uint96 cumulativeAmount,uint96 captureAmount,bytes signature)',
		'error InvalidSignature()',
	])
	const outcomes: string[] = []
	async function simulate(descriptor: typeof open.descriptor, signature: Hex) {
		try {
			const common = { account: recipient.address, address: escrow, abi } as const
			const amount = message.cumulativeAmount
			if (action === 'close')
				await simulateContract(client, { ...common, functionName: 'close', args: [descriptor, amount, amount, signature] })
			else
				await simulateContract(client, { ...common, functionName: 'settle', args: [descriptor, amount, signature] })
			outcomes.push('accepted')
		} catch (error) {
			if (!(error instanceof Error && error.cause instanceof ContractFunctionRevertedError &&
				error.cause.data?.errorName === 'InvalidSignature')) throw new Error('Unexpected settlement failure')
			outcomes.push('invalidSignature')
		}
	}
	const before = await Chain.getChannelState(client, channelId)
	for (const signature of [good, twin, await sign(recipient), await sign(account, 1338), await sign(account, client.chain.id, recipient.address)])
		await simulate(open.descriptor, signature)
	const after = await Chain.getChannelState(client, channelId)
	if (before.settled !== after.settled || before.deposit !== after.deposit) throw new Error('Simulation changed channel')
	// Use the same two signing keys in both roles. Only the authorized signer changes.
	const delegate = privateKeyToAccount(generatePrivateKey())
	for (const authorizedSigner of [zeroAddress, delegate.address]) {
		const channel = await Actions.channel.openSync(client, {
			account, chain: client.chain, payee: recipient.address, authorizedSigner, deposit: 100n,
			token: open.descriptor.token, feeToken: open.descriptor.token, nonceKey: 'expiring',
		})
		if (channel.authorizedSigner.toLowerCase() !== authorizedSigner.toLowerCase() ||
			channel.payer.toLowerCase() !== account.address.toLowerCase()) throw new Error('Unexpected channel signer')
		for (const signer of [account, delegate]) {
			const signature = await Voucher.signVoucher(client, signer,
				{ ...message, channelId: channel.channelId }, escrow, client.chain.id)
			await simulate(channel, signature)
		}
		const state = await Chain.getChannelState(client, channel.channelId)
		if (state.deposit !== 100n || state.settled !== 0n) throw new Error('Unexpected channel state')
	}
	return outcomes
}

/** Reconcile the server's two receipts after the second voucher has advanced the channel. */
async function sessionAttribution(rpcUrl: string, key: Hex) {
	const { server, buyer, channels, open, request, challenge: getChallenge } = await fundedSession(rpcUrl, key)
	const channelId = open.channelId as Hex
	const records = []
	for (const [amount, cumulative] of [['0.000007', '17'], ['0.000009', '26']] as const) {
		const route = server.tempo.session({ amount, unitType: 'item', channelId })
		const challenge = await getChallenge(route)
		const header = await buyer.createCredential({
			challenge, context: { action: 'voucher', channelId, descriptor: open.descriptor, cumulativeAmountRaw: cumulative },
		})
		const paid = await route(request(header))
		if (paid.status !== 200) throw new Error('Expected paid service')
		const response = await paid.withReceipt(new Response('paid'))
		const saved = (await channels.getChannel(channelId))?.highestVoucher
		if (!saved || saved.signature !== Credential.deserialize<{ signature: Hex }>(header).payload.signature ||
			saved.cumulativeAmount !== BigInt(cumulative)) throw new Error('Wrong signed voucher saved')
		records.push({ id: challenge.id, saved, header: response.headers.get('Payment-Receipt') })
	}
	if (records[0].id === records[1].id) throw new Error('Expected distinct service challenges')
	return records.map(({ id, saved, header }) => {
		const receipt = Session.Precompile.Protocol.deserializeSessionReceipt(header ?? '')
		if (receipt.status !== 'success' || receipt.challengeId !== id || receipt.channelId !== channelId ||
			receipt.acceptedCumulative !== String(saved.cumulativeAmount)) throw new Error('Wrong voucher attribution')
		return { accepted: receipt.acceptedCumulative, spent: receipt.spent, units: receipt.units }
	})
}

/** Keep the calldata fixed while changing the caller on a channel without an operator. */
export async function sessionAccess({ rpcUrl, attribution }: { rpcUrl: string; attribution?: boolean }, key: Hex) {
	if (attribution) return sessionAttribution(rpcUrl, key)
	const { client, account, recipient, open } = await fundedSession(rpcUrl, key, 'checkOpen')
	const { Chain, Constants, Protocol, Voucher } = Session.Precompile
	const address = Constants.tip20ChannelEscrow
	const descriptor = open.descriptor
	if (descriptor.operator !== zeroAddress) throw new Error('Expected a channel without an operator')
	const channelId = open.channelId as Hex
	const amount = Protocol.uint96(12n)
	const signature = await Voucher.signVoucher(client, account, { channelId, cumulativeAmount: amount }, address, client.chain.id)
	const abi = parseAbi([
		'struct Channel { address payer; address payee; address operator; address token; bytes32 salt; address authorizedSigner; bytes32 expiringNonceHash; }',
		'function settle(Channel descriptor,uint96 cumulativeAmount,bytes signature)',
		'function close(Channel descriptor,uint96 cumulativeAmount,uint96 captureAmount,bytes signature)',
		'function topUp(Channel descriptor,uint96 additionalDeposit)',
		'function requestClose(Channel descriptor)',
		'function withdraw(Channel descriptor)',
		'function CLOSE_GRACE_PERIOD() view returns (uint64)',
		'error CloseNotReady()',
		'error AmountExceedsDeposit()',
		'error AmountNotIncreasing()',
		'error CaptureAmountInvalid()',
		'error NotPayer()',
		'error NotPayeeOrOperator()',
	])
	const callers = [account.address, recipient.address, privateKeyToAccount(generatePrivateKey()).address]
	async function check(call: (caller: Hex) => Promise<unknown>, accounts = callers) {
		const results = []
		for (const caller of accounts) {
			try {
				await call(caller)
				results.push('accepted')
			} catch (error) {
				if (!(error instanceof Error && error.cause instanceof ContractFunctionRevertedError))
					throw new Error('Expected a contract revert')
				const name = error.cause.data?.errorName
				if (name === 'CloseNotReady') results.push('closeNotReady')
				else if (name === 'NotPayer') results.push('notPayer')
				else if (name === 'NotPayeeOrOperator') results.push('notPayeeOrOperator')
				else if (name === 'CaptureAmountInvalid' || name === 'AmountExceedsDeposit' || name === 'AmountNotIncreasing') results.push(name)
				else throw new Error('Unexpected channel refusal')
			}
		}
		return results
	}
	const before = await Chain.getChannelState(client, channelId)
	if (before.deposit !== 100n || before.settled !== 0n) throw new Error('Expected a funded channel after retry')
	const results = {
		settle: await check(account => simulateContract(client, { account, address, abi, functionName: 'settle', args: [descriptor, amount, signature] })),
		close: await check(account => simulateContract(client, { account, address, abi, functionName: 'close', args: [descriptor, amount, amount, signature] })),
		topUp: await check(account => simulateContract(client, { account, address, abi, functionName: 'topUp', args: [descriptor, 19n] })),
		requestClose: await check(account => simulateContract(client, { account, address, abi, functionName: 'requestClose', args: [descriptor] })),
	}
	const captureBounds = []
	for (const [limit, capture] of [[12n, 13n], [100n, 100n], [101n, 100n], [101n, 101n]] as const) {
		const proof = await Voucher.signVoucher(client, account,
			{ channelId, cumulativeAmount: Protocol.uint96(limit) }, address, client.chain.id)
		captureBounds.push(...await check(account => simulateContract(client, {
			account, address, abi, functionName: 'close', args: [descriptor, limit, capture, proof],
		}), [recipient.address]))
	}
	const settleBounds = []
	for (const limit of [0n, 1n, 100n, 101n, (1n << 96n) - 1n]) {
		const proof = await Voucher.signVoucher(client, account,
			{ channelId, cumulativeAmount: Protocol.uint96(limit) }, address, client.chain.id)
		settleBounds.push(...await check(account => simulateContract(client, {
			account, address, abi, functionName: 'settle', args: [descriptor, limit, proof],
		}), [recipient.address]))
	}
	const after = await Chain.getChannelState(client, channelId)
	if (after.settled !== before.settled || after.deposit !== before.deposit || after.closeRequestedAt !== before.closeRequestedAt)
		throw new Error('Simulation changed channel')
	const grace = await readContract(client, { address, abi, functionName: 'CLOSE_GRACE_PERIOD' })
	if (grace !== 900n) throw new Error('Expected the documented 900-second dev escrow grace period')
	const tx = await Chain.requestCloseOnChain(client, descriptor, address, { account, feeToken: descriptor.token })
	await Chain.waitForSuccessfulReceipt(client, tx)
	const pending = await Chain.getChannelState(client, channelId)
	if (pending.closeRequestedAt <= 0) throw new Error('Expected a pending close')
	const deadline = BigInt(pending.closeRequestedAt) + grace
	// Override time only for each eth_call; never advance the shared dev chain.
	const withdraw = (time: bigint) => check(caller => simulateContract(client, {
		account: caller, address, abi, functionName: 'withdraw', args: [descriptor], blockOverrides: { time },
	}))
	const withdrawBefore = await withdraw(deadline - 1n)
	const withdrawAt = await withdraw(deadline)
	const withdrawAfter = await withdraw(deadline + 1n)
	const final = await Chain.getChannelState(client, channelId)
	if (final.deposit !== pending.deposit || final.settled !== pending.settled || final.closeRequestedAt !== pending.closeRequestedAt)
		throw new Error('Withdrawal simulation changed channel')
	await checkCooperativeClose(rpcUrl, key)
	return { ...results, captureBounds, settleBounds, withdrawBefore, withdrawAt, withdrawAfter }
}

// The channel used for withdrawal checks already has a pending unilateral close.
async function checkCooperativeClose(rpcUrl: string, key: Hex) {
	const { client, account, recipient, open, buyer, route, request, challenge } = await fundedSession(rpcUrl, key)
	const { Chain, Protocol } = Session.Precompile
	const channelId = open.channelId as Hex
	const descriptor = open.descriptor
	const active = await Chain.getChannelState(client, channelId)
	if (active.deposit !== 100n || active.closeRequestedAt !== 0) throw new Error('Expected an active channel')
	// The local payee submits the close and pays the transaction fee.
	await Actions.token.transferSync(client, {
		account, token: descriptor.token, to: recipient.address, amount: 10_000_000n, feeToken: descriptor.token,
	})
	const offer = await challenge()
	const balance = async () => (await Actions.token.getBalance(client, { account: account.address, token: descriptor.token })).amount
	const before = await balance()
	const close = await buyer.createCredential({
		challenge: offer, context: { action: 'close', channelId, descriptor, cumulativeAmountRaw: '30' },
	})
	const decoded = Credential.deserialize<Record<string, unknown>>(close)
	checkWirePayload(decoded.payload, 'close', '30')
	if (decoded.payload.channelId !== channelId) throw new Error('Wrong close channel')
	await checkAmountOverflow(decoded, header => route(request(header)))
	for (const payload of alteredChannels(decoded.payload)) {
		const refused = await route(request(Credential.serialize({ ...decoded, payload })))
		if (refused.status !== 402) throw new Error('Expected session refusal')
		await checkSessionProblem(refused.challenge)
		if (!isDeepStrictEqual(await Chain.getChannelState(client, channelId), active))
			throw new Error('Refused close changed the channel')
	}
	const accepted = await route(request(close))
	if (accepted.status !== 200 || (await Chain.getChannelState(client, channelId)).deposit !== 0n)
		throw new Error('Expected the original close to release the deposit')
	const response = await accepted.withReceipt(new Response('protected content'))
	const receipt = Protocol.deserializeSessionReceipt(response.headers.get('Payment-Receipt') ?? '')
	if (response.status !== 204 || await response.text() !== '' || receipt.status !== 'success' ||
		receipt.channelId !== channelId || receipt.challengeId !== offer.id || receipt.units !== 1 ||
		receipt.spent !== '10' || receipt.acceptedCumulative !== '30' || await balance() - before !== 90n)
		throw new Error('Expected capture of spent units only and return of unused funds')
}

/** The fixed payee of tempo.session.lifecycle_node: the dev chain's second funded account. */
const lifecyclePayeeKey = '0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d'

type LifecycleInput = { rpcUrl: string; deposit: string; price: string; requests: number; topUp: string }

/**
 * Drive one channel through the SDK's session manager against its own session server:
 * open with the deposit, pay each request with a voucher, top up automatically, then close.
 */
export async function sessionLifecycle(input: LifecycleInput, key: Hex) {
	const client = await devClient(input.rpcUrl)
	const getClient = () => client
	const payee = privateKeyToAccount(lifecyclePayeeKey)
	const decimals = 6
	const method = serverTempo.session({
		account: payee, recipient: payee.address, chainId: client.chain.id, decimals, getClient,
		currencies: ['0x20c0000000000000000000000000000000000000'], store: Store.memory(),
	})
	const server = Mppx.create({ methods: [method], realm: '127.0.0.1', secretKey: crypto.randomUUID() })
	const route = server.tempo.session({
		amount: formatUnits(BigInt(input.price), decimals), unitType: 'request',
		suggestedDeposit: formatUnits(BigInt(input.deposit), decimals),
	})
	let topUps = 0
	// The manager's fetch reaches the server's route handler in process; count the top-ups it accepts.
	const fetch: typeof globalThis.fetch = async (resource, init) => {
		const request = new Request(resource, init)
		const authorization = request.headers.get('authorization')
		const result = await route(request)
		if (result.status === 402) return result.challenge
		if (authorization && Credential.deserialize<{ action?: string }>(authorization).payload.action === 'topUp') topUps++
		return result.withReceipt(new Response('paid'))
	}
	const manager = tempo.session.manager({
		account: privateKeyToAccount(key), client, fetch, allowedChainIds: [client.chain.id], decimals,
		topUpAmount: formatUnits(BigInt(input.topUp), decimals),
	})
	const voucherAmounts: string[] = []
	for (let i = 0; i < input.requests; i++) {
		const response = await manager.fetch('http://127.0.0.1/paid')
		if (response.status !== 200 || response.receipt?.status !== 'success') break
		voucherAmounts.push(response.receipt.acceptedCumulative)
	}
	const channelId = manager.channelId
	const receipt = await manager.close()
	const state = channelId ? await Session.Precompile.Chain.getChannelState(client, channelId) : undefined
	return {
		accepted: voucherAmounts.length, topUps, voucherAmounts,
		closed: receipt?.status === 'success' && state?.deposit === 0n,
	}
}
