import { Store } from 'mppx'
import { Session } from 'mppx/tempo'
import { ChannelStore } from 'mppx/tempo/server'
import { type Hex, zeroAddress } from 'viem'
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts'

type Step = { action: 'voucher' | 'wrongSigner' | 'closing' | 'charge' | 'race'; amount: string }

/** Run signed voucher updates and deductions against one in-memory SDK channel. */
export async function sessionSequence(input: { deposit: string; steps: Step[] }) {
	const { Channel, Constants, Voucher } = Session.Precompile
	const signer = privateKeyToAccount(generatePrivateKey())
	const other = privateKeyToAccount(generatePrivateKey())
	const chainId = 42431
	const escrowContract = Constants.tip20ChannelEscrow
	const descriptor = {
		payer: signer.address, payee: other.address, operator: zeroAddress,
		token: '0x20c0000000000000000000006a37DA5C996874BE',
		salt: `0x${'11'.repeat(32)}` as Hex, authorizedSigner: zeroAddress,
		expiringNonceHash: `0x${'22'.repeat(32)}` as Hex,
	} as const
	const channelId = Channel.computeId({ ...descriptor, chainId, escrow: escrowContract })
	const store = ChannelStore.fromStore(Store.memory())
	const deposit = BigInt(input.deposit)
	await store.updateChannel(channelId, () => ({
		...descriptor, descriptor, backend: 'precompile', chainId, channelId, escrowContract,
		authorizedSigner: signer.address, deposit, settledOnChain: 0n, highestVoucher: null,
		highestVoucherAmount: 0n, spent: 0n, units: 0, closeRequestedAt: 0n, finalized: false,
		createdAt: '2026-01-01T00:00:00Z',
	}))
	const results = []
	for (const { action, amount } of input.steps) {
		let outcome: string
		if (action === 'charge' || action === 'race') {
			const deduct = () => ChannelStore.deductFromChannel(store, channelId, BigInt(amount))
			const attempts = action === 'race' ? await Promise.all([deduct(), deduct()]) : [await deduct()]
			outcome = 'charged:' + attempts.filter((result) => result.ok).length
		} else {
			const message = { channelId, cumulativeAmount: BigInt(amount) }
			const signature = await (action === 'wrongSigner' ? other : signer).signTypedData({
				domain: Voucher.getVoucherDomain(escrowContract, chainId), types: Voucher.voucherTypes,
				primaryType: 'Voucher', message,
			})
			const channel = await store.getChannel(channelId)
			if (!channel) throw new Error('Missing session channel')
			try {
				const receipt = await ChannelStore.verifyAndAcceptVoucher({
					store, challenge: { id: 'test', method: 'tempo', intent: 'session', realm: 'example.com', request: {} },
					channel, voucher: { ...message, signature }, minVoucherDelta: 1n,
					channelState: { deposit, settled: 0n, closeRequestedAt: action === 'closing' ? 1 : 0 },
					methodDetails: { chainId, escrowContract },
				})
				outcome = 'accepted:' + receipt.acceptedCumulative
			} catch (error) {
				if (!(error instanceof Error)) throw error
				outcome = error.constructor.name
			}
		}
		const state = await store.getChannel(channelId)
		if (!state) throw new Error('Missing session channel')
		results.push({ outcome, highest: String(state.highestVoucherAmount), spent: String(state.spent), units: state.units })
	}
	return { results }
}
