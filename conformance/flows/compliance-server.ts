import { renameSync, writeFileSync } from 'node:fs'
import http from 'node:http'
import { isDeepStrictEqual } from 'node:util'
import { createHash } from 'node:crypto'
import { pathToFileURL } from 'node:url'
import { Challenge, Credential, Errors, Method, Receipt, z } from 'mppx'
import * as Server from 'mppx/server'

type ProblemDetails = {
  type: string
  title: string
  status: number
}

type FlowCase = {
  name: string
  path: string
  request?: {
    amount: string
    currency: string
    recipient: string
    expires: string
    [key: string]: unknown
  }
  payload?: {
    type: 'transaction'
    signature: string
    [key: string]: unknown
  }
  expected_signature?: string
  receipt?: {
    status: 'success'
    reference: string
  }
  body?: string
  retry_body?: string
  initial_query?: string
  retry_query?: string
  bind_request_resource?: boolean
  client_flow?: boolean
  server_only?: boolean
  check_expires?: boolean
  accept_payment?: string
  idempotency_key?: string
  check_cache_headers?: boolean
  concurrent_replay?: boolean
  digest_binding?: boolean
  discovery?: boolean
  json_rpc?: boolean
  expect_retry_after?: string
  expect_problem_details?: ProblemDetails
  fail_verification?: boolean
  force_status?: number
  http_method?: string
  invalid_challenge_id?: boolean
  invalid_www_authenticate?: boolean
  omit_challenge_expires?: boolean
  omit_receipt?: boolean
  mismatch_request?: boolean
  no_payment?: boolean
  skip_authorization?: boolean
  verify_body_preserved?: boolean
  redirect_to?: string
  redirect_to_port_offset?: number
  expect_no_authorization?: boolean
  reject_authorization?: boolean
}

const secretKey = 'conformance-secret-32-bytes-minimum'
const realm = 'conformance'
const port = Number(process.env.MPP_FLOW_PORT ?? 43999)
let redirectPort = port + 1
const flowPath = process.env.MPP_FLOW_CASES

if (!flowPath) {
  console.error('Missing MPP_FLOW_CASES')
  process.exit(1)
}

const flowFile = await import(pathToFileURL(flowPath).href, { with: { type: 'json' } }).catch(
  (err) => {
    console.error('Failed to load flow cases:', err)
    process.exit(1)
  },
)

const cases = (flowFile as { default: { cases: FlowCase[] } }).default.cases
const caseByPath = new Map(cases.map((entry) => [entry.path, entry]))
const acceptPaymentByPath = new Map<string, string | null>()
const sideEffectsByKey = new Map<string, number>()
const seenAuthorization = new Set<string>()

const baseMethod = Method.from({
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
      expires: z.string(),
      resource: z.optional(z.string()),
    }),
  },
})

const method = Method.toServer(baseMethod, {
  async broadcast({ credential, envelope }) {
    const path = envelope?.capturedRequest.url.pathname
    const flowCase = path ? caseByPath.get(path) : undefined
    if (!flowCase) throw new Error('Unknown flow case')
    // A declined payment is a PaymentError: mppx answers any other error thrown
    // from broadcast with 500 internal-payment-error. No reason, so the problem
    // detail stays the generic "Payment verification failed.".
    if (flowCase.fail_verification) throw new Errors.VerificationFailedError()
    if (flowCase.check_expires && flowCase.request?.expires) {
      if (new Date(flowCase.request.expires) < new Date())
        throw new Errors.VerificationFailedError()
    }

    const payload = credential.payload as { type: string; signature?: string }
    const signature = payload.signature ?? ''
    if (flowCase.expected_signature && signature !== flowCase.expected_signature)
      throw new Errors.VerificationFailedError()

    const receiptConfig = flowCase.receipt ?? { status: 'success', reference: 'ref-default' }
    return Receipt.from({
      method: 'tempo',
      status: receiptConfig.status,
      reference: receiptConfig.reference,
      timestamp: '2026-01-01T00:00:00Z',
    })
  },
})

const mpp = Server.Mppx.create({
  methods: [method],
  realm,
  secretKey,
})

function readBody(req: http.IncomingMessage): Promise<string> {
  return new Promise((resolve) => {
    const chunks: Buffer[] = []
    req.on('data', (chunk: Buffer) => chunks.push(chunk))
    req.on('end', () => resolve(Buffer.concat(chunks).toString()))
  })
}

function sendProblemDetails(
  res: http.ServerResponse,
  problem: ProblemDetails,
  detail: string,
  headers?: Record<string, string>,
): void {
  const body = JSON.stringify({
    type: problem.type,
    title: problem.title,
    status: problem.status,
    detail,
  })
  const allHeaders: Record<string, string> = {
    'Content-Type': 'application/problem+json',
    ...headers,
  }
  res.writeHead(problem.status, allHeaders)
  res.end(body)
}

function paymentDigest(body: string): string {
  return `sha-256=:${createHash('sha256').update(body).digest('base64')}:`
}

function requestForFlowCase(flowCase: FlowCase, url: URL): FlowCase['request'] {
  const request = {
    ...(flowCase.request ?? {
      amount: '1',
      currency: 'USD',
      recipient: 'merchant',
      expires: '2099-01-01T00:00:00Z',
    }),
  }
  if (flowCase.bind_request_resource) request.resource = `${url.pathname}${url.search}`
  return request
}

function flowChallenge(
  flowCase: FlowCase,
  extra?: Partial<Challenge.Challenge>,
  request = flowCase.request ?? {
    amount: '1',
    currency: 'USD',
    recipient: 'merchant',
    expires: '2099-01-01T00:00:00Z',
  },
): Challenge.Challenge {
  return {
    id: `${flowCase.name}-challenge`,
    realm,
    method: 'tempo',
    intent: 'charge',
    request,
    ...extra,
  }
}

function sendChallenge(res: http.ServerResponse, challenge: Challenge.Challenge): void {
  res.writeHead(402, {
    'WWW-Authenticate': Challenge.serialize(challenge),
    'Cache-Control': 'no-store',
  })
  res.end()
}

function discoveryDocument(): Record<string, unknown> {
  return {
    openapi: '3.1.0',
    info: { title: 'Conformance Service', version: '1.0.0' },
    'x-service-info': {
      categories: ['testing'],
      docs: { homepage: 'https://paymentauth.org' },
    },
    paths: {
      '/charge/success': {
        get: {
          responses: {
            '200': { description: 'OK' },
            '402': { description: 'Payment Required' },
          },
          'x-payment-info': {
            offers: [
              { method: 'tempo', intent: 'charge', amount: '1000', currency: 'USD' },
              { method: 'tempo', intent: 'charge', amount: null, currency: 'USD' },
            ],
          },
        },
      },
    },
  }
}

function sendJsonRpc(res: http.ServerResponse, body: unknown): void {
  res.writeHead(200, { 'Content-Type': 'application/json' })
  res.end(JSON.stringify(body))
}

// Client flows run sequentially. Count requests across both listeners, never header values.
const observed = { requests: 0, authorized: 0, recent: [] as { label: string }[] }

const handler: http.RequestListener = async (req, res) => {
  const url = new URL(req.url ?? '/', `http://${req.headers.host ?? 'localhost'}`)
  if (url.pathname === '/_observations') {
    res.writeHead(200, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' })
    res.end(JSON.stringify({ ...observed, recent: observed.recent.map(event => event.label) }))
    return
  }
  observed.requests++
  const flowCase = caseByPath.get(url.pathname)
  const auth = req.headers.authorization
  const alternate = req.headers['payment-authorization']
  if (auth !== undefined || alternate !== undefined) observed.authorized++
  // Bounded fixture labels only. Never retain request bodies or header values.
  const event = { label: 'unexpected' }
  if (flowCase && req.method === (flowCase.http_method ?? 'GET') && alternate === undefined) {
    if (auth === undefined) event.label = flowCase.name + ':initial'
    else if (/^Payment\s+\S/i.test(auth)) event.label = flowCase.name + ':credential'
  }
  observed.recent.push(event)
  if (observed.recent.length > 8) observed.recent.shift()

  if (!flowCase) {
    res.statusCode = 404
    res.end('not found')
    return
  }

  if (flowCase.discovery) {
    res.writeHead(200, {
      'Content-Type': 'application/json',
      'Cache-Control': 'no-store',
    })
    res.end(JSON.stringify(discoveryDocument()))
    return
  }

  if (flowCase.json_rpc) {
    const raw = await readBody(req)
    const message = raw ? JSON.parse(raw) : {}
    const credential = message?._meta?.['org.paymentauth/credential']
    if (!credential) {
      sendJsonRpc(res, {
        jsonrpc: '2.0',
        id: message.id,
        error: {
          code: -32042,
          message: 'Payment required',
          data: { challenges: [flowChallenge(flowCase)] },
        },
      })
      return
    }
    sendJsonRpc(res, {
      jsonrpc: '2.0',
      id: message.id,
      result: {
        content: [{ type: 'text', text: 'paid' }],
        _meta: {
          'org.paymentauth/receipt': {
            status: 'success',
            method: 'tempo',
            timestamp: '2026-01-01T00:00:00Z',
            challengeId: credential.challenge.id,
            reference: 'json-rpc-ref',
          },
        },
      },
    })
    return
  }

  if (flowCase.force_status) {
    res.statusCode = flowCase.force_status
    res.end('forced status')
    return
  }

  if (flowCase.redirect_to) {
    const redirectUrl = new URL(flowCase.redirect_to, url)
    if (flowCase.redirect_to_port_offset) {
      redirectUrl.port = String(flowCase.redirect_to_port_offset === 1 ? redirectPort : port + flowCase.redirect_to_port_offset)
    }
    res.writeHead(302, {
      Location: redirectUrl.toString(),
      'Cache-Control': 'no-store',
    })
    res.end()
    return
  }

  if (flowCase.no_payment) {
    res.statusCode = 200
    res.setHeader('Content-Type', 'application/json')
    res.end(JSON.stringify({ ok: true, name: flowCase.name }))
    return
  }

  // Read request body for POST flows
  const requestBody = req.method === 'POST' ? await readBody(req) : undefined
  if ((flowCase.body !== undefined && requestBody !== flowCase.body) ||
      (flowCase.idempotency_key && req.headers['idempotency-key'] !== flowCase.idempotency_key)) {
    event.label = 'unexpected'
  }
  if (flowCase.reject_authorization && req.headers.authorization) {
    res.statusCode = 400
    res.setHeader('Content-Type', 'application/json')
    res.setHeader('Cache-Control', 'no-store')
    res.end(JSON.stringify({ ok: false, name: flowCase.name, authorization_observed: true }))
    return
  }
  if (!req.headers.authorization) {
    const accept = req.headers['accept-payment']
    acceptPaymentByPath.set(url.pathname, Array.isArray(accept) ? accept.join(', ') : accept ?? null)
  }
  if (flowCase.concurrent_replay && req.headers.authorization) {
    const authorization = `${req.headers['x-flow-client'] ?? 'unknown'}:${req.headers.authorization}`
    if (seenAuthorization.has(authorization)) {
      sendProblemDetails(
        res,
        {
          type: 'https://paymentauth.org/problems/invalid-challenge',
          title: 'Invalid Challenge',
          status: 402,
        },
        'Credential already used.',
        {
          'WWW-Authenticate': Challenge.serialize(flowChallenge(flowCase)),
          'Cache-Control': 'no-store',
        },
      )
      return
    }
    seenAuthorization.add(authorization)
  }

  const flowRequest = requestForFlowCase(flowCase, url)
  if (!flowRequest) {
    res.statusCode = 500
    res.end('invalid flow case')
    return
  }

  // Only a server probe may deliberately tamper with the credential. Never
  // return a request, signature or header through the observation endpoint.
  if (flowCase.client_flow && auth) {
    try {
      const { challenge, payload } = Credential.deserialize(auth)
      if (challenge.realm !== realm || challenge.method !== 'tempo' || challenge.intent !== 'charge' ||
          !isDeepStrictEqual(challenge.request, flowRequest) || !isDeepStrictEqual(payload, flowCase.payload)) {
        event.label = 'unexpected'
      }
    } catch {
      event.label = 'unexpected'
    }
  }

  const handler = mpp.charge({
    ...flowRequest,
  })

  const listenerRequest = Server.Request.fromNodeListener(req, res)
  // The body was read above, so give mppx a request that still carries it: since mppx 0.22
  // the handler reads the body to check a Challenge's body digest.
  const nodeRequest =
    requestBody === undefined
      ? listenerRequest
      : new Request(listenerRequest.url, {
          body: requestBody,
          headers: listenerRequest.headers,
          method: listenerRequest.method,
          signal: listenerRequest.signal,
        })
  const result = await handler(nodeRequest)

  if (result.status === 402) {
    const challenge = result.challenge as Response
    const headers = new Headers(challenge.headers)
    headers.set('Cache-Control', 'no-store')
    if (flowCase.invalid_www_authenticate) {
      headers.set(
        'WWW-Authenticate',
        'Payment id="bad", realm="conformance", method="tempo", intent="charge"',
      )
    } else if (flowCase.invalid_challenge_id) {
      const header = headers.get('WWW-Authenticate')
      if (header) {
        try {
          const parsed = Challenge.deserialize(header)
          headers.set('WWW-Authenticate', Challenge.serialize({ ...parsed, id: 'invalid-challenge-id' }))
        } catch {
          headers.set('WWW-Authenticate', 'Payment bad')
        }
      }
    }
    if (flowCase.digest_binding) {
      const header = headers.get('WWW-Authenticate')
      if (header) {
        const parsed = Challenge.deserialize(header)
        const { id: _id, ...challengeInput } = parsed
        headers.set(
          'WWW-Authenticate',
          Challenge.serialize(
            Challenge.from({
              ...challengeInput,
              secretKey,
              digest: paymentDigest(requestBody ?? ''),
            }),
          ),
        )
      }
    }

    if (flowCase.client_flow && !auth) {
      if (flowCase.check_cache_headers && headers.get('Cache-Control') !== 'no-store') event.label = 'unexpected'
      if (flowCase.accept_payment && req.headers['accept-payment'] !== flowCase.accept_payment) event.label = 'unexpected'
    }

    // Send Problem Details for specific error conditions on retry (has Authorization but failed)
    if (flowCase.expect_problem_details && req.headers.authorization) {
      const wwwAuth = headers.get('WWW-Authenticate')
      const problemHeaders: Record<string, string> = {}
      if (wwwAuth) problemHeaders['WWW-Authenticate'] = wwwAuth
      problemHeaders['Cache-Control'] = 'no-store'
      if (flowCase.expect_retry_after) problemHeaders['Retry-After'] = flowCase.expect_retry_after
      sendProblemDetails(
        res,
        flowCase.expect_problem_details,
        `Payment verification failed for ${flowCase.name}`,
        problemHeaders,
      )
      return
    }

    // Send Problem Details for missing-credential on initial 402 (no Authorization)
    if (flowCase.expect_problem_details && !req.headers.authorization) {
      const wwwAuth = headers.get('WWW-Authenticate')
      const problemHeaders: Record<string, string> = {}
      if (wwwAuth) problemHeaders['WWW-Authenticate'] = wwwAuth
      problemHeaders['Cache-Control'] = 'no-store'
      if (flowCase.expect_retry_after) problemHeaders['Retry-After'] = flowCase.expect_retry_after
      sendProblemDetails(
        res,
        flowCase.expect_problem_details,
        `Payment credential required for ${flowCase.name}`,
        problemHeaders,
      )
      return
    }

    if (flowCase.reject_authorization) {
      headers.set('Content-Type', 'application/json')
    }
    res.writeHead(402, Object.fromEntries(headers))
    if (flowCase.reject_authorization) {
      res.write(
        JSON.stringify({
          ok: false,
          name: flowCase.name,
          authorization_observed: false,
        }),
      )
    }
    const body = await challenge.text()
    if (body) res.write(body)
    res.end()
    return
  }

  if (flowCase.digest_binding) {
    const credential = req.headers.authorization
      ? Credential.deserialize(req.headers.authorization)
      : undefined
    if (credential?.challenge.digest !== paymentDigest(requestBody ?? '')) {
      sendChallenge(res, flowChallenge(flowCase))
      return
    }
  }

  if (flowCase.bind_request_resource) {
    const credential = req.headers.authorization
      ? Credential.deserialize(req.headers.authorization)
      : undefined
    const challengeRequest = credential?.challenge.request as Record<string, unknown> | undefined
    if (challengeRequest?.resource !== `${url.pathname}${url.search}`) {
      sendChallenge(res, flowChallenge(flowCase, undefined, flowRequest))
      return
    }
  }

  let sideEffectCount: number | undefined
  let idempotencyKeyObserved: string | null | undefined
  if (flowCase.idempotency_key) {
    const rawIdempotencyKey = req.headers['idempotency-key']
    idempotencyKeyObserved = Array.isArray(rawIdempotencyKey)
      ? rawIdempotencyKey[0] ?? null
      : rawIdempotencyKey ?? null
    // Don't let a prior codec probe or another SDK pre-seed this client's side effect.
    const key = idempotencyKeyObserved
      ? JSON.stringify([url.pathname, req.headers['x-flow-client'], idempotencyKeyObserved])
      : undefined
    if (!key) {
      sendProblemDetails(
        res,
        {
          type: 'https://paymentauth.org/problems/bad-request',
          title: 'Bad Request',
          status: 400,
        },
        'Missing Idempotency-Key header.',
        { 'Cache-Control': 'no-store' },
      )
      return
    }
    sideEffectCount = sideEffectsByKey.get(key) ?? 0
    if (sideEffectCount === 0) {
      sideEffectsByKey.set(key, 1)
      // Record the actual insertion, not just the resulting per-key total.
      event.label += ':created'
    }
    sideEffectCount = sideEffectsByKey.get(key)
  }

  const responseBody: Record<string, unknown> = { ok: true, name: flowCase.name }
  // Echo back received body for verify_body_preserved flows
  if (flowCase.verify_body_preserved && requestBody) {
    responseBody.received_body = requestBody
  }
  if (acceptPaymentByPath.has(url.pathname)) {
    responseBody.accept_payment_observed = acceptPaymentByPath.get(url.pathname)
  }
  if (sideEffectCount !== undefined) responseBody.side_effect_count = sideEffectCount
  if (idempotencyKeyObserved !== undefined) {
    responseBody.idempotency_key_observed = idempotencyKeyObserved
  }

  const baseResponse = new Response(JSON.stringify(responseBody), {
    status: 200,
    headers: { 'Content-Type': 'application/json', 'Cache-Control': 'private' },
  })
  const response = flowCase.omit_receipt
    ? baseResponse
    : (result.withReceipt(baseResponse) as Response)

  res.statusCode = response.status
  response.headers.forEach((value, key) => res.setHeader(key, value))
  res.end(await response.text())
}

const server = http.createServer(handler)
const redirectServer = http.createServer(handler)
// Bind both origins before advertising either. Port zero lets the OS reserve
// distinct ports without a probe-then-bind race between parallel runners.
function listen(listener: http.Server, requested: number): Promise<number> {
  return new Promise((resolve, reject) => {
    listener.once('error', reject)
    listener.listen(requested, '127.0.0.1', () => {
      listener.off('error', reject)
      const address = listener.address()
      if (!address || typeof address === 'string') throw new Error('Missing TCP listener')
      resolve(address.port)
    })
  })
}

const primaryPort = await listen(server, port)
redirectPort = await listen(redirectServer, port === 0 ? 0 : port + 1)
const ready = process.env.MPP_FLOW_READY
if (ready) {
  writeFileSync(`${ready}.tmp`, String(primaryPort))
  renameSync(`${ready}.tmp`, ready)
}
console.log(`compliance-server listening on ${primaryPort}, redirect origin on ${redirectPort}`)

process.on('SIGINT', () => {
  server.close()
  redirectServer.close()
})
