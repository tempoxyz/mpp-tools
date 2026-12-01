#!/usr/bin/env ruby
# frozen_string_literal: true

require "base64"
require "json"
require "openssl"
require "socket"
require "rlp"
require "time"

require "mpp-rb"
require "mpp/methods/tempo"

MINIMUM_SECRET_KEY_BYTES = 32

def success(result)
  {success: true, result: result}
end

def error(message, error_type = "unknown_error")
  {success: false, error: message, error_type: error_type}
end

def emit(payload)
  puts(JSON.generate(payload))
end

def adapter_success(value)
  {ok: true, value: value}
end

def adapter_error(message, error_type = "unknown_error")
  {ok: false, error: {type: error_type, message: message}}
end

def base64url_encode(data)
  Base64.urlsafe_encode64(data.to_s.b, padding: false)
end

def base64url_decode(data)
  padded = data.to_s + ("=" * ((-data.to_s.length) % 4))
  Base64.urlsafe_decode64(padded)
end

def stable_json(value)
  JSON.generate(deep_sort_keys(value), space: "", object_nl: "", array_nl: "")
end

def deep_sort_keys(value)
  case value
  when Hash
    value.sort_by { |key, _| key.to_s }.to_h { |key, item| [key, deep_sort_keys(item)] }
  when Array
    value.map { |item| deep_sort_keys(item) }
  else
    value
  end
end

def generate_conformance_challenge_id(params)
  secret_key = params.fetch("secretKey")
  raise "secretKey must be at least #{MINIMUM_SECRET_KEY_BYTES} bytes" if secret_key.bytesize < MINIMUM_SECRET_KEY_BYTES

  request_b64 = base64url_encode(stable_json(params["request"] || {}))
  payload = [
    params["realm"] || "",
    params["method"] || "",
    params["intent"] || "",
    request_b64,
    params["expires"] || "",
    params["digest"] || ""
  ]
  header = params["header"]
  payload << header if header && !header.casecmp?("Authorization")
  payload << (params["opaque"] || "")
  payload = payload.join("|")
  digest = OpenSSL::HMAC.digest("SHA256", secret_key.encode("UTF-8"), payload.encode("UTF-8"))
  base64url_encode(digest)
end

def challenge_to_h(challenge)
  result = {
    id: challenge.id,
    realm: challenge.realm,
    method: challenge.method,
    intent: challenge.intent,
    request: challenge.request
  }
  result[:expires] = challenge.expires unless challenge.expires.nil?
  result[:description] = challenge.description unless challenge.description.nil?
  result[:digest] = challenge.digest unless challenge.digest.nil?
  result[:opaque] = wire_opaque(challenge.opaque) unless challenge.opaque.nil?
  result
end

# mpp-rb decodes a challenge's opaque into a Hash; the conformance ABI carries
# its wire form (base64url of the sorted compact JSON), as mppx sends it.
def wire_opaque(opaque)
  opaque.is_a?(Hash) ? base64url_encode(stable_json(opaque)) : opaque
end

# Mpp::Challenge takes opaque as the decoded Hash it encodes itself.
def opaque_from_wire(opaque)
  return opaque unless opaque.is_a?(String)

  JSON.parse(base64url_decode(opaque))
end

def credential_to_h(credential)
  challenge = credential.challenge
  request = JSON.parse(base64url_decode(challenge.request))
  challenge_hash = {
    id: challenge.id,
    realm: challenge.realm,
    method: challenge.method,
    intent: challenge.intent,
    request: request
  }
  challenge_hash[:expires] = challenge.expires unless challenge.expires.nil?
  challenge_hash[:digest] = challenge.digest unless challenge.digest.nil?
  challenge_hash[:opaque] = wire_opaque(challenge.opaque) unless challenge.opaque.nil?

  result = {
    challenge: challenge_hash,
    payload: credential.payload
  }
  result[:source] = credential.source unless credential.source.nil?
  result
end

def receipt_to_h(receipt)
  result = {
    status: receipt.status,
    timestamp: receipt.timestamp.utc.iso8601,
    reference: receipt.reference
  }
  result[:method] = receipt.method unless receipt.method.nil? || receipt.method.empty?
  result[:externalId] = receipt.external_id unless receipt.external_id.nil?
  result[:extra] = receipt.extra unless receipt.extra.nil?
  result
end

def challenge_from_h(data)
  Mpp::Challenge.new(
    id: data.fetch("id"),
    method: data.fetch("method"),
    intent: data.fetch("intent"),
    request: data.fetch("request", {}),
    realm: data.fetch("realm", ""),
    request_b64: base64url_encode(stable_json(data.fetch("request", {}))),
    digest: data["digest"],
    expires: data["expires"],
    description: data["description"],
    opaque: opaque_from_wire(data["opaque"])
  )
end

def echo_from_challenge_h(data)
  request = data.fetch("request", {})
  Mpp::ChallengeEcho.new(
    id: data.fetch("id", ""),
    realm: data.fetch("realm", ""),
    method: data.fetch("method", ""),
    intent: data.fetch("intent", ""),
    request: base64url_encode(stable_json(request)),
    expires: data["expires"],
    digest: data["digest"],
    opaque: data["opaque"]
  )
end

OP_TO_COMMAND = {
  "challenge.parse" => "parse-www-authenticate",
  "challenge.format" => "format-www-authenticate",
  "credential.parse" => "parse-authorization",
  "credential.format" => "format-authorization",
  "receipt.parse" => "parse-receipt",
  "receipt.format" => "format-receipt",
  "base64url.encode" => "base64url-encode",
  "base64url.decode" => "base64url-decode",
  "challenge.id" => "generate-challenge-id",
  "tempo.fee_payer.cosign" => "cosign-tempo-fee-payer",
  "stripe.external_id_binding" => "verify-stripe-external-id-binding",
  "stripe.charge.verify" => "verify-stripe-charge",
  "tempo.receipt.verify" => "verify-tempo-receipt",
  "tempo.receipt.verify_sequence" => "verify-tempo-receipt-sequence",
  "tempo.charge.credential" => "create-tempo-charge-credential",
  "tempo.charge.credential_node" => "create-tempo-charge-credential-node"
}.freeze

def command_input_for_request(op, input)
  return input.fetch("header") if op.end_with?(".parse")
  return input.fetch("text") if op.start_with?("base64url.")

  JSON.generate(input)
end

def response_value_for_operation(op, result)
  return {header: result} if op.end_with?(".format")
  return {text: result} if op.start_with?("base64url.")
  return {id: result} if op == "challenge.id"

  result
end

def uint_value(value)
  return (1 << 256) - 1 if value == "max"
  return Time.now.to_i + Integer(value.delete_prefix("now+")) if value.to_s.start_with?("now+")
  Integer(value)
end

def build_tempo_call(data)
  Mpp::Methods::Tempo::Transaction::Call.new(
    to: data.fetch("to"),
    value: uint_value(data.fetch("value")),
    data: data.fetch("data")
  )
end

def build_fee_payer_envelope(input)
  payer = Mpp::Methods::Tempo::Account.from_key(input.fetch("payerPrivateKey"))
  tx_data = input.fetch("transaction")
  tx = Mpp::Methods::Tempo::Transaction::SignedTransaction.new(
    chain_id: uint_value(tx_data.fetch("chainId")),
    max_priority_fee_per_gas: uint_value(tx_data.fetch("maxPriorityFeePerGas")),
    max_fee_per_gas: uint_value(tx_data.fetch("maxFeePerGas")),
    gas_limit: uint_value(tx_data.fetch("gasLimit")),
    calls: tx_data.fetch("calls").map { |call| build_tempo_call(call) },
    access_list: tx_data.fetch("accessList"),
    nonce_key: uint_value(tx_data.fetch("nonceKey")),
    nonce: uint_value(tx_data.fetch("nonce")),
    valid_before: uint_value(tx_data.fetch("validBefore")),
    valid_after: nil,
    fee_token: tx_data["feeToken"],
    sender_signature: nil,
    fee_payer_signature: Mpp::Methods::Tempo::Transaction::EMPTY_SIGNATURE,
    sender_address: payer.address,
    tempo_authorization_list: [],
    key_authorization: nil
  )
  sender_signature = payer.sign_hash(tx.signature_hash)
  "0x#{Mpp::Methods::Tempo::FeePayer.encode(tx.with(sender_signature: sender_signature)).unpack1("H*")}"
end

def decode_cosigned_fee_payer(raw_tx)
  bytes = [raw_tx.delete_prefix("0x")].pack("H*")
  raise "Expected 0x76 signed transaction" unless bytes.getbyte(0) == 0x76

  decoded = RLP.decode(bytes[1..])
  fee_payer_signature = decoded[11]
  {
    type: "0x76",
    feeToken: "0x#{decoded[10].unpack1("H*")}",
    feePayerSignaturePresent: fee_payer_signature.is_a?(Array) &&
      fee_payer_signature.length == 3 &&
      fee_payer_signature.all? { |part| part.is_a?(String) } &&
      fee_payer_signature[1..].all? { |part| !part.empty? },
    accessListLength: decoded[5].length,
    callCount: decoded[4].length
  }
end

def cosign_tempo_fee_payer(input)
  fee_payer = Mpp::Methods::Tempo::Account.from_key(input.fetch("feePayerPrivateKey"))
  intent = Mpp::Methods::Tempo::ChargeIntent.new
  Mpp::Methods::Tempo.tempo(intents: {"charge" => intent}, fee_payer: fee_payer)
  request = Mpp::Methods::Tempo::Schemas::ChargeRequest.from_hash(input.fetch("request"))
  challenge = input["challenge"] ? echo_from_challenge_h(input.fetch("challenge")) : nil
  raw_tx = build_fee_payer_envelope(input)
  signed_raw, = intent.send(
    :cosign_as_fee_payer,
    raw_tx,
    input.fetch("feeToken"),
    request: request,
    challenge: challenge
  )
  success(decode_cosigned_fee_payer(signed_raw))
rescue Mpp::VerificationError => e
  error(e.message, "verification_error")
end

class ConformanceStripeClient
  def initialize(input)
    @input = input
  end

  def v1
    Struct.new(:payment_intents).new(ConformancePaymentIntents.new(@input))
  end
end

class ConformancePaymentIntents
  def initialize(input)
    @input = input
  end

  def create(params, _opts)
    raise "Unexpected shared_payment_granted_token" unless params[:shared_payment_granted_token] == @input.fetch("payload").fetch("spt")

    payment_intent = @input.fetch("paymentIntent")
    headers = payment_intent["replayed"] ? {"idempotent-replayed" => "true"} : {}
    last_response = Struct.new(:headers).new(headers)
    Struct.new(:id, :status, :last_response).new(
      payment_intent.fetch("id"),
      payment_intent.fetch("status"),
      last_response
    )
  end
end

def verify_stripe_external_id_binding(input)
  require "mpp/methods/stripe"
  require "mpp/server"

  secret_key = "conformance-stripe-secret-key-32"
  realm = "conformance.local"
  expires = "2099-01-29T12:05:30Z"
  challenge = Mpp::Challenge.create(
    secret_key: secret_key,
    realm: realm,
    method: "stripe",
    intent: "charge",
    request: input.fetch("request"),
    expires: expires
  )
  credential = Mpp::Credential.new(challenge: challenge.to_echo, payload: input.fetch("payload"))
  intent = Mpp::Methods::Stripe::ChargeIntent.new(
    secret_key: "sk_test_conformance",
    client: ConformanceStripeClient.new(input)
  )

  verified = Mpp::Server::Verify.verify_or_challenge(
    authorization: credential.to_authorization,
    intent: intent,
    request: input.fetch("request"),
    realm: realm,
    secret_key: secret_key,
    method: "stripe",
    expires: expires
  )
  return {ok: false, errorType: "invalid_challenge"} if verified.is_a?(Mpp::Challenge)

  _credential, receipt = verified
  receipt_payload = {
    status: receipt.status,
    method: receipt.method,
    timestamp: "2026-01-29T12:00:30Z",
    reference: receipt.reference
  }
  receipt_payload[:externalId] = receipt.external_id unless receipt.external_id.nil?
  {ok: true, receipt: receipt_payload}
rescue Mpp::InvalidChallengeError
  {ok: false, errorType: "invalid_challenge"}
rescue Mpp::VerificationError, Mpp::PaymentError, StandardError
  {ok: false, errorType: "verification_failed"}
end

# Stand-in Stripe API for stripe.charge.verify: records every PaymentIntent
# create and answers it from the vector's paymentIntent fixture, marking a
# create that repeats an earlier idempotency key as replayed, as Stripe does.
# Any other Stripe call is recorded in unexpected_call: the SDK wraps errors
# raised here into VerificationError, so the fault is checked after the run
# and a broken setup is not mistaken for a rejected credential.
class ConformanceStripeChargeClient
  attr_reader :calls, :unexpected_call

  def initialize(payment_intent)
    @payment_intent = payment_intent
    @calls = []
    @seen_keys = {}
    @unexpected_call = nil
  end

  def v1
    StripeChargeStub.new(self, "v1", {"payment_intents" => StripeChargeStub.new(self, "v1.payment_intents", {})})
  end

  def create_payment_intent(params, opts)
    opts ||= {}
    @calls << {params: params, opts: opts}
    key = opts[:idempotency_key]
    repeated = !key.nil? && @seen_keys.key?(key)
    @seen_keys[key] = true unless key.nil?
    headers = (@payment_intent["replayed"] || repeated) ? {"idempotent-replayed" => "true"} : {}
    Struct.new(:id, :status, :last_response).new(
      @payment_intent.fetch("id"),
      @payment_intent.fetch("status"),
      Struct.new(:headers).new(headers)
    )
  end

  def record_unexpected(call)
    @unexpected_call ||= call
    raise "unexpected Stripe call #{call}"
  end

  # One level of the Stripe client: serves its children and, under
  # payment_intents, create; everything else is an unexpected call.
  class StripeChargeStub < BasicObject
    def initialize(client, path, children)
      @client = client
      @path = path
      @children = children
    end

    def respond_to?(name, _include_private = false)
      @children.key?(name.to_s) || (@path == "v1.payment_intents" && name.to_s == "create")
    end

    def method_missing(name, *args, **_kwargs)
      return @children.fetch(name.to_s) if @children.key?(name.to_s)
      return @client.create_payment_intent(args[0], args[1]) if @path == "v1.payment_intents" && name.to_s == "create"

      @client.record_unexpected("#{@path}.#{name}")
    end

    def respond_to_missing?(name, include_private = false)
      respond_to?(name, include_private)
    end
  end
end

# Parameters compared across SDKs, as Stripe's form encoding sends them.
REPORTED_PAYMENT_INTENT_PARAMS = %w[
  amount currency confirm shared_payment_granted_token application_fee_amount on_behalf_of transfer_group
].freeze

def normalize_payment_intent_create(params, opts, challenge_id, spt)
  params = params.transform_keys(&:to_s)
  call = {}
  REPORTED_PAYMENT_INTENT_PARAMS.each { |key| call[key] = params[key].to_s unless params[key].nil? }
  transfer_data = params["transfer_data"]
  if transfer_data.is_a?(Hash)
    call["transfer_data"] = transfer_data.transform_keys(&:to_s).reject { |_, value| value.nil? }.transform_values(&:to_s)
  end
  stripe_account = opts[:stripe_account] || opts["stripe_account"]
  call["stripeAccount"] = stripe_account unless stripe_account.nil?
  key = (opts[:idempotency_key] || opts["idempotency_key"]).to_s
  call["idempotencyKey"] = {
    "bindsChallengeId" => !key.empty? && key.include?(challenge_id),
    "bindsSpt" => !key.empty? && spt.is_a?(String) && !spt.empty? && key.include?(spt)
  }
  call
end

# Verifies a Stripe charge credential through Mpp::Server::Verify.verify_or_challenge,
# the server path a request takes: the route issues its challenge for a request
# without a credential, and the credential answers it (or one re-signed with the
# vector's changed fields, or carrying a tampered id). It is presented attempts
# times to the same intent and stand-in Stripe. mpp-rb has no server-side Connect
# settlement option, so input.connect is not applied (Connect scenarios exclude ruby).
def verify_stripe_charge(input)
  require "mpp/methods/stripe"
  require "mpp/server"

  secret_key = "conformance-stripe-secret-32-bytes-min"
  realm = "conformance.local"
  expires = "2099-01-29T12:05:30Z"
  request = Marshal.load(Marshal.dump(input.fetch("request")))
  details = request["methodDetails"].is_a?(Hash) ? request["methodDetails"] : {}
  details["networkId"] ||= "conformance"
  details["paymentMethodTypes"] ||= ["card"]
  request["methodDetails"] = details

  stripe = ConformanceStripeChargeClient.new(input.fetch("paymentIntent"))
  intent = Mpp::Methods::Stripe::ChargeIntent.new(secret_key: "sk_test_conformance", client: stripe)
  verify = lambda do |authorization|
    Mpp::Server::Verify.verify_or_challenge(
      authorization: authorization,
      intent: intent,
      request: request,
      realm: realm,
      secret_key: secret_key,
      method: "stripe",
      expires: expires
    )
  end

  issued = verify.call(nil)
  return error("route answered #{issued.class} without a credential") unless issued.is_a?(Mpp::Challenge)

  changes = input["challenge"] || {}
  signed = if changes.key?("intent") || changes.key?("expires") || changes.key?("request")
    Mpp::Challenge.create(
      secret_key: secret_key,
      realm: issued.realm,
      method: issued.method,
      intent: changes.fetch("intent", issued.intent),
      request: changes.fetch("request", issued.request),
      expires: changes.fetch("expires", issued.expires),
      digest: issued.digest,
      description: issued.description,
      meta: issued.opaque,
      header: issued.header
    )
  else
    issued
  end
  echo = signed.to_echo
  if changes.key?("id")
    # A tampered id replaces the issued one without re-signing.
    echo = Mpp::ChallengeEcho.new(
      id: changes.fetch("id"), realm: echo.realm, method: echo.method, intent: echo.intent,
      request: echo.request, expires: echo.expires, digest: echo.digest, opaque: echo.opaque, header: echo.header
    )
  end
  payload = input.fetch("payload")
  authorization = Mpp::Credential.new(challenge: echo, payload: payload).to_authorization

  results = Array.new(input.fetch("attempts", 1)) do
    verified = verify.call(authorization)
    # verify_or_challenge answers a rejected challenge with a fresh one.
    next {ok: false} if verified.is_a?(Mpp::Challenge)

    _credential, receipt = verified
    receipt_payload = {
      status: receipt.status,
      method: receipt.method,
      timestamp: "2026-01-29T12:00:30Z",
      reference: receipt.reference
    }
    receipt_payload[:externalId] = receipt.external_id unless receipt.external_id.nil?
    {ok: true, receipt: receipt_payload}
  rescue Mpp::VerificationError, Mpp::PaymentError
    # mpp-rb's rejections: verification failed, action required, replayed
    # (idempotent-replayed), invalid challenge. Other errors are setup faults.
    {ok: false}
  end
  return error("stand-in Stripe received #{stripe.unexpected_call}") if stripe.unexpected_call

  # A repeated create with the same parameters and idempotency key is one
  # PaymentIntent to Stripe.
  payment_intents = {}
  stripe.calls.each do |call|
    normalized = normalize_payment_intent_create(call[:params], call[:opts], echo.id, payload["spt"])
    payment_intents[[normalized, call[:opts][:idempotency_key]]] ||= normalized
  end
  success({results: results, paymentIntents: payment_intents.values})
end

# Serves eth_chainId and, for its own transactionHash only, the receipt
# fixture; eth_getTransactionByHash returns null, as the fixture has no
# transaction body. Any other call is recorded in unexpected_call so a broken
# setup is not mistaken for a rejected credential.
class ConformanceTempoRpcServer
  attr_reader :unexpected_call

  def initialize(receipt, chain_id)
    @receipt = receipt
    @chain_id = chain_id
    @unexpected_call = nil
    @server = TCPServer.new("127.0.0.1", 0)
    @thread = Thread.new { serve }
  end

  def url
    "http://127.0.0.1:#{@server.addr[1]}"
  end

  def close
    @thread.kill
    @server.close
  end

  private

  def serve
    loop do
      socket = @server.accept
      begin
        handle(socket)
      ensure
        socket.close
      end
    end
  end

  def handle(socket)
    content_length = 0
    socket.gets
    while (line = socket.gets) && line != "\r\n"
      name, value = line.split(":", 2)
      content_length = Integer(value.strip) if name.casecmp?("content-length")
    end
    raw = socket.read(content_length)
    body = JSON.generate(answer(raw))
    socket.write("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n" \
      "Content-Length: #{body.bytesize}\r\nConnection: close\r\n\r\n#{body}")
  end

  def answer(raw)
    request = begin
      JSON.parse(raw.to_s)
    rescue JSON::ParserError
      nil
    end
    unless request.is_a?(Hash)
      @unexpected_call ||= "undecodable JSON-RPC request: #{raw}"
      return {jsonrpc: "2.0", id: nil, error: {code: -32700, message: "parse error"}}
    end

    response = {jsonrpc: "2.0", id: request["id"]}
    case request["method"]
    when "eth_chainId"
      response.merge(result: "0x#{@chain_id.to_s(16)}")
    when "eth_getTransactionReceipt"
      requested = Array(request["params"]).first
      if requested.is_a?(String) && requested.casecmp?(@receipt["transactionHash"].to_s)
        response.merge(result: @receipt)
      else
        response.merge(error: {code: -32000, message: "receipt not found for transaction hash"})
      end
    when "eth_getTransactionByHash"
      response.merge(result: nil)
    else
      @unexpected_call ||= "unexpected JSON-RPC method #{request["method"]}"
      response.merge(error: {code: -32601, message: "unexpected method #{request["method"]}"})
    end
  end
end

# store is the charge's replay store; pass one to share it across verifications.
def verify_tempo_receipt(input, store = Mpp::MemoryStore.new)
  credential_data = input.fetch("credential")
  challenge_data = credential_data.fetch("challenge")
  credential = Mpp::Credential.new(
    challenge: echo_from_challenge_h(challenge_data),
    payload: credential_data.fetch("payload"),
    source: credential_data["source"]
  )
  rpc = ConformanceTempoRpcServer.new(input.fetch("receipt"), input.fetch("rpcChainId", 4217))
  begin
    intent = Mpp::Methods::Tempo::ChargeIntent.new(rpc_url: rpc.url, store: store)
    receipt = intent.verify(credential, challenge_data.fetch("request", {}))
  rescue StandardError => e
    failure = e
  ensure
    rpc.close
  end
  # A call the fake RPC could not serve means the setup is broken, so the
  # outcome, even a rejection, says nothing about the SDK.
  return error("fake RPC received #{rpc.unexpected_call}", "unknown_error") if rpc.unexpected_call
  raise failure if failure

  success({status: receipt.status, reference: receipt.reference})
rescue Mpp::VerificationError => e
  error(e.message, "verification_error")
end

# Verifies hash credentials in order with one store, as one server keeps one
# accepted-transfer record across requests. A rejection is a step result; any
# other failure fails the whole run.
def verify_tempo_receipt_sequence(input)
  store = Mpp::MemoryStore.new
  results = []
  input.fetch("steps").each do |step|
    outcome = verify_tempo_receipt(step, store)
    if outcome[:success]
      results << {ok: true, value: outcome[:result]}
    elsif outcome[:error_type] == "verification_error"
      results << {ok: false, errorType: "verification_error"}
    else
      return outcome
    end
  end
  success({results: results})
end

# The fixed payer key tempo.charge.credential signs with
# (address 0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266).
TEMPO_CLIENT_PRIVATE_KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"

# A node that answers only eth_chainId, with the challenge's chain ID. Every
# other call is answered with an error and recorded in first_call: the client
# needed the chain for its credential.
class ConformanceChainIdRpcServer
  attr_reader :first_call

  def initialize(chain_id)
    @chain_id = chain_id
    @first_call = nil
    @server = TCPServer.new("127.0.0.1", 0)
    @thread = Thread.new { serve }
  end

  def url
    "http://127.0.0.1:#{@server.addr[1]}"
  end

  def close
    @thread.kill
    @server.close
  end

  private

  def serve
    loop do
      socket = @server.accept
      begin
        handle(socket)
      ensure
        socket.close
      end
    end
  end

  def handle(socket)
    content_length = 0
    socket.gets
    while (line = socket.gets) && line != "\r\n"
      name, value = line.split(":", 2)
      content_length = Integer(value.strip) if name.casecmp?("content-length")
    end
    body = JSON.generate(answer(socket.read(content_length)))
    socket.write("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n" \
      "Content-Length: #{body.bytesize}\r\nConnection: close\r\n\r\n#{body}")
  end

  def answer(raw)
    request = begin
      JSON.parse(raw.to_s)
    rescue JSON::ParserError
      nil
    end
    request = {} unless request.is_a?(Hash)
    response = {jsonrpc: "2.0", id: request["id"]}
    if request["method"] == "eth_chainId" && @chain_id
      return response.merge(result: "0x#{@chain_id.to_s(16)}")
    end

    @first_call ||= request["method"] || "unknown method"
    response.merge(error: {code: -32603, message: "no node: #{request["method"]}"})
  end
end

# mpp-rb's client resolves a known challenge chain ID (Tempo mainnet,
# Moderato) to its public RPC URL, replacing the configured one. This sends
# every JSON-RPC call the SDK makes to the fake node instead, and records the
# URL the SDK chose, so the adapter never reaches a network. It changes where
# the call goes, not which calls the SDK makes.
module ConformanceRpcRedirect
  class << self
    attr_accessor :target, :requested_urls
  end

  def call(rpc_url, method, params, client: nil)
    target = ConformanceRpcRedirect.target
    return super unless target

    (ConformanceRpcRedirect.requested_urls ||= []) << rpc_url
    super(target, method, params, client: client)
  end
end
Mpp::Methods::Tempo::Rpc.singleton_class.prepend(ConformanceRpcRedirect)

# Writes a 65-byte signature's recovery byte as 27 or 28, so SDKs that encode
# it as 0 or 1 compare equal.
def normalize_signature_v(signature)
  return signature unless signature.is_a?(String) && signature.length == 132 && signature.start_with?("0x")

  v = Integer(signature[130, 2], 16)
  return signature if v > 1

  signature[0, 130] + format("%02x", v + 27)
end

# Builds the credential mpp-rb's client sends for a challenge, the way
# Mpp::Client::Transport answers a 402: create_credential(challenge) with no
# mode, so the SDK picks the credential type itself.
def create_tempo_charge_credential(input)
  challenge_data = input.fetch("challenge")
  challenge = challenge_from_h(challenge_data)
  method_details = challenge_data.fetch("request", {})["methodDetails"]
  chain_id = method_details.is_a?(Hash) ? method_details["chainId"] : nil
  chain_id = begin
    chain_id.nil? ? nil : Integer(chain_id)
  rescue ArgumentError, TypeError
    nil
  end

  rpc = ConformanceChainIdRpcServer.new(chain_id)
  ConformanceRpcRedirect.target = rpc.url
  ConformanceRpcRedirect.requested_urls = []
  begin
    method = Mpp::Methods::Tempo::TempoMethod.new(
      account: Mpp::Methods::Tempo::Account.from_key(TEMPO_CLIENT_PRIVATE_KEY),
      rpc_url: rpc.url
    )
    credential = method.create_credential(challenge)
  rescue StandardError => e
    failure = e
  ensure
    ConformanceRpcRedirect.target = nil
    rpc.close
  end

  if rpc.first_call
    urls = ConformanceRpcRedirect.requested_urls.uniq.join(", ")
    return error("client needed the chain (#{rpc.first_call}, requested at #{urls}): #{failure&.message}",
      "unsupported_operation")
  end
  return error(failure.message, "generation_error") if failure

  payload = credential.payload.to_h.transform_keys(&:to_s)
  payload["signature"] = normalize_signature_v(payload["signature"]) if payload.key?("signature")
  value = {payload: payload}
  source = credential.source
  value[:source] = source.sub(/0x[0-9a-fA-F]{40}\z/) { |address| address.downcase } if source
  success(value)
end

# Builds the credential mpp-rb's client sends for a challenge against the
# local Tempo node at rpcUrl; the runner decodes the transaction it signed or
# broadcast.
def create_tempo_charge_credential_node(input)
  challenge = challenge_from_h(input.fetch("challenge"))
  policy = input.fetch("policy", {})
  # mpp-rb's client checks expected recipients, but has no amount cap or
  # client-side currency check.
  unsupported = policy.keys - ["recipients"]
  return error("mpp-rb has no client option for #{unsupported.join(", ")}", "unsupported_operation") if unsupported.any?

  method = Mpp::Methods::Tempo::TempoMethod.new(
    account: Mpp::Methods::Tempo::Account.from_key(TEMPO_CLIENT_PRIVATE_KEY),
    rpc_url: input.fetch("rpcUrl"),
    expected_recipients: policy["recipients"]
  )
  credential = method.create_credential(challenge)
  value = {payload: credential.payload.to_h.transform_keys(&:to_s)}
  source = credential.source
  value[:source] = source.sub(/0x[0-9a-fA-F]{40}\z/) { |address| address.downcase } if source
  success(value)
rescue StandardError => e
  error(e.message, "generation_error")
end

def run_adapter_request(request)
  op = request.fetch("op")
  input = request.fetch("input")
  command = OP_TO_COMMAND[op]
  return adapter_error("Unknown operation: #{op}", "unsupported_operation") unless command

  begin
    result = run_command(command, command_input_for_request(op, input))
  rescue StandardError => e
    return adapter_error(e.message, error_type_for_command(command))
  end
  return adapter_error(result[:error], result[:error_type]) unless result[:success]

  adapter_success(response_value_for_operation(op, result[:result]))
end

def error_type_for_command(command)
  if command.start_with?("parse-")
    "parse_error"
  elsif command.start_with?("format-")
    "format_error"
  elsif command.start_with?("base64url-")
    "encoding_error"
  elsif command.start_with?("generate-")
    "generation_error"
  elsif command.start_with?("verify-")
    "verification_error"
  else
    "unknown_error"
  end
end

def run_command(command, input)
  case command
  when "parse-www-authenticate"
    success(challenge_to_h(Mpp::Challenge.from_www_authenticate(input)))
  when "parse-authorization"
    success(credential_to_h(Mpp::Credential.from_authorization(input)))
  when "parse-receipt"
    success(receipt_to_h(Mpp::Receipt.from_payment_receipt(input)))
  when "format-www-authenticate"
    data = JSON.parse(input)
    raise ArgumentError, "id must not be empty" if data.fetch("id", "").empty?
    success(challenge_from_h(data).to_www_authenticate(data.fetch("realm", "")))
  when "format-authorization"
    data = JSON.parse(input)
    credential = Mpp::Credential.new(
      challenge: echo_from_challenge_h(data.fetch("challenge", {})),
      payload: data.fetch("payload", {}),
      source: data["source"]
    )
    success(credential.to_authorization)
  when "format-receipt"
    data = JSON.parse(input)
    receipt = Mpp::Receipt.new(
      status: data.fetch("status"),
      timestamp: Time.iso8601(data.fetch("timestamp")),
      reference: data.fetch("reference"),
      method: data.fetch("method", ""),
      external_id: data["externalId"],
      extra: data["extra"]
    )
    success(receipt.to_payment_receipt)
  when "base64url-encode"
    success(base64url_encode(input))
  when "base64url-decode"
    decoded = base64url_decode(input).force_encoding("UTF-8")
    raise ArgumentError, "decoded value is not valid UTF-8" unless decoded.valid_encoding?
    success(decoded)
  when "generate-challenge-id"
    success(generate_conformance_challenge_id(JSON.parse(input)))
  when "cosign-tempo-fee-payer"
    cosign_tempo_fee_payer(JSON.parse(input))
  when "verify-stripe-external-id-binding"
    success(verify_stripe_external_id_binding(JSON.parse(input)))
  when "verify-stripe-charge"
    verify_stripe_charge(JSON.parse(input))
  when "verify-tempo-receipt"
    verify_tempo_receipt(JSON.parse(input))
  when "verify-tempo-receipt-sequence"
    verify_tempo_receipt_sequence(JSON.parse(input))
  when "create-tempo-charge-credential"
    create_tempo_charge_credential(JSON.parse(input))
  when "create-tempo-charge-credential-node"
    create_tempo_charge_credential_node(JSON.parse(input))
  else
    error("Unknown command: #{command}")
  end
end

command = ARGV.fetch(0, nil)
unless command
  begin
    emit(run_adapter_request(JSON.parse(STDIN.read)))
  rescue StandardError => e
    emit(adapter_error(e.message))
  end
  exit
end

begin
  result = run_command(command, STDIN.read.strip)
  emit(result) if result
rescue StandardError => e
  emit(error(e.message, error_type_for_command(command)))
end
