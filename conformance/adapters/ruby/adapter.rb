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
  "tempo.receipt.verify" => "verify-tempo-receipt",
  "tempo.receipt.verify_sequence" => "verify-tempo-receipt-sequence"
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
  when "verify-tempo-receipt"
    verify_tempo_receipt(JSON.parse(input))
  when "verify-tempo-receipt-sequence"
    verify_tempo_receipt_sequence(JSON.parse(input))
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
