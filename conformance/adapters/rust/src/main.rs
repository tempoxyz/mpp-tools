use mpp::client::{send_with_exchange, Exchange, FlowError, HttpError, PaymentProvider};
use mpp::protocol::core::{
    base64url_decode, base64url_encode, format_authorization, format_receipt,
    format_www_authenticate, parse_authorization, parse_receipt, parse_www_authenticate,
    Base64UrlJson, ChallengeEcho, PaymentChallenge, PaymentCredential, Receipt,
};
use mpp::MppError;
use serde::{de::DeserializeOwned, Serialize};
use serde_json::{json, Value};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

mod http_server;
mod server_verify;
mod session_lifecycle;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        handle_adapter_request();
        return;
    }

    let command = &args[1];
    let mut input = String::new();
    if io::stdin().read_to_string(&mut input).is_err() {
        print_error("Failed to read stdin", "unknown_error");
        return;
    }
    let input = input.trim();
    match command.as_str() {
        "parse-www-authenticate" => handle_parse_www_authenticate(input),
        "parse-authorization" => handle_parse_authorization(input),
        "parse-receipt" => handle_parse_receipt(input),
        "format-www-authenticate" => handle_format_www_authenticate(input),
        "format-authorization" => handle_format_authorization(input),
        "format-receipt" => handle_format_receipt(input),
        "base64url-encode" => handle_base64url_encode(input),
        "base64url-decode" => handle_base64url_decode(input),
        "generate-challenge-id" => handle_generate_challenge_id(input),
        "tempo-proof-typed-data" => handle_tempo_proof_typed_data(input),
        _ => print_error(&format!("Unknown command: {}", command), "unknown_error"),
    }
}

fn print_success<T: serde::Serialize>(result: T) {
    let output = serde_json::json!({
        "success": true,
        "result": result
    });
    println!("{}", serde_json::to_string(&output).unwrap());
}

fn print_error(message: &str, error_type: &str) {
    let output = serde_json::json!({
        "success": false,
        "error": message,
        "error_type": error_type
    });
    println!("{}", serde_json::to_string(&output).unwrap());
}

fn str_field(value: &Value, key: &str) -> String {
    value
        .get(key)
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string()
}

fn opt_str_field(value: &Value, key: &str) -> Option<String> {
    value
        .get(key)
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
}

fn opt_base64url_json_field(value: &Value, key: &str) -> Result<Option<Base64UrlJson>, String> {
    let Some(raw) = value.get(key) else {
        return Ok(None);
    };

    let opaque = match raw {
        Value::Null => return Ok(None),
        // The canonical value is the wire form (base64url JSON); keep it as is
        // so the header and the challenge id bind the same bytes.
        Value::String(text) => Base64UrlJson::from_raw(text.clone()),
        Value::Object(_) => Base64UrlJson::from_value(raw).map_err(|e| e.to_string())?,
        _ => return Err(format!("{} must be a string or object", key)),
    };

    Ok(Some(opaque))
}

// The conformance ABI carries opaque in its wire form, as the header has it.
fn opaque_to_json(opaque: &Base64UrlJson) -> Value {
    Value::String(opaque.raw().to_string())
}

// SDK checkout CI can add optional fields before the pinned release has them.
// Use the SDK's Serde representation instead of version-specific struct literals:
// mpp 0.11 ignores `header`, while newer SDKs preserve it (or default to None).
fn challenge_from_json<T: DeserializeOwned>(value: &Value) -> Result<T, String> {
    let request = Base64UrlJson::from_value(&value.get("request").cloned().unwrap_or(json!({})))
        .map_err(|e| e.to_string())?;
    let mut object = json!({
        "id": str_field(value, "id"),
        "realm": str_field(value, "realm"),
        "method": str_field(value, "method"),
        "intent": str_field(value, "intent"),
        "request": request,
    });
    // Pass optional fields through only when present, as they are, so the SDK
    // decides whether a value (such as null) is valid; mpp 0.24 rejects null.
    for key in ["expires", "description", "digest", "header"] {
        if let Some(field) = value.get(key) {
            object[key] = field.clone();
        }
    }
    match value.get("opaque") {
        Some(Value::Null) => object["opaque"] = Value::Null,
        Some(_) => {
            if let Some(opaque) = opt_base64url_json_field(value, "opaque")? {
                object["opaque"] = serde_json::to_value(opaque).map_err(|e| e.to_string())?;
            }
        }
        None => {}
    }
    serde_json::from_value(object).map_err(|e| e.to_string())
}

fn copy_header(value: &impl Serialize, object: &mut Value) -> Result<(), String> {
    let serialized = serde_json::to_value(value).map_err(|e| e.to_string())?;
    if let Some(header) = serialized.get("header").filter(|header| !header.is_null()) {
        object["header"] = header.clone();
    }
    Ok(())
}

fn challenge_to_json(challenge: &PaymentChallenge) -> Result<Value, String> {
    let request_decoded = challenge
        .request
        .decode_value()
        .map_err(|e| format!("Invalid JSON in request: {}", e))?;

    let mut obj = json!({
        "id": challenge.id,
        "realm": challenge.realm.as_str(),
        "method": challenge.method.as_str(),
        "intent": challenge.intent.as_str(),
        "request": request_decoded,
    });

    if let Some(ref expires) = challenge.expires {
        obj["expires"] = json!(expires);
    }
    if let Some(ref description) = challenge.description {
        obj["description"] = json!(description);
    }
    if let Some(ref digest) = challenge.digest {
        obj["digest"] = json!(digest);
    }
    if let Some(ref opaque) = challenge.opaque {
        obj["opaque"] = opaque_to_json(opaque);
    }

    copy_header(challenge, &mut obj)?;
    Ok(obj)
}

fn decode_request_string(request_b64: &str) -> Value {
    let bytes = match base64url_decode(request_b64) {
        Ok(b) => b,
        Err(_) => return json!({}),
    };
    serde_json::from_slice(&bytes).unwrap_or(json!({}))
}

fn credential_to_json(credential: &PaymentCredential) -> Result<Value, String> {
    let challenge_request_decoded = decode_request_string(credential.challenge.request.raw());

    let mut challenge_obj = json!({
        "id": credential.challenge.id,
        "realm": credential.challenge.realm,
        "method": credential.challenge.method,
        "intent": credential.challenge.intent,
        "request": challenge_request_decoded,
    });

    if let Some(ref expires) = credential.challenge.expires {
        challenge_obj["expires"] = json!(expires);
    }
    if let Some(ref digest) = credential.challenge.digest {
        challenge_obj["digest"] = json!(digest);
    }
    if let Some(ref opaque) = credential.challenge.opaque {
        challenge_obj["opaque"] = opaque_to_json(opaque);
    }
    copy_header(&credential.challenge, &mut challenge_obj)?;

    let mut obj = json!({
        "challenge": challenge_obj,
        "payload": credential.payload,
    });

    if let Some(ref source) = credential.source {
        obj["source"] = json!(source);
    }

    Ok(obj)
}

fn handle_parse_www_authenticate(input: &str) {
    match parse_www_authenticate(input) {
        Ok(challenge) => match challenge_to_json(&challenge) {
            Ok(json) => print_success(json),
            Err(e) => print_error(&e, "parse_error"),
        },
        Err(e) => print_error(&e.to_string(), "parse_error"),
    }
}

fn handle_parse_authorization(input: &str) {
    match parse_authorization(input) {
        Ok(credential) => match credential_to_json(&credential) {
            Ok(json) => print_success(json),
            Err(e) => print_error(&e, "parse_error"),
        },
        Err(e) => print_error(&e.to_string(), "parse_error"),
    }
}

fn handle_parse_receipt(input: &str) {
    match parse_receipt(input) {
        Ok(receipt) => print_success(receipt),
        Err(e) => print_error(&e.to_string(), "parse_error"),
    }
}

fn handle_format_www_authenticate(input: &str) {
    match serde_json::from_str::<Value>(input) {
        Ok(value) => {
            let id = str_field(&value, "id");
            if id.is_empty() {
                print_error("id must not be empty", "format_error");
                return;
            }
            let challenge: PaymentChallenge = match challenge_from_json(&value) {
                Ok(challenge) => challenge,
                Err(e) => {
                    print_error(&e, "format_error");
                    return;
                }
            };

            match format_www_authenticate(&challenge) {
                Ok(header) => print_success(header),
                Err(e) => print_error(&e.to_string(), "format_error"),
            }
        }
        Err(e) => print_error(&e.to_string(), "format_error"),
    }
}

fn handle_format_authorization(input: &str) {
    match serde_json::from_str::<Value>(input) {
        Ok(value) => {
            let challenge_val = value.get("challenge").cloned().unwrap_or(json!({}));
            let challenge_echo: ChallengeEcho = match challenge_from_json(&challenge_val) {
                Ok(challenge) => challenge,
                Err(e) => {
                    print_error(&e, "format_error");
                    return;
                }
            };

            let payload_val = value.get("payload").cloned().unwrap_or(json!({}));

            let credential = PaymentCredential {
                challenge: challenge_echo,
                payload: payload_val,
                source: opt_str_field(&value, "source"),
            };

            match format_authorization(&credential) {
                Ok(header) => print_success(header),
                Err(e) => print_error(&e.to_string(), "format_error"),
            }
        }
        Err(e) => print_error(&e.to_string(), "format_error"),
    }
}

fn handle_format_receipt(input: &str) {
    match serde_json::from_str::<Receipt>(input) {
        Ok(receipt) => match format_receipt(&receipt) {
            Ok(header) => print_success(header),
            Err(e) => print_error(&e.to_string(), "format_error"),
        },
        Err(e) => print_error(&e.to_string(), "format_error"),
    }
}

fn handle_base64url_encode(input: &str) {
    let encoded = base64url_encode(input.as_bytes());
    print_success(encoded);
}

fn handle_base64url_decode(input: &str) {
    match base64url_decode(input) {
        Ok(decoded) => match String::from_utf8(decoded) {
            Ok(s) => print_success(s),
            Err(e) => print_error(&e.to_string(), "encoding_error"),
        },
        Err(e) => print_error(&e.to_string(), "encoding_error"),
    }
}

fn handle_generate_challenge_id(input: &str) {
    match serde_json::from_str::<serde_json::Value>(input) {
        Ok(params) => {
            let secret_key = match params.get("secretKey").and_then(|v| v.as_str()) {
                Some(s) => s,
                None => {
                    print_error("Missing secretKey", "generation_error");
                    return;
                }
            };
            let realm = str_field(&params, "realm");
            let method = str_field(&params, "method");
            let intent = str_field(&params, "intent");
            let request = params
                .get("request")
                .cloned()
                .unwrap_or(serde_json::json!({}));
            let expires = opt_str_field(&params, "expires");
            let digest = opt_str_field(&params, "digest");
            let header = opt_str_field(&params, "header");
            let opaque = opt_str_field(&params, "opaque");

            let challenge_id_params = ChallengeIdParams {
                secret_key,
                realm: &realm,
                method: &method,
                intent: &intent,
                request: &request,
                expires: expires.as_deref(),
                digest: digest.as_deref(),
                header: header.as_deref(),
                opaque: opaque.as_deref(),
            };

            let id = match generate_conformance_challenge_id(challenge_id_params) {
                Ok(id) => id,
                Err(e) => {
                    print_error(&e.to_string(), "generation_error");
                    return;
                }
            };
            print_success(id);
        }
        Err(e) => print_error(&e.to_string(), "generation_error"),
    }
}

fn handle_tempo_proof_typed_data(input: &str) {
    match serde_json::from_str::<serde_json::Value>(input) {
        Ok(params) => {
            let chain_id = params.get("chainId").and_then(|v| v.as_u64()).unwrap_or(0);
            let account = str_field(&params, "account");
            let challenge_id = str_field(&params, "challengeId");
            let realm = str_field(&params, "realm");
            print_success(json!({
                "domain": {
                    "name": "MPP",
                    "version": "3",
                    "chainId": chain_id,
                },
                "types": {
                    "Proof": [
                        { "name": "account", "type": "address" },
                        { "name": "challengeId", "type": "string" },
                        { "name": "realm", "type": "string" },
                    ],
                },
                "primaryType": "Proof",
                "message": {
                    "account": account,
                    "challengeId": challenge_id,
                    "realm": realm,
                },
            }));
        }
        Err(e) => print_error(&e.to_string(), "generation_error"),
    }
}

fn print_adapter_success<T: serde::Serialize>(value: T) {
    println!(
        "{}",
        serde_json::to_string(&json!({ "ok": true, "value": value })).unwrap()
    );
}

fn print_adapter_error(message: &str, error_type: &str) {
    println!(
        "{}",
        serde_json::to_string(&json!({
            "ok": false,
            "error": { "type": error_type, "message": message },
        }))
        .unwrap()
    );
}

fn handle_adapter_request() {
    let mut input = String::new();
    if io::stdin().read_to_string(&mut input).is_err() {
        print_adapter_error("Failed to read stdin", "unknown_error");
        return;
    }
    let request: Value = match serde_json::from_str(&input) {
        Ok(value) => value,
        Err(e) => {
            print_adapter_error(&e.to_string(), "unknown_error");
            return;
        }
    };
    let op = request.get("op").and_then(|v| v.as_str()).unwrap_or("");
    let input_value = request.get("input").cloned().unwrap_or(json!({}));

    if op == "http.payment_request" {
        let calls = Arc::new(AtomicUsize::new(0));
        let mut response = match run_http_payment_request(&input_value, calls.clone()) {
            Ok(value) => json!({"ok": true, "value": value}),
            Err((kind, message)) => {
                json!({"ok": false, "error": {"type": kind, "message": message}})
            }
        };
        if input_value["observeCredentialCalls"] == true {
            response["credentialCalls"] = json!(calls.load(Ordering::Relaxed));
        }
        println!("{response}");
        return;
    }

    if op == "server.verify" {
        match server_verify::run(&input_value) {
            Ok(value) => print_adapter_success(value),
            Err(message) => print_adapter_error(&message, "verification_error"),
        }
        return;
    }

    if op == "http.server" {
        match http_server::HttpServer::start(&input_value).and_then(|server| {
            let url = server.url()?;
            let counters_url = server.counters_url()?;
            Ok((server, url, counters_url))
        }) {
            Ok((server, url, counters_url)) => {
                print_adapter_success(json!({ "url": url, "countersUrl": counters_url }));
                let _ = io::stdout().flush();
                server.serve();
            }
            Err(message) if message.starts_with(http_server::UNSUPPORTED) => {
                print_adapter_error(&message, "unsupported_operation")
            }
            Err(message) => print_adapter_error(&message, "http_error"),
        }
        return;
    }

    if op == "tempo.receipt.verify" {
        match run_tempo_receipt_verify(&input_value) {
            Ok(value) => print_adapter_success(value),
            Err((error_type, message)) => print_adapter_error(&message, error_type),
        }
        return;
    }

    if op == "mcp.credential.format" {
        let Ok(challenge) = challenge_from_json(&input_value["challenge"]) else {
            print_adapter_error("Cannot encode MCP challenge", "format_error");
            return;
        };
        let credential = PaymentCredential {
            challenge,
            payload: input_value["payload"].clone(),
            source: opt_str_field(&input_value, "source"),
        };
        let mut params = json!({});
        match mpp::mcp::try_attach_credential(&mut params, &credential) {
            Ok(()) => print_adapter_success(params["_meta"].take()),
            Err(_) => print_adapter_error("Cannot encode MCP Credential", "format_error"),
        }
        return;
    }

    if op == "tempo.receipt.verify_sequence" {
        match run_tempo_receipt_verify_sequence(&input_value) {
            Ok(value) => print_adapter_success(value),
            Err((error_type, message)) => print_adapter_error(&message, error_type),
        }
        return;
    }

    if op == "stripe.external_id_binding" {
        match run_stripe_external_id_binding(&input_value) {
            Ok(value) => print_adapter_success(value),
            Err((error_type, message)) => print_adapter_error(&message, error_type),
        }
        return;
    }

    if op == "stripe.charge.verify" {
        match run_stripe_charge_verify(&input_value) {
            Ok(value) => print_adapter_success(value),
            Err((error_type, message)) => print_adapter_error(&message, error_type),
        }
        return;
    }

    if op == "tempo.session.voucher_digest" {
        use mpp::protocol::methods::tempo::precompile_voucher_signing_hash_with_escrow;
        let digest = (|| {
            precompile_voucher_signing_hash_with_escrow(
                input_value.get("channelId")?.as_str()?.parse().ok()?,
                input_value
                    .get("cumulativeAmount")?
                    .as_str()?
                    .parse()
                    .ok()?,
                input_value.get("escrow")?.as_str()?.parse().ok()?,
                input_value.get("chainId")?.as_u64()?,
            )
            .ok()
        })();
        match digest {
            Some(hash) => print_adapter_success(hash),
            None => print_adapter_error("Invalid voucher input", "format_error"),
        }
        return;
    }

    if op == "tempo.session.channel_id" {
        use mpp::protocol::methods::tempo::compute_precompile_channel_id_with_escrow;
        let field = |name: &str| input_value.get(name)?.as_str();
        let id = (|| {
            if field("sessionProtocol") == Some("v1") {
                return Some(mpp::protocol::methods::tempo::compute_channel_id(
                    field("payer")?.parse().ok()?,
                    field("payee")?.parse().ok()?,
                    field("token")?.parse().ok()?,
                    field("salt")?.parse().ok()?,
                    field("authorizedSigner")?.parse().ok()?,
                    field("escrow")?.parse().ok()?,
                    input_value.get("chainId")?.as_u64()?,
                ));
            }
            Some(compute_precompile_channel_id_with_escrow(
                field("payer")?.parse().ok()?,
                field("payee")?.parse().ok()?,
                field("operator")?.parse().ok()?,
                field("token")?.parse().ok()?,
                field("salt")?.parse().ok()?,
                field("authorizedSigner")?.parse().ok()?,
                field("expiringNonceHash")?.parse().ok()?,
                field("escrow")?.parse().ok()?,
                input_value.get("chainId")?.as_u64()?,
            ))
        })();
        match id {
            Some(id) => print_adapter_success(id),
            None => print_adapter_error("Invalid channel descriptor", "format_error"),
        }
        return;
    }

    if op == "tempo.charge.credential" {
        match run_tempo_charge_credential(&input_value) {
            Ok(value) => print_adapter_success(value),
            Err((error_type, message)) => print_adapter_error(&message, error_type),
        }
        return;
    }

    if op == "tempo.session.lifecycle_node" {
        match session_lifecycle::run(&input_value, TEMPO_CLIENT_PRIVATE_KEY) {
            Ok(value) => print_adapter_success(value),
            Err(_) => print_adapter_error("Cannot run session lifecycle", "verification_error"),
        }
        return;
    }

    if op == "tempo.charge.credential_node" {
        match run_tempo_charge_credential_node(&input_value) {
            Ok(value) => print_adapter_success(value),
            Err((error_type, message)) => print_adapter_error(&message, error_type),
        }
        return;
    }
    if matches!(op, "tempo.charge.race_node" | "tempo.charge.server_node") {
        match run_tempo_charge_race_node(&input_value, op == "tempo.charge.server_node") {
            Ok(value) => print_adapter_success(value),
            Err((error_type, message)) => print_adapter_error(&message, error_type),
        }
        return;
    }

    if op == "tempo.charge.http_node" {
        println!("{}", run_tempo_charge_http_node(&input_value));
        return;
    }

    if op == "tempo.charge.validate_transaction" {
        match run_tempo_charge_validate_transaction(&input_value) {
            Ok(value) => print_adapter_success(value),
            Err((error_type, message)) => print_adapter_error(&message, error_type),
        }
        return;
    }

    if op == "tempo.proof.verify" {
        match run_tempo_proof_verify(&input_value) {
            Ok(value) => print_adapter_success(value),
            Err((error_type, message)) => print_adapter_error(&message, error_type),
        }
        return;
    }

    let Some(command) = legacy_command_for_operation(op) else {
        print_adapter_error(
            &format!("Unknown operation: {}", op),
            "unsupported_operation",
        );
        return;
    };
    let legacy_input = match legacy_input_for_operation(op, &input_value) {
        Ok(value) => value,
        Err(e) => {
            print_adapter_error(&e, "unknown_error");
            return;
        }
    };
    let result = run_legacy_command(command, &legacy_input, &[]);
    print_adapter_from_legacy(op, result);
}

#[derive(Clone)]
struct ConformancePaymentProvider {
    calls: Arc<AtomicUsize>,
    payload: Value,
    source: Option<String>,
}

impl PaymentProvider for ConformancePaymentProvider {
    fn supports(&self, method: &str, intent: &str) -> bool {
        method == "tempo" && intent == "charge"
    }

    async fn pay(&self, challenge: &PaymentChallenge) -> Result<PaymentCredential, MppError> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        Ok(PaymentCredential {
            challenge: challenge.to_echo(),
            source: self.source.clone(),
            payload: self.payload.clone(),
        })
    }
}

/// Sends the payment flow's requests, never following a redirect with a
/// `Payment-Authorization` credential.
///
/// The SDK's `Fetch` refuses `Payment-Authorization` challenges on a
/// caller-owned client, because the client may forward that header across a
/// redirect (reqwest strips only `Authorization`). Requests carrying it go out
/// on a client that does not follow redirects, so the flow can pay either
/// credential header, as mppx's fetch does. Every other request follows
/// redirects as before, so the flow still detects a redirect before the 402.
struct RedirectSafeExchange {
    client: reqwest::Client,
    no_redirect: reqwest::Client,
}

impl Exchange for RedirectSafeExchange {
    type Error = reqwest::Error;

    fn check_challenge(&self, challenge: &PaymentChallenge) -> Result<(), HttpError> {
        let header = challenge.credential_header();
        if header.eq_ignore_ascii_case("Authorization")
            || header.eq_ignore_ascii_case("Payment-Authorization")
        {
            Ok(())
        } else {
            Err(HttpError::UnsafeCredentialHeader)
        }
    }

    async fn send(
        &mut self,
        request: reqwest::Request,
    ) -> Result<reqwest::Response, reqwest::Error> {
        if request.headers().contains_key("payment-authorization") {
            self.no_redirect.execute(request).await
        } else {
            self.client.execute(request).await
        }
    }
}

/// Map a pay step's client policy onto mpp-rs's spending limits, as the
/// TypeScript golden adapter maps it onto mppx's: a `max_payment` limit per
/// allowed currency (a payment in any other asset is refused) and an
/// `authorize` hook for the rest. Both read only the Challenge's request and
/// expiry, never its description. No policy sets no limit.
fn spending_limits(policy: Option<&Value>) -> Result<mpp::client::spend::SpendingLimits, String> {
    use mpp::client::spend::{AssetLimit, SpendingLimits};
    let Some(policy) = policy.filter(|policy| !policy.is_null()) else {
        return Ok(SpendingLimits::new());
    };
    let strings = |name: &str| {
        policy.get(name).and_then(Value::as_array).map(|values| {
            values
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
    };
    let max_amount = policy
        .get("maxAmount")
        .and_then(Value::as_str)
        .map(|amount| {
            amount
                .parse::<u128>()
                .map_err(|_| format!("invalid policy maxAmount: {amount:?}"))
        })
        .transpose()?;
    let currencies = strings("currencies");
    let recipients = strings("recipients");
    let max_validity = policy.get("maxValiditySeconds").and_then(Value::as_i64);
    let mut limits = SpendingLimits::new();
    if let (Some(max), Some(currencies)) = (max_amount, &currencies) {
        limits = limits.max_payment(
            currencies
                .iter()
                .map(|currency| AssetLimit::new("tempo", currency.as_str(), max)),
        );
    }
    Ok(limits.authorize(move |requirement, challenge| {
        if max_amount.is_some_and(|max| requirement.amount > max) {
            return Err("amount over the limit".to_string());
        }
        if currencies
            .as_ref()
            .is_some_and(|currencies| !currencies.contains(&requirement.asset))
        {
            return Err("currency not allowed".to_string());
        }
        if let Some(recipients) = &recipients {
            let allowed = requirement
                .recipient
                .as_ref()
                .is_some_and(|recipient| recipients.contains(recipient));
            if !allowed {
                return Err("recipient not allowed".to_string());
            }
        }
        if let Some(seconds) = max_validity {
            // A Challenge without an expiry has an unbounded validity window.
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |elapsed| elapsed.as_secs() as i64);
            let latest = now.saturating_add(seconds);
            if !challenge
                .expires_at()
                .is_some_and(|expires| expires.unix_timestamp() <= latest)
            {
                return Err("validity window too long".to_string());
            }
        }
        Ok(())
    }))
}

/// Run an HTTP request through the SDK's 402 payment flow.
/// Returns `(error_type, message)` on failure.
fn run_http_payment_request(
    input: &Value,
    calls: Arc<AtomicUsize>,
) -> Result<Value, (&'static str, String)> {
    let http_err = |message: String| ("http_error", message);
    let field = |name: &str| {
        input
            .get(name)
            .and_then(Value::as_str)
            .ok_or_else(|| http_err(format!("missing {name}")))
    };
    let url = field("url")?;
    let method = field("method")?
        .parse::<reqwest::Method>()
        .map_err(|e| http_err(e.to_string()))?;
    let mode = field("mode")?;
    let payment = input.get("payment").cloned().unwrap_or(json!({}));
    let provider = match mode {
        "plain" => None,
        "payment" | "invalid_payload" => Some(ConformancePaymentProvider {
            calls,
            payload: payment.get("payload").cloned().unwrap_or(json!({})),
            source: payment
                .get("source")
                .and_then(Value::as_str)
                .map(str::to_owned),
        }),
        other => {
            return Err((
                "unsupported_operation",
                format!("Unsupported http.payment_request mode: {other}"),
            ))
        }
    };

    let limits = spending_limits(input.get("policy")).map_err(http_err)?;
    let provider =
        provider.map(|provider| mpp::client::spend::LimitedProvider::new(provider, limits));

    let client = reqwest::Client::new();
    let mut request = client.request(method, url);
    if let Some(headers) = input.get("headers").and_then(Value::as_object) {
        for (name, value) in headers {
            let value = value
                .as_str()
                .ok_or_else(|| http_err(format!("header {name} must be a string")))?;
            request = request.header(name, value);
        }
    }
    if let Some(body) = input.get("body").and_then(Value::as_str) {
        request = request.body(body.to_owned());
    }

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| http_err(e.to_string()))?;
    runtime.block_on(async move {
        let response = match provider {
            Some(provider) => {
                let request = request.build().map_err(|e| http_err(e.to_string()))?;
                let no_redirect = reqwest::Client::builder()
                    .redirect(reqwest::redirect::Policy::none())
                    .build()
                    .map_err(|e| http_err(e.to_string()))?;
                send_with_exchange(
                    &mut RedirectSafeExchange {
                        client,
                        no_redirect,
                    },
                    request,
                    &provider,
                    &mpp::client::AcceptPaymentPolicy::Always,
                    &mpp::client::ClientEvents::default(),
                    mpp::client::DEFAULT_MAX_PAYMENT_RETRIES,
                )
                .await
                .map_err(|e| match e {
                    FlowError::Payment(e) => http_err(e.to_string()),
                    FlowError::Send(e) => http_err(e.to_string()),
                })?
            }
            None => request.send().await.map_err(|e| http_err(e.to_string()))?,
        };
        http_response_json(response).await.map_err(http_err)
    })
}

/// A response as the adapter's `HttpResponse`: status, headers (repeated
/// values joined with ", ") and body text.
async fn http_response_json(response: reqwest::Response) -> Result<Value, String> {
    let status = response.status().as_u16();
    let mut headers = serde_json::Map::new();
    for name in response.headers().keys() {
        let values: Vec<&str> = response
            .headers()
            .get_all(name)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .collect();
        headers.insert(name.as_str().to_owned(), json!(values.join(", ")));
    }
    let body = response.text().await.map_err(|e| e.to_string())?;
    Ok(json!({ "status": status, "headers": headers, "body": body }))
}

/// The first request a fake JSON-RPC could not serve: a body it could not
/// decode or a method it does not answer.
type UnexpectedRpcCall = Arc<Mutex<Option<String>>>;

/// Tempo mainnet's chain ID, which the fake RPC reports to charge verification.
const TEMPO_MAINNET: u64 = 4217;

/// Serve JSON-RPC from a local HTTP server: `eth_chainId` is `chain_id` and `eth_getTransactionReceipt` returns `receipt` for its own
/// `transactionHash` and a "not found" error for any other hash, and
/// `eth_getTransactionByHash` returns null. With `access_keys`, `eth_call` of
/// AccountKeychain.getKey answers from them (an unknown key reads as the zero
/// key). Any other call is recorded in `unexpected`.
fn serve_fake_tempo_rpc(
    receipt: Value,
    access_keys: Option<Vec<Value>>,
    chain_id: u64,
    unexpected: UnexpectedRpcCall,
) -> io::Result<String> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let url = format!("http://{}", listener.local_addr()?);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { continue };
            let _ = answer_fake_rpc(
                stream,
                &receipt,
                access_keys.as_deref(),
                chain_id,
                &unexpected,
            );
        }
    });
    Ok(url)
}

const ACCOUNT_KEYCHAIN: &str = "0xaaaaaaaa00000000000000000000000000000000";
/// AccountKeychain.getKey(address account, address keyId).
const GET_KEY_SELECTOR: &str = "0xbc298553";

/// Serve the account state used by proof verification.
fn answer_proof_call(call: &Value, access_keys: &[Value]) -> Option<String> {
    let tx = call.pointer("/params/0")?;
    let to = tx.get("to").and_then(Value::as_str)?;
    let data = tx
        .get("input")
        .or_else(|| tx.get("data"))
        .and_then(Value::as_str)?
        .to_ascii_lowercase();
    // getConfigCommitment(address): proof fixtures use unconfigured accounts.
    if to.eq_ignore_ascii_case("0xaacc000000000000000000000000000000000000")
        && data.len() == 74
        && data.starts_with("0x5bd93359000000000000000000000000")
        && data[34..].bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Some(format!("0x{:064x}", 0));
    }
    if !to.eq_ignore_ascii_case(ACCOUNT_KEYCHAIN)
        || !data.starts_with(GET_KEY_SELECTOR)
        || data.len() != GET_KEY_SELECTOR.len() + 128
    {
        return None;
    }
    let body = &data[GET_KEY_SELECTOR.len()..];
    let (account, key_id) = (&body[24..64], &body[88..128]);
    let is = |key: &Value, field: &str, expected: &str| {
        key.get(field).and_then(Value::as_str).is_some_and(|value| {
            value
                .trim_start_matches("0x")
                .eq_ignore_ascii_case(expected)
        })
    };
    let entry = access_keys
        .iter()
        .find(|key| is(key, "account", account) && is(key, "accessKey", key_id));
    let mut words = [0u64; 5].map(|word| format!("{word:064x}"));
    if let Some(entry) = entry {
        words[1] = format!("{key_id:0>64}");
        words[2] = format!(
            "{:064x}",
            entry.get("expiry").and_then(Value::as_u64).unwrap_or(0)
        );
        if entry
            .get("revoked")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            words[4] = format!("{:064x}", 1);
        }
    }
    Some(format!("0x{}", words.concat()))
}

fn answer_fake_rpc(
    stream: std::net::TcpStream,
    receipt: &Value,
    access_keys: Option<&[Value]>,
    chain_id: u64,
    unexpected: &UnexpectedRpcCall,
) -> io::Result<()> {
    let record = |call: String| {
        if let Ok(mut slot) = unexpected.lock() {
            slot.get_or_insert(call);
        }
    };
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut content_length = 0;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 || line == "\r\n" {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("content-length") {
                content_length = value.trim().parse().unwrap_or(0);
            }
        }
    }
    let mut body = vec![0; content_length];
    reader.read_exact(&mut body)?;
    let response = match serde_json::from_slice::<Value>(&body) {
        Ok(call) if call.is_object() => {
            let id = call.get("id").cloned().unwrap_or(Value::Null);
            match call.get("method").and_then(Value::as_str) {
                Some("eth_chainId") => {
                    json!({ "jsonrpc": "2.0", "id": id, "result": format!("{chain_id:#x}") })
                }
                // Proof verification supplies no receipt: a receipt or transaction
                // lookup there is an SDK bug, not an ordinary rejection.
                Some(method @ ("eth_getTransactionReceipt" | "eth_getTransactionByHash"))
                    if receipt.is_null() =>
                {
                    record(format!("unexpected JSON-RPC method {method}"));
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32601, "message": format!("unexpected method {method}") },
                    })
                }
                Some("eth_getTransactionReceipt") => {
                    let requested = call.pointer("/params/0").and_then(Value::as_str);
                    let fixture = receipt.get("transactionHash").and_then(Value::as_str);
                    match (requested, fixture) {
                        (Some(requested), Some(fixture))
                            if requested.eq_ignore_ascii_case(fixture) =>
                        {
                            json!({ "jsonrpc": "2.0", "id": id, "result": receipt })
                        }
                        _ => json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "error": { "code": -32000, "message": "receipt not found for transaction hash" },
                        }),
                    }
                }
                // The fixture has no transaction body for this optional lookup.
                Some("eth_getTransactionByHash") => {
                    json!({ "jsonrpc": "2.0", "id": id, "result": null })
                }
                Some("eth_call")
                    if access_keys.is_some_and(|keys| answer_proof_call(&call, keys).is_some()) =>
                {
                    let result = access_keys.and_then(|keys| answer_proof_call(&call, keys));
                    json!({ "jsonrpc": "2.0", "id": id, "result": result })
                }
                other => {
                    let method = other.unwrap_or("");
                    record(format!("unexpected JSON-RPC method {method}"));
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32601, "message": format!("unexpected method {method}") },
                    })
                }
            }
        }
        _ => {
            record(format!(
                "undecodable JSON-RPC request: {}",
                String::from_utf8_lossy(&body)
            ));
            json!({
                "jsonrpc": "2.0",
                "id": null,
                "error": { "code": -32700, "message": "parse error" },
            })
        }
    };
    let body = serde_json::to_vec(&response)?;
    let mut stream = stream;
    write!(
        stream,
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )?;
    stream.write_all(&body)?;
    stream.flush()
}

/// The vectors' receipt fixtures carry only `transactionHash`, `status` and
/// `logs`; a Tempo RPC receipt also has block, gas and fee-payer fields that
/// alloy requires. Add placeholder values for any that are missing, with the
/// payer (the did:pkh source address) as `from` and `feePayer`, and the
/// per-log block and transaction fields to each log.
fn rpc_receipt_envelope(receipt: Value, source: Option<&str>) -> Value {
    const ZERO_ADDRESS: &str = "0x0000000000000000000000000000000000000000";
    let payer = source
        .and_then(|source| source.rsplit(':').next())
        .filter(|address| address.starts_with("0x") && address.len() == 42)
        .unwrap_or(ZERO_ADDRESS);
    let mut envelope = json!({
        "type": "0x76",
        "blockHash": format!("0x{}", "0".repeat(64)),
        "blockNumber": "0x1",
        "transactionIndex": "0x0",
        "from": payer,
        "to": null,
        "contractAddress": null,
        "gasUsed": "0x0",
        "cumulativeGasUsed": "0x0",
        "effectiveGasPrice": "0x0",
        "logsBloom": format!("0x{}", "0".repeat(512)),
        "feePayer": payer,
    });
    if let (Value::Object(defaults), Value::Object(fixture)) = (&mut envelope, receipt) {
        defaults.extend(fixture);
    }
    let transaction_hash = envelope
        .get("transactionHash")
        .cloned()
        .unwrap_or(Value::Null);
    if let Some(logs) = envelope.get_mut("logs").and_then(Value::as_array_mut) {
        for (index, log) in logs.iter_mut().enumerate() {
            let Value::Object(fixture) = log.take() else {
                continue;
            };
            let mut rpc_log = json!({
                "blockHash": format!("0x{}", "0".repeat(64)),
                "blockNumber": "0x1",
                "transactionHash": transaction_hash,
                "transactionIndex": "0x0",
                "logIndex": format!("{:#x}", index),
                "removed": false,
            });
            if let Value::Object(defaults) = &mut rpc_log {
                defaults.extend(fixture);
            }
            *log = rpc_log;
        }
    }
    envelope
}

/// Verify a hash credential with the SDK's server-side Tempo charge method
/// against a receipt fixture served by a fake JSON-RPC.
fn run_tempo_receipt_verify(input: &Value) -> Result<Value, (&'static str, String)> {
    let receipt = input.get("receipt").cloned().unwrap_or(json!({}));
    verify_with_fake_tempo_rpc(input, Some(receipt), None, new_replay_store())
}

/// Verify hash credentials in order with one store, as one server keeps one
/// accepted-transfer record across requests. A rejection is a step result;
/// any other failure fails the whole run.
fn run_tempo_receipt_verify_sequence(input: &Value) -> Result<Value, (&'static str, String)> {
    let store = new_replay_store();
    let steps = input
        .get("steps")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut results = Vec::with_capacity(steps.len());
    for step in &steps {
        let receipt = step.get("receipt").cloned().unwrap_or(json!({}));
        match verify_with_fake_tempo_rpc(step, Some(receipt), None, store.clone()) {
            Ok(value) => results.push(json!({ "ok": true, "value": value })),
            Err(("verification_error", _)) => {
                results.push(json!({ "ok": false, "errorType": "verification_error" }))
            }
            Err(error) => return Err(error),
        }
    }
    Ok(json!({ "results": results }))
}

/// A fresh in-memory replay store, which mpp after 0.30 requires for Tempo and
/// Stripe charges. It stays the concrete type so it coerces to whichever store
/// trait `TempoChargeMethod::with_store` takes: `Store` through mpp 0.26.1,
/// `AtomicStore` after it.
fn new_replay_store() -> std::sync::Arc<mpp::MemoryStore> {
    std::sync::Arc::new(mpp::MemoryStore::new())
}

/// The fixed payer key every tempo.charge.credential vector signs with
/// (address 0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266).
const TEMPO_CLIENT_PRIVATE_KEY: &str =
    "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";

/// Ask the SDK's client Tempo charge (`TempoProvider`, the provider a client
/// pays a 402 with) for the credential it sends for the challenge, with an RPC
/// on the challenge's chain that refuses every connection. A credential that
/// needed the chain is unsupported: no node is available.
fn run_tempo_charge_credential(input: &Value) -> Result<Value, (&'static str, String)> {
    let generation = |message: String| ("generation_error", message);
    let challenge_value = input.get("challenge").cloned().unwrap_or(json!({}));
    let challenge: PaymentChallenge = challenge_from_json(&challenge_value).map_err(generation)?;
    let signer: mpp::PrivateKeySigner = TEMPO_CLIENT_PRIVATE_KEY.parse().map_err(
        |e: <mpp::PrivateKeySigner as std::str::FromStr>::Err| generation(e.to_string()),
    )?;

    // Every connection to this RPC is recorded and closed unanswered.
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| generation(e.to_string()))?;
    let rpc_url = format!(
        "http://{}",
        listener
            .local_addr()
            .map_err(|e| generation(e.to_string()))?
    );
    let rpc_called = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let called = rpc_called.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            called.store(true, std::sync::atomic::Ordering::SeqCst);
            drop(stream);
        }
    });

    let mut provider =
        mpp::client::TempoProvider::new(signer, &rpc_url).map_err(|e| generation(e.to_string()))?;
    // The RPC is on the challenge's chain, as mppx's getClient({ chainId }).
    if let Some(chain_id) = challenge_value
        .pointer("/request/methodDetails/chainId")
        .and_then(Value::as_u64)
    {
        provider = provider.with_expected_chain_id(chain_id);
    }

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| generation(e.to_string()))?;
    let paid = runtime.block_on(provider.pay(&challenge));
    if rpc_called.load(std::sync::atomic::Ordering::SeqCst) {
        return Err((
            "unsupported_operation",
            "client needed the chain for this credential".to_string(),
        ));
    }
    let credential = paid.map_err(|e| generation(e.to_string()))?;

    let mut payload = credential.payload;
    if let Some(signature) = payload.get("signature").and_then(Value::as_str) {
        payload["signature"] = json!(normalize_signature_v(signature));
    }
    let mut value = json!({ "payload": payload });
    if let Some(source) = credential.source {
        value["source"] = json!(lowercase_trailing_address(&source));
    }
    Ok(value)
}

/// Ask the SDK's client Tempo charge (`TempoProvider`) for the credential it
/// sends for the challenge against the local Tempo node at `rpcUrl`; the
/// runner decodes the transaction it signed or broadcast.
fn run_tempo_charge_credential_node(input: &Value) -> Result<Value, (&'static str, String)> {
    let generation = |message: String| ("generation_error", message);
    let challenge_value = input.get("challenge").cloned().unwrap_or(json!({}));
    let challenge: PaymentChallenge = challenge_from_json(&challenge_value).map_err(generation)?;
    let rpc_url = input
        .get("rpcUrl")
        .and_then(Value::as_str)
        .ok_or_else(|| generation("rpcUrl is required".to_string()))?;
    let provider = node_tempo_provider(input, rpc_url, "generation_error")?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| generation(e.to_string()))?;
    let credential = runtime
        .block_on(provider.pay(&challenge))
        .map_err(|e| generation(e.to_string()))?;
    let mut value = json!({ "payload": credential.payload });
    if let Some(source) = credential.source {
        value["source"] = json!(lowercase_trailing_address(&source));
    }
    Ok(value)
}

/// The SDK's client Tempo charge (`TempoProvider`) as the fixed payer against
/// the node at `rpc_url`, with the input's policy mapped onto its options.
/// Errors carry `error_type`, or `unsupported_operation` for a policy option
/// the provider lacks.
fn node_tempo_provider(
    input: &Value,
    rpc_url: &str,
    error_type: &'static str,
) -> Result<mpp::client::TempoProvider, (&'static str, String)> {
    let error = |message: String| (error_type, message);
    let signer: mpp::PrivateKeySigner = TEMPO_CLIENT_PRIVATE_KEY
        .parse()
        .map_err(|e: <mpp::PrivateKeySigner as std::str::FromStr>::Err| error(e.to_string()))?;
    let mut provider =
        mpp::client::TempoProvider::new(signer, rpc_url).map_err(|e| error(e.to_string()))?;
    if let Some(policy) = input.get("policy") {
        if policy.get("recipients").is_some() {
            return Err((
                "unsupported_operation",
                "TempoProvider has no expected-recipients option".to_string(),
            ));
        }
        if let Some(currencies) = policy.get("currencies").and_then(Value::as_array) {
            provider = provider.with_currencies(
                currencies
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string),
            );
        }
        if let Some(max) = policy.get("maxAtomicAmount").and_then(Value::as_str) {
            let max: mpp::U256 = max.parse().map_err(|e| error(format!("{e}")))?;
            provider = provider.with_max_atomic_amount(max);
        }
    }
    Ok(provider)
}

/// A provider that counts the credentials `inner` creates (a payment that
/// returns one; a refusal creates none) and forwards every
/// hook `TempoProvider` overrides, so the flow behaves as with `inner` itself.
/// The other hooks keep the trait defaults `TempoProvider` also uses (the
/// sealed `release_unsent_payment` cannot be forwarded, and `TempoProvider`
/// does not override it).
#[derive(Clone)]
struct CountingProvider<P> {
    inner: P,
    credentials: Arc<AtomicUsize>,
}

impl<P: PaymentProvider> PaymentProvider for CountingProvider<P> {
    fn supports(&self, method: &str, intent: &str) -> bool {
        self.inner.supports(method, intent)
    }

    fn trusted_tempo_proof_realm(&self, url: &reqwest::Url) -> Option<&str> {
        self.inner.trusted_tempo_proof_realm(url)
    }

    fn set_trusted_tempo_proof_realm(&mut self, origin: reqwest::Url, realm: String) {
        self.inner.set_trusted_tempo_proof_realm(origin, realm)
    }

    fn select_challenge<'a>(
        &self,
        challenges: &[&'a PaymentChallenge],
    ) -> Option<&'a PaymentChallenge> {
        self.inner.select_challenge(challenges)
    }

    fn rejection_reason(&self, challenge: &PaymentChallenge) -> Option<String> {
        self.inner.rejection_reason(challenge)
    }

    async fn pay(&self, challenge: &PaymentChallenge) -> Result<PaymentCredential, MppError> {
        let credential = self.inner.pay(challenge).await?;
        self.credentials.fetch_add(1, Ordering::Relaxed);
        Ok(credential)
    }

    async fn pay_with_context(
        &self,
        challenge: &PaymentChallenge,
        context: mpp::client::PaymentContext,
    ) -> Result<PaymentCredential, MppError> {
        let credential = self.inner.pay_with_context(challenge, context).await?;
        self.credentials.fetch_add(1, Ordering::Relaxed);
        Ok(credential)
    }

    fn resumes_payment(&self, challenge: &PaymentChallenge) -> bool {
        self.inner.resumes_payment(challenge)
    }

    async fn payment_fee(&self, challenge: &PaymentChallenge) -> Result<Option<u128>, MppError> {
        self.inner.payment_fee(challenge).await
    }

    fn accept_payment_header(&self) -> Option<String> {
        self.inner.accept_payment_header()
    }
}

/// Send one request through the SDK's 402 payment flow, as
/// `http.payment_request` does, paying with its client Tempo charge against
/// the node at `rpcUrl`, and report the credentials the charge created in
/// `effects`. `TempoProvider` has no charge mode option (it pays push or
/// pull as the challenge's `supportedModes` allow), so `mode` is ignored.
fn run_tempo_charge_http_node(input: &Value) -> Value {
    let credentials = Arc::new(AtomicUsize::new(0));
    let mut response = match tempo_charge_http_node(input, credentials.clone()) {
        Ok(value) => json!({ "ok": true, "value": value }),
        Err((kind, message)) => {
            json!({ "ok": false, "error": { "type": kind, "message": message } })
        }
    };
    response["effects"] = json!({ "credentials": credentials.load(Ordering::Relaxed) });
    response
}

fn tempo_charge_http_node(
    input: &Value,
    credentials: Arc<AtomicUsize>,
) -> Result<Value, (&'static str, String)> {
    let http_err = |message: String| ("http_error", message);
    let field = |name: &str| {
        input
            .get(name)
            .and_then(Value::as_str)
            .ok_or_else(|| http_err(format!("missing {name}")))
    };
    let url = field("url")?;
    let method = field("method")?
        .parse::<reqwest::Method>()
        .map_err(|e| http_err(e.to_string()))?;
    let rpc_url = field("rpcUrl")?;
    let provider = CountingProvider {
        inner: node_tempo_provider(input, rpc_url, "http_error")?,
        credentials,
    };

    let client = reqwest::Client::new();
    let mut request = client.request(method, url);
    if let Some(body) = input.get("body").and_then(Value::as_str) {
        request = request.body(body.to_owned());
    }
    let request = request.build().map_err(|e| http_err(e.to_string()))?;
    let no_redirect = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| http_err(e.to_string()))?;

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| http_err(e.to_string()))?;
    runtime.block_on(async move {
        let response = send_with_exchange(
            &mut RedirectSafeExchange {
                client,
                no_redirect,
            },
            request,
            &provider,
            &mpp::client::AcceptPaymentPolicy::Always,
            &mpp::client::ClientEvents::default(),
            mpp::client::DEFAULT_MAX_PAYMENT_RETRIES,
        )
        .await
        .map_err(|e| match e {
            FlowError::Payment(e) => http_err(e.to_string()),
            FlowError::Send(e) => http_err(e.to_string()),
        })?;
        http_response_json(response).await.map_err(http_err)
    })
}

/// Two mpp-rs servers behind a load balancer sharing one `MemoryStore`: each
/// has its own Tempo charge method and `Mpp` handler (`Mpp::create`) with the
/// same secret key and realm. Each route issues challenges with
/// `charge_with_options` and accepts credentials with
/// `verify_charge_with_options` and the same options, as mpp-rs documents for a
/// route with options: `PaymentLayer::charge` and the axum `ChargeChallenger`
/// cannot advertise `supported_modes`. A rejection is answered with the status
/// of its problem details, as `PaymentLayer` does. Instance A issues the
/// challenge, the SDK's client Tempo charge pays it as the fixed payer on the
/// local node at `rpcUrl` (in push mode it broadcasts the payment), and both
/// routes get the same credential.
fn run_tempo_charge_race_node(
    input: &Value,
    external: bool,
) -> Result<Value, (&'static str, String)> {
    let failed = |message: String| ("verification_error", message);
    let field = |name: &str| {
        input
            .get(name)
            .and_then(Value::as_str)
            .ok_or_else(|| failed(format!("{name} is required")))
    };
    let (rpc_url, mode, order, recipient) = (
        field("rpcUrl")?,
        field("mode")?,
        if external {
            "external"
        } else {
            field("order")?
        },
        field("recipient")?,
    );
    let modes = [mode];
    let options = || mpp::server::ChargeOptions {
        supported_modes: Some(&modes),
        ..Default::default()
    };
    let store = new_replay_store();
    let instance = || {
        mpp::server::Mpp::create(
            mpp::server::tempo(mpp::server::TempoConfig { recipient })
                .currencies(["0x20c0000000000000000000000000000000000000"])
                .rpc_url(rpc_url)
                .chain_id(1337)
                .decimals(6)
                .realm("shop.example")
                .secret_key("synthetic-conformance-local-test-only")
                .store(store.clone()),
        )
        .map_err(|e| failed(e.to_string()))
    };
    let (a, b) = (instance()?, instance()?);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| failed(e.to_string()))?;
    if let Some(auth) = input
        .get("authorization")
        .filter(|_| external)
        .and_then(Value::as_str)
    {
        let first = runtime.block_on(race_present(&a, auth, &modes, true));
        if first["status"] != 200 {
            return Ok(json!({"first":first}));
        }
        let replay = runtime.block_on(race_present(&b, auth, &modes, true));
        return Ok(json!({"first":first,"replay":replay}));
    }
    let issued = a
        .charge_with_options("0.001", options())
        .map_err(|e| failed(e.to_string()))?;
    let header = format_www_authenticate(&issued[0]).map_err(|e| failed(e.to_string()))?;
    if external {
        return Ok(json!({"status":402,"challenge":header}));
    }
    let challenge = parse_www_authenticate(&header).map_err(|e| failed(e.to_string()))?;
    let signer: mpp::PrivateKeySigner = TEMPO_CLIENT_PRIVATE_KEY
        .parse()
        .map_err(|e: <mpp::PrivateKeySigner as std::str::FromStr>::Err| failed(e.to_string()))?;
    let provider =
        mpp::client::TempoProvider::new(signer, rpc_url).map_err(|e| failed(e.to_string()))?;
    let credential = runtime
        .block_on(provider.pay(&challenge))
        .map_err(|e| failed(e.to_string()))?;
    let authorization = format_authorization(&credential).map_err(|e| failed(e.to_string()))?;
    let mut results = if order == "concurrent" {
        let (first, second) = runtime.block_on(async {
            tokio::join!(
                race_present(&a, &authorization, &modes, false),
                race_present(&b, &authorization, &modes, false)
            )
        });
        vec![first, second]
    } else {
        vec![
            runtime.block_on(race_present(&a, &authorization, &modes, false)),
            runtime.block_on(race_present(&b, &authorization, &modes, false)),
        ]
    };
    results.sort_by_key(|result| result["status"].as_u64());
    Ok(json!({ "results": results }))
}

/// One race route's answer to a credential: 200 with whether its receipt
/// formats, or the status of the rejection's problem details.
async fn race_present(
    server: &mpp::server::Mpp<mpp::server::TempoChargeMethod<mpp::server::TempoProvider>>,
    authorization: &str,
    modes: &[&str],
    raw: bool,
) -> Value {
    use mpp::PaymentError as _;
    let options = mpp::server::ChargeOptions {
        supported_modes: Some(modes),
        ..Default::default()
    };
    let answer = match parse_authorization(authorization) {
        Ok(credential) => server
            .verify_charge_with_options(&credential, "0.001", options)
            .await
            .map_err(MppError::from),
        Err(error) => Err(error),
    };
    match answer {
        Ok(receipt) if raw => json!({"status":200,"receipt":format_receipt(&receipt).ok()}),
        Err(error) if raw => json!({"status":error.to_problem_details(None).status,"receipt":null}),
        Ok(receipt) => json!({ "status": 200, "receipt": format_receipt(&receipt).is_ok() }),
        Err(error) => json!({ "status": error.to_problem_details(None).status, "receipt": false }),
    }
}

/// A 65-byte hex signature with its recovery byte 0/1 written as 27/28.
fn normalize_signature_v(signature: &str) -> String {
    let hex = signature.strip_prefix("0x").unwrap_or(signature);
    if hex.len() != 130 {
        return signature.to_string();
    }
    let (body, v) = hex.split_at(128);
    match v {
        "00" => format!("0x{body}1b"),
        "01" => format!("0x{body}1c"),
        _ => signature.to_string(),
    }
}

/// The source with a trailing 0x-prefixed address in lowercase.
fn lowercase_trailing_address(source: &str) -> String {
    match source.rsplit_once(':') {
        Some((prefix, address))
            if address.len() == 42
                && address.starts_with("0x")
                && address[2..].chars().all(|c| c.is_ascii_hexdigit()) =>
        {
            format!("{prefix}:{}", address.to_ascii_lowercase())
        }
        _ => source.to_string(),
    }
}

/// Verify a zero-amount proof credential with the SDK's server-side Tempo
/// charge method against a fake JSON-RPC holding the vector's access keys.
fn run_tempo_proof_verify(input: &Value) -> Result<Value, (&'static str, String)> {
    let access_keys = input
        .get("accessKeys")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    verify_with_fake_tempo_rpc(input, None, Some(access_keys), new_replay_store())
}

/// Resolve a vector's transaction integer: a JSON number, a decimal or hex
/// string, "max" (2^256-1) or "now+N" (N seconds from now).
fn tempo_transaction_uint(value: &Value) -> Result<mpp::U256, String> {
    if let Some(number) = value.as_u64() {
        return Ok(mpp::U256::from(number));
    }
    let text = value
        .as_str()
        .ok_or_else(|| format!("invalid transaction integer {value}"))?;
    if text == "max" {
        return Ok(mpp::U256::MAX);
    }
    if let Some(seconds) = text.strip_prefix("now+") {
        let seconds: u64 = seconds
            .parse()
            .map_err(|_| format!("invalid transaction integer {text}"))?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|e| e.to_string())?
            .as_secs();
        return Ok(mpp::U256::from(now + seconds));
    }
    text.parse()
        .map_err(|_| format!("invalid transaction integer {text}"))
}

/// Validate a sponsored transaction credential with the SDK's server-side
/// Tempo charge method, as a server does before broadcasting it: the payer
/// signs the transaction awaiting a fee payer (the 0x78 envelope the SDK's
/// client sends), and the method, configured with the fee payer, validates it
/// for the request. The fake RPC answers only `eth_chainId`.
fn run_tempo_charge_validate_transaction(input: &Value) -> Result<Value, (&'static str, String)> {
    use mpp::client::tempo::charge::tx_builder::{build_tempo_tx, TempoTxOptions};
    use mpp::client::tempo::signing::{sign_and_encode_fee_payer_envelope, TempoSigningMode};
    use mpp::protocol::methods::tempo::Call;
    use mpp::protocol::traits::ChargeMethod as _;

    let unknown = |message: String| ("unknown_error", message);
    let field = |name: &str| input.get(name).cloned().unwrap_or(Value::Null);
    let tx = field("transaction");
    let uint = |name: &str| -> Result<mpp::U256, (&'static str, String)> {
        tempo_transaction_uint(tx.get(name).unwrap_or(&Value::Null)).map_err(unknown)
    };
    let small = |name: &str| -> Result<u64, (&'static str, String)> {
        u64::try_from(uint(name)?).map_err(|e| unknown(format!("{name}: {e}")))
    };
    let chain_id = small("chainId")?;
    let mut calls = Vec::new();
    for call in tx
        .get("calls")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let to: mpp::Address = str_field(call, "to")
            .parse()
            .map_err(|e| unknown(format!("call to: {e}")))?;
        calls.push(Call {
            to: to.into(),
            value: tempo_transaction_uint(call.get("value").unwrap_or(&json!(0)))
                .map_err(unknown)?,
            input: str_field(call, "data")
                .parse()
                .map_err(|e| unknown(format!("call data: {e}")))?,
        });
    }
    let fee_token: mpp::Address = str_field(input, "feeToken")
        .parse()
        .map_err(|e| unknown(format!("feeToken: {e}")))?;
    let max_fee = |name: &str| -> Result<u128, (&'static str, String)> {
        u128::try_from(uint(name)?).map_err(|e| unknown(format!("{name}: {e}")))
    };
    let transaction = build_tempo_tx(TempoTxOptions {
        calls,
        chain_id,
        fee_token,
        nonce: small("nonce")?,
        nonce_key: uint("nonceKey")?,
        gas_limit: small("gasLimit")?,
        max_fee_per_gas: max_fee("maxFeePerGas")?,
        max_priority_fee_per_gas: max_fee("maxPriorityFeePerGas")?,
        fee_payer: true,
        valid_before: Some(small("validBefore")?),
        key_authorization: None,
    });
    let signer = |name: &str| -> Result<mpp::PrivateKeySigner, (&'static str, String)> {
        str_field(input, name).parse().map_err(
            |e: <mpp::PrivateKeySigner as std::str::FromStr>::Err| unknown(format!("{name}: {e}")),
        )
    };
    let (payer, fee_payer) = (signer("payerPrivateKey")?, signer("feePayerPrivateKey")?);
    let envelope =
        sign_and_encode_fee_payer_envelope(transaction, &payer, &TempoSigningMode::Direct)
            .map_err(|e| unknown(e.to_string()))?;
    let serialized: String = envelope.iter().map(|byte| format!("{byte:02x}")).collect();

    let request_value = field("request");
    let mut challenge_value = field("challenge");
    challenge_value["request"] = request_value.clone();
    let challenge: ChallengeEcho = challenge_from_json(&challenge_value).map_err(unknown)?;
    let request: mpp::ChargeRequest =
        serde_json::from_value(request_value).map_err(|e| unknown(e.to_string()))?;
    let credential = PaymentCredential {
        challenge,
        payload: json!({ "type": "transaction", "signature": format!("0x{serialized}") }),
        source: None,
    };

    let unexpected = UnexpectedRpcCall::default();
    let rpc_url = serve_fake_tempo_rpc(Value::Null, None, chain_id, unexpected.clone())
        .map_err(|e| unknown(e.to_string()))?;
    let provider = mpp::server::tempo_provider(&rpc_url).map_err(|e| unknown(e.to_string()))?;
    let method = mpp::server::TempoChargeMethod::new(provider)
        .with_store(new_replay_store())
        .with_fee_payer(fee_payer)
        .with_fee_payer_fee_token(fee_token);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| unknown(e.to_string()))?;
    let validated = runtime.block_on(method.validate(&credential, &request));
    // A call the fake RPC could not serve means the setup is broken, so the
    // outcome, even a rejection, says nothing about the SDK.
    if let Some(call) = unexpected.lock().ok().and_then(|slot| slot.clone()) {
        return Err(unknown(format!("fake RPC received {call}")));
    }
    let validation = validated.map_err(|e| match e.code {
        Some(mpp::ErrorCode::NetworkError) => ("unknown_error", e.to_string()),
        _ => ("verification_error", e.to_string()),
    })?;
    Ok(json!({
        "mode": validation.details.get("mode").cloned().unwrap_or(Value::Null),
        "payer": validation.payer,
    }))
}

/// Verify one credential with the SDK's server-side Tempo charge method
/// against a fake JSON-RPC, with store as the method's replay store.
fn verify_with_fake_tempo_rpc(
    input: &Value,
    receipt: Option<Value>,
    access_keys: Option<Vec<Value>>,
    store: std::sync::Arc<mpp::MemoryStore>,
) -> Result<Value, (&'static str, String)> {
    use mpp::protocol::traits::ChargeMethod as _;

    let unknown = |message: String| ("unknown_error", message);
    let credential_value = input.get("credential").cloned().unwrap_or(json!({}));
    let challenge_value = credential_value
        .get("challenge")
        .cloned()
        .unwrap_or(json!({}));
    let challenge: ChallengeEcho = challenge_from_json(&challenge_value).map_err(unknown)?;
    let request: mpp::ChargeRequest =
        serde_json::from_value(challenge_value.get("request").cloned().unwrap_or(json!({})))
            .map_err(|e| unknown(e.to_string()))?;
    let credential = PaymentCredential {
        challenge,
        payload: credential_value
            .get("payload")
            .cloned()
            .unwrap_or(json!({})),
        source: opt_str_field(&credential_value, "source"),
    };

    // Without a receipt fixture (proof verification), any receipt or
    // transaction lookup is recorded as unexpected.
    let receipt = receipt
        .map(|receipt| rpc_receipt_envelope(receipt, credential.source.as_deref()))
        .unwrap_or(Value::Null);
    let unexpected = UnexpectedRpcCall::default();
    let rpc_url = serve_fake_tempo_rpc(receipt, access_keys, TEMPO_MAINNET, unexpected.clone())
        .map_err(|e| unknown(e.to_string()))?;
    let provider = mpp::server::tempo_provider(&rpc_url).map_err(|e| unknown(e.to_string()))?;
    let method = mpp::server::TempoChargeMethod::new(provider).with_store(store);

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| unknown(e.to_string()))?;
    let verified = runtime.block_on(method.broadcast(&credential, &request));
    // A call the fake RPC could not serve means the setup is broken, so the
    // outcome, even a rejection, says nothing about the SDK.
    if let Some(call) = unexpected.lock().ok().and_then(|slot| slot.clone()) {
        return Err(unknown(format!("fake RPC received {call}")));
    }
    let receipt = verified.map_err(|e| match e.code {
        // A receipt the fake RPC could not deliver is an adapter fault,
        // not a verification result.
        Some(mpp::ErrorCode::NetworkError) => ("unknown_error", e.to_string()),
        _ => ("verification_error", e.to_string()),
    })?;
    Ok(json!({ "status": receipt.status, "reference": receipt.reference }))
}

/// One PaymentIntent create the Stripe stub received: its decoded form
/// parameters and its Idempotency-Key and Stripe-Account headers.
#[derive(Clone, Default)]
struct StripeCreate {
    params: Vec<(String, String)>,
    idempotency_key: Option<String>,
    stripe_account: Option<String>,
}

/// Every PaymentIntent create the Stripe stub received, in order.
type StripeCreates = Arc<Mutex<Vec<StripeCreate>>>;

/// Serve Stripe's POST /v1/payment_intents from a local HTTP server with the
/// vector's paymentIntent fixture: its id and status, and the
/// idempotent-replayed header when the fixture is replayed or the create
/// repeats an earlier idempotency key, as Stripe does. Each create is recorded
/// in `creates`. A request for another path, or, when `spt` is given, with a
/// shared_payment_granted_token other than it, is recorded in `unexpected`.
fn serve_fake_stripe(
    payment_intent: Value,
    spt: Option<String>,
    unexpected: UnexpectedRpcCall,
    creates: StripeCreates,
) -> io::Result<String> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let url = format!("http://{}", listener.local_addr()?);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { continue };
            let _ = answer_fake_stripe(
                stream,
                &payment_intent,
                spt.as_deref(),
                &unexpected,
                &creates,
            );
        }
    });
    Ok(url)
}

fn answer_fake_stripe(
    stream: std::net::TcpStream,
    payment_intent: &Value,
    spt: Option<&str>,
    unexpected: &UnexpectedRpcCall,
    creates: &StripeCreates,
) -> io::Result<()> {
    let record = |call: String| {
        if let Ok(mut slot) = unexpected.lock() {
            slot.get_or_insert(call);
        }
    };
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut request_line = String::new();
    reader.read_line(&mut request_line)?;
    let mut content_length = 0;
    let mut idempotency_key = None;
    let mut stripe_account = None;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 || line == "\r\n" {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            let value = value.trim();
            if name.eq_ignore_ascii_case("content-length") {
                content_length = value.parse().unwrap_or(0);
            } else if name.eq_ignore_ascii_case("idempotency-key") {
                idempotency_key = Some(value.to_string());
            } else if name.eq_ignore_ascii_case("stripe-account") {
                stripe_account = Some(value.to_string());
            }
        }
    }
    let mut body = vec![0; content_length];
    reader.read_exact(&mut body)?;
    let params: Vec<(String, String)> = String::from_utf8_lossy(&body)
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .map(|(key, value)| (form_decode(key), form_decode(value)))
        .collect();

    let mut stream = stream;
    if request_line.split_whitespace().take(2).collect::<Vec<_>>()
        != ["POST", "/v1/payment_intents"]
    {
        record(format!("unexpected Stripe request {}", request_line.trim()));
        return write!(
            stream,
            "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
    }
    if let Some(spt) = spt {
        let token = params
            .iter()
            .find(|(key, _)| key == "shared_payment_granted_token")
            .map(|(_, value)| value.as_str());
        if token != Some(spt) {
            record("unexpected shared_payment_granted_token".to_string());
        }
    }
    // Stripe answers a create that reuses an idempotency key with the first
    // result and marks it replayed.
    let repeated = match creates.lock() {
        Ok(mut creates) => {
            let repeated = idempotency_key.is_some()
                && creates
                    .iter()
                    .any(|create| create.idempotency_key == idempotency_key);
            creates.push(StripeCreate {
                params,
                idempotency_key,
                stripe_account,
            });
            repeated
        }
        Err(_) => false,
    };
    let replayed =
        repeated || payment_intent.get("replayed").and_then(Value::as_bool) == Some(true);
    let body = serde_json::to_vec(&json!({
        "id": payment_intent.get("id").cloned().unwrap_or(Value::Null),
        "status": payment_intent.get("status").cloned().unwrap_or(Value::Null),
    }))?;
    write!(
        stream,
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n",
        if replayed { "Idempotent-Replayed: true\r\n" } else { "" },
        body.len()
    )?;
    stream.write_all(&body)?;
    stream.flush()
}

/// Decode an application/x-www-form-urlencoded value.
fn form_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'+' => decoded.push(b' '),
            b'%' if index + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[index + 1..index + 3]).ok();
                match hex.and_then(|hex| u8::from_str_radix(hex, 16).ok()) {
                    Some(byte) => {
                        decoded.push(byte);
                        index += 2;
                    }
                    None => decoded.push(b'%'),
                }
            }
            byte => decoded.push(byte),
        }
        index += 1;
    }
    String::from_utf8_lossy(&decoded).into_owned()
}

/// Verify a Stripe charge credential with the SDK's server-side Stripe method
/// against a local Stripe stub serving the vector's paymentIntent fixture,
/// and report whether the receipt keeps the server-bound externalId.
fn run_stripe_external_id_binding(input: &Value) -> Result<Value, (&'static str, String)> {
    use mpp::protocol::core::PaymentChallenge;
    use mpp::protocol::methods::stripe::method::ChargeMethod as StripeChargeMethod;

    const SECRET_KEY: &str = "conformance-stripe-secret-32-bytes-min";
    const REALM: &str = "conformance.local";
    const EXPIRES: &str = "2099-01-29T12:05:30Z";

    let unknown = |message: String| ("unknown_error", message);
    let mut request = input.get("request").cloned().unwrap_or(json!({}));
    // As in the golden adapter, the server's Stripe networkId defaults to
    // "conformance" when the vector request does not name one.
    if let Some(object) = request.as_object_mut() {
        let details = object.entry("methodDetails").or_insert_with(|| json!({}));
        if let Some(details) = details.as_object_mut() {
            details
                .entry("networkId")
                .or_insert_with(|| json!("conformance"));
        }
    }
    let payload = input.get("payload").cloned().unwrap_or(json!({}));
    let payment_intent = input.get("paymentIntent").cloned().unwrap_or(json!({}));
    let spt = str_field(&payload, "spt");
    let network_id = request
        .pointer("/methodDetails/networkId")
        .and_then(Value::as_str)
        .unwrap_or("conformance")
        .to_string();
    let payment_method_types = request
        .pointer("/methodDetails/paymentMethodTypes")
        .and_then(Value::as_array)
        .map(|types| {
            types
                .iter()
                .filter_map(Value::as_str)
                .map(String::from)
                .collect()
        })
        .unwrap_or_else(|| vec!["card".to_string()]);

    let expected: mpp::ChargeRequest =
        serde_json::from_value(request.clone()).map_err(|e| unknown(e.to_string()))?;
    let encoded = Base64UrlJson::from_value(&request).map_err(|e| unknown(e.to_string()))?;
    let challenge = PaymentChallenge::with_secret_key_full(
        SECRET_KEY,
        REALM,
        "stripe",
        "charge",
        encoded,
        Some(EXPIRES),
        None,
        None,
        None,
        None,
    );
    let credential = PaymentCredential::new(challenge.to_echo(), payload);

    let unexpected = UnexpectedRpcCall::default();
    let api_base = serve_fake_stripe(
        payment_intent,
        Some(spt),
        unexpected.clone(),
        StripeCreates::default(),
    )
    .map_err(|e| unknown(e.to_string()))?;
    let method = StripeChargeMethod::new("sk_test_conformance", network_id, payment_method_types)
        .with_api_base(api_base)
        .with_store(new_replay_store());
    let mpp = mpp::server::Mpp::new(method, REALM, SECRET_KEY);

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| unknown(e.to_string()))?;
    let verified =
        runtime.block_on(mpp.verify_credential_with_expected_request(&credential, &expected));
    // A request the Stripe stub could not serve means the setup is broken, so
    // the outcome, even a rejection, says nothing about the SDK.
    if let Some(call) = unexpected.lock().ok().and_then(|slot| slot.clone()) {
        return Err(unknown(format!("fake Stripe received {call}")));
    }
    let receipt = match verified {
        Ok(receipt) => receipt,
        Err(e) => {
            let error_type = match e.code.map(|code| code.as_str()) {
                Some("network-error") => return Err(unknown(e.to_string())),
                // Replayed credentials and binding failures share the invalid-challenge problem.
                Some("credential-mismatch" | "invalid-challenge" | "credential-replayed") => {
                    "invalid_challenge"
                }
                _ => "verification_failed",
            };
            return Ok(json!({ "ok": false, "errorType": error_type }));
        }
    };
    let mut receipt_value = json!({
        "status": receipt.status,
        "method": receipt.method,
        "timestamp": "2026-01-29T12:00:30Z",
        "reference": receipt.reference,
    });
    if let Some(external_id) = receipt.external_id {
        receipt_value["externalId"] = json!(external_id);
    }
    Ok(json!({ "ok": true, "receipt": receipt_value }))
}

/// The PaymentIntent create parameters stripe.charge.verify compares, as
/// Stripe's form encoding sends them. Others, such as metadata, vary by SDK.
const REPORTED_PAYMENT_INTENT_PARAMS: [&str; 7] = [
    "amount",
    "currency",
    "confirm",
    "shared_payment_granted_token",
    "application_fee_amount",
    "on_behalf_of",
    "transfer_group",
];

/// Normalize one PaymentIntent create as the golden adapter's
/// normalizePaymentIntentCreate does: the compared parameters, transfer_data,
/// the Stripe-Account context and whether the idempotency key binds the
/// challenge id and the SPT.
fn normalize_payment_intent_create(create: &StripeCreate, challenge_id: &str, spt: &str) -> Value {
    let param = |key: &str| {
        create
            .params
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value.clone())
    };
    let mut call = serde_json::Map::new();
    for key in REPORTED_PAYMENT_INTENT_PARAMS {
        if let Some(value) = param(key) {
            call.insert(key.to_string(), json!(value));
        }
    }
    let mut transfer_data = serde_json::Map::new();
    for key in ["destination", "amount"] {
        if let Some(value) = param(&format!("transfer_data[{key}]")) {
            transfer_data.insert(key.to_string(), json!(value));
        }
    }
    if !transfer_data.is_empty() {
        call.insert("transfer_data".to_string(), Value::Object(transfer_data));
    }
    if let Some(account) = &create.stripe_account {
        call.insert("stripeAccount".to_string(), json!(account));
    }
    let key = create.idempotency_key.as_deref().unwrap_or("");
    call.insert(
        "idempotencyKey".to_string(),
        json!({
            "bindsChallengeId": !key.is_empty() && key.contains(challenge_id),
            "bindsSpt": !key.is_empty() && !spt.is_empty() && key.contains(spt),
        }),
    );
    Value::Object(call)
}

/// Verify a Stripe charge credential through the SDK's Stripe route API: the
/// server issues the route's challenge with stripe_charge_with_options, the
/// credential answers it (or one re-signed with the vector's changed fields,
/// or a tampered id), and stripe_verify_charge_with_options checks it against
/// the route's request, `attempts` times on the same server and stub.
/// The vector's `connect` is the route's Connect settlement, loaded as the
/// mppx-shaped JSON configuration ConnectSettlement deserializes.
fn run_stripe_charge_verify(input: &Value) -> Result<Value, (&'static str, String)> {
    use mpp::protocol::methods::stripe::ConnectSettlement;
    use mpp::server::{stripe, StripeChargeOptions, StripeConfig};

    const SECRET_KEY: &str = "conformance-stripe-secret-32-bytes-min";
    const REALM: &str = "conformance.local";
    const EXPIRES: &str = "2099-01-29T12:05:30Z";

    let unknown = |message: String| ("unknown_error", message);
    let attempts = input.get("attempts").and_then(Value::as_u64).unwrap_or(1);
    let settlement = match input.get("connect").filter(|connect| !connect.is_null()) {
        None => None,
        Some(connect) => match serde_json::from_value::<ConnectSettlement>(connect.clone()) {
            Ok(settlement) => Some(settlement),
            // A negative or fractional amount, or transfer data without a
            // destination, is not a ConnectSettlement mpp-rs can hold, so no
            // route takes it: every attempt is refused before Stripe.
            Err(_) => {
                let results: Vec<Value> = (0..attempts).map(|_| json!({ "ok": false })).collect();
                return Ok(json!({ "results": results, "paymentIntents": [] }));
            }
        },
    };
    let request = input.get("request").cloned().unwrap_or(json!({}));
    let payload = input.get("payload").cloned().unwrap_or(json!({}));
    let payment_intent = input.get("paymentIntent").cloned().unwrap_or(json!({}));
    let changes = input.get("challenge").cloned().unwrap_or(json!({}));
    let spt = str_field(&payload, "spt");
    // As in the golden adapter, networkId defaults to "conformance" and
    // paymentMethodTypes to ["card"].
    let network_id = request
        .pointer("/methodDetails/networkId")
        .and_then(Value::as_str)
        .unwrap_or("conformance")
        .to_string();
    let payment_method_types: Vec<String> = request
        .pointer("/methodDetails/paymentMethodTypes")
        .and_then(Value::as_array)
        .map(|types| {
            types
                .iter()
                .filter_map(Value::as_str)
                .map(String::from)
                .collect()
        })
        .unwrap_or_else(|| vec!["card".to_string()]);
    let payment_method_types: Vec<&str> = payment_method_types.iter().map(String::as_str).collect();
    let metadata: Option<std::collections::HashMap<String, String>> = request
        .pointer("/methodDetails/metadata")
        .map(|metadata| serde_json::from_value(metadata.clone()))
        .transpose()
        .map_err(|e| unknown(e.to_string()))?;
    let amount = str_field(&request, "amount");
    let currency = str_field(&request, "currency");
    let description = opt_str_field(&request, "description");
    let external_id = opt_str_field(&request, "externalId");
    // Decimals 0, so the route's amount is the request's base units as is.
    let options = || StripeChargeOptions {
        description: description.as_deref(),
        external_id: external_id.as_deref(),
        expires: Some(EXPIRES),
        metadata: metadata.as_ref(),
        mppx_scope: None,
    };

    let unexpected = UnexpectedRpcCall::default();
    let creates = StripeCreates::default();
    let api_base = serve_fake_stripe(payment_intent, None, unexpected.clone(), creates.clone())
        .map_err(|e| unknown(e.to_string()))?;
    let mut builder = stripe(StripeConfig {
        secret_key: "sk_test_conformance",
        network_id: &network_id,
        payment_method_types: &payment_method_types,
        currency: &currency,
        decimals: 0,
    })
    .realm(REALM)
    .secret_key(SECRET_KEY)
    .stripe_api_base(&api_base)
    .store(new_replay_store());
    if let Some(settlement) = settlement {
        builder = builder.connect(settlement);
    }
    let mpp = mpp::server::Mpp::create_stripe(builder).map_err(|e| unknown(e.to_string()))?;

    // The challenge a request without a credential gets from this route.
    let issued = mpp
        .stripe_charge_with_options(&amount, options())
        .map_err(|e| unknown(e.to_string()))?;
    let issued_request = issued
        .request
        .decode_value()
        .map_err(|e| unknown(e.to_string()))?;
    let intent = changes.get("intent").and_then(Value::as_str);
    let expires = changes.get("expires").and_then(Value::as_str);
    let changed_request = changes.get("request").filter(|value| !value.is_null());
    let mut challenge = issued;
    if intent.is_some() || expires.is_some() || changed_request.is_some() {
        // Re-signed with the server's secret, keeping the other fields, so
        // only the changed field can make the SDK reject it.
        if let Some(intent) = intent {
            // As received on the wire: IntentName::new lowercases, but a
            // parsed credential keeps the intent's case, which the id binds.
            challenge.intent =
                serde_json::from_value(json!(intent)).map_err(|e| unknown(e.to_string()))?;
        }
        if let Some(expires) = expires {
            challenge.expires = Some(expires.to_string());
        }
        if let Some(changed_request) = changed_request {
            challenge.request =
                Base64UrlJson::from_value(changed_request).map_err(|e| unknown(e.to_string()))?;
        }
        challenge.id = mpp::protocol::core::compute_challenge_id_with_header(
            SECRET_KEY,
            &challenge.realm,
            challenge.method.as_str(),
            challenge.intent.as_str(),
            challenge.request.raw(),
            challenge.expires.as_deref(),
            challenge.digest.as_deref(),
            challenge.opaque.as_ref().map(|opaque| opaque.raw()),
            challenge.header.as_deref(),
        );
    }
    if let Some(id) = changes.get("id").and_then(Value::as_str) {
        challenge.id = id.to_string();
    }
    let credential = PaymentCredential::new(challenge.to_echo(), payload);

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| unknown(e.to_string()))?;
    let present = || mpp.stripe_verify_charge_with_options(&credential, &amount, options());
    let mut responses = Vec::new();
    if input.get("concurrent") == Some(&Value::Bool(true)) {
        let (first, second) = runtime.block_on(async { tokio::join!(present(), present()) });
        responses.extend([first, second]);
        responses.sort_by_key(Result::is_err);
    } else {
        for _ in 0..attempts {
            responses.push(runtime.block_on(present()));
        }
    }
    let mut results = Vec::new();
    for verified in responses {
        // A request the Stripe stub could not serve means the setup is
        // broken, so the outcome, even a rejection, says nothing about the SDK.
        if let Some(call) = unexpected.lock().ok().and_then(|slot| slot.clone()) {
            return Err(unknown(format!("fake Stripe received {call}")));
        }
        match verified {
            Ok(receipt) => {
                let mut receipt_value = json!({
                    "status": receipt.status,
                    "method": receipt.method,
                    "timestamp": "2026-01-29T12:00:30Z",
                    "reference": receipt.reference,
                });
                if let Some(external_id) = receipt.external_id {
                    receipt_value["externalId"] = json!(external_id);
                }
                results.push(json!({ "ok": true, "receipt": receipt_value }));
            }
            Err(e) if e.code.map(|code| code.as_str()) == Some("network-error") => {
                return Err(unknown(e.to_string()));
            }
            Err(_) => results.push(json!({ "ok": false })),
        }
    }

    // A repeated create with the same parameters and idempotency key is one
    // PaymentIntent to Stripe.
    let creates = creates.lock().map_err(|e| unknown(e.to_string()))?.clone();
    let mut seen = std::collections::HashSet::new();
    let mut payment_intents = Vec::new();
    for create in &creates {
        let call = normalize_payment_intent_create(create, &challenge.id, &spt);
        if seen.insert(json!([call, create.idempotency_key]).to_string()) {
            payment_intents.push(call);
        }
    }
    let mut output = json!({ "results": results, "paymentIntents": payment_intents });
    if input.get("issuedRequest").and_then(Value::as_bool) == Some(true) {
        // The charge request the route's challenge was issued with, decoded.
        output["issuedRequest"] = issued_request;
    }
    Ok(output)
}

fn legacy_command_for_operation(op: &str) -> Option<&'static str> {
    match op {
        "challenge.parse" => Some("parse-www-authenticate"),
        "challenge.format" => Some("format-www-authenticate"),
        "credential.parse" => Some("parse-authorization"),
        "credential.format" => Some("format-authorization"),
        "receipt.parse" => Some("parse-receipt"),
        "receipt.format" => Some("format-receipt"),
        "base64url.encode" => Some("base64url-encode"),
        "base64url.decode" => Some("base64url-decode"),
        "challenge.id" => Some("generate-challenge-id"),
        "tempo.proof.typed_data" => Some("tempo-proof-typed-data"),
        _ => None,
    }
}

fn legacy_input_for_operation(op: &str, input: &Value) -> Result<String, String> {
    if op.ends_with(".parse") {
        return input
            .get("header")
            .and_then(|v| v.as_str())
            .map(|value| value.to_string())
            .ok_or_else(|| "missing header".to_string());
    }
    if op.starts_with("base64url.") {
        return input
            .get("text")
            .and_then(|v| v.as_str())
            .map(|value| value.to_string())
            .ok_or_else(|| "missing text".to_string());
    }
    serde_json::to_string(input).map_err(|e| e.to_string())
}

fn run_legacy_command(command: &str, input: &str, env: &[(&str, &str)]) -> Value {
    let executable = match std::env::current_exe() {
        Ok(value) => value,
        Err(e) => {
            return json!({ "success": false, "error": e.to_string(), "error_type": "unknown_error" })
        }
    };
    let mut child = match Command::new(executable)
        .arg(command)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .envs(env.iter().copied())
        .spawn()
    {
        Ok(value) => value,
        Err(e) => {
            return json!({ "success": false, "error": e.to_string(), "error_type": "unknown_error" })
        }
    };
    if let Some(mut stdin) = child.stdin.take() {
        if let Err(e) = stdin.write_all(input.as_bytes()) {
            return json!({ "success": false, "error": e.to_string(), "error_type": "unknown_error" });
        }
    }
    let output = match child.wait_with_output() {
        Ok(value) => value,
        Err(e) => {
            return json!({ "success": false, "error": e.to_string(), "error_type": "unknown_error" })
        }
    };
    if !output.status.success() {
        return json!({
            "success": false,
            "error": String::from_utf8_lossy(&output.stderr).to_string(),
            "error_type": "unknown_error",
        });
    }
    serde_json::from_slice(&output.stdout).unwrap_or_else(
        |e| json!({ "success": false, "error": e.to_string(), "error_type": "unknown_error" }),
    )
}

fn print_adapter_from_legacy(op: &str, result: Value) {
    if result.get("success").and_then(|v| v.as_bool()) == Some(false) {
        print_adapter_error(
            result.get("error").and_then(|v| v.as_str()).unwrap_or(""),
            result
                .get("error_type")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown_error"),
        );
        return;
    }
    let value = if result.get("success").is_some() {
        result.get("result").cloned().unwrap_or(Value::Null)
    } else {
        result
    };
    print_adapter_success(adapter_value_for_operation(op, value));
}

fn adapter_value_for_operation(op: &str, result: Value) -> Value {
    if op.ends_with(".format") {
        return json!({ "header": result });
    }
    if op.starts_with("base64url.") {
        return json!({ "text": result });
    }
    if op == "challenge.id" {
        return json!({ "id": result });
    }
    result
}

struct ChallengeIdParams<'a> {
    secret_key: &'a str,
    realm: &'a str,
    method: &'a str,
    intent: &'a str,
    request: &'a Value,
    expires: Option<&'a str>,
    digest: Option<&'a str>,
    header: Option<&'a str>,
    opaque: Option<&'a str>,
}

fn generate_conformance_challenge_id(params: ChallengeIdParams<'_>) -> Result<String, String> {
    const MINIMUM_SECRET_KEY_BYTES: usize = 32;

    if params.secret_key.len() < MINIMUM_SECRET_KEY_BYTES {
        return Err(format!(
            "secretKey must be at least {} bytes",
            MINIMUM_SECRET_KEY_BYTES
        ));
    }

    // The binding helper alone silently drops unrecognized names. Use the
    // SDK's header parser before computing the ID, preserving the implicit default.
    let header = if mpp::protocol::core::is_default_credential_header(params.header) {
        None
    } else {
        mpp::protocol::core::parse_advertised_credential_header(params.header)
            .map_err(|e| e.to_string())?
    };
    // The SDK's JCS (RFC 8785) encoding, which mppx's challenge id binds.
    let request_b64 = Base64UrlJson::from_value(params.request)
        .map_err(|e| e.to_string())?
        .raw()
        .to_string();
    Ok(mpp::compute_challenge_id_with_header(
        params.secret_key,
        params.realm,
        params.method,
        params.intent,
        &request_b64,
        params.expires,
        params.digest,
        params.opaque,
        header.as_deref(),
    ))
}
