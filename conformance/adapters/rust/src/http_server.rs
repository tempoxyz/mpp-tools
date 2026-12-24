//! The `http.server` operation: a payment-protected HTTP server for the pair
//! tests, built on mpp-rs's server engine. Each route runs mpp-rs's Axum
//! extractors (`MppCharge`, or `MppChargeWithBody` for a request with a
//! body) over a `ChargeChallenger` holding one `Mpp` handler per offer, so
//! mpp-rs decides the route's flow: its identity verifiers first, then a 402
//! with the route's challenges ranked by `compose` from the request's
//! `Accept-Payment`, or the Credential's verification and settlement.
//! Connections are read and written here, one request each, like the
//! adapter's other local servers. GET `/.counters` answers the server's
//! running totals of paid resource responses and settlements.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::extract::{FromRequest, FromRequestParts};
use axum::response::{IntoResponse, Response};
use mpp::identity::{
    BoxFuture, Handle, IdentityRequest, Rejection, RouteIdentity, Verification, Verifier,
};
use mpp::protocol::core::{
    parse_authorization, Base64UrlJson, PaymentChallenge, PaymentCredential, Receipt,
};
use mpp::protocol::intents::ChargeRequest;
use mpp::server::axum::{
    ChallengeOptions, ChargeChallenger, ChargeConfig, MppCharge, MppChargeWithBody, WithReceipt,
};
use mpp::server::{compose, Mpp};
use mpp::{ChargeMethod, ChargeValidation, ErrorCode, MppError, VerificationError};
use serde::Deserialize;
use serde_json::{json, Value};

/// The fixed receipt timestamp every stand-in settlement returns.
const RECEIPT_TIMESTAMP: &str = "2026-01-01T00:00:00Z";

/// The problem body a route's own handler answers a denied paid request with.
const DENIED_PAID_BODY: &str = r#"{"type":"about:blank","title":"Forbidden","status":403,"detail":"payment verified; access denied by policy"}"#;

/// The problem body a route answers a validated paid request with while its
/// resource is missing.
const GONE_PAID_BODY: &str =
    r#"{"type":"about:blank","title":"Not Found","status":404,"detail":"resource not found"}"#;

/// Where the server reports its counters; route paths cannot contain a dot.
const COUNTERS_PATH: &str = "/.counters";

/// The server's running totals: paid resource responses its routes produced,
/// settlements its stand-in method made, route requests that carried a
/// Payment credential, and 402 responses its routes sent.
#[derive(Default)]
struct Counters {
    handled: AtomicU64,
    settled: AtomicU64,
    credentials: AtomicU64,
    challenged: AtomicU64,
}

impl Counters {
    fn to_json(&self) -> String {
        json!({
            "handled": self.handled.load(Ordering::SeqCst),
            "settled": self.settled.load(Ordering::SeqCst),
            "credentials": self.credentials.load(Ordering::SeqCst),
            "challenged": self.challenged.load(Ordering::SeqCst),
        })
        .to_string()
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct HttpServerInput {
    #[serde(default)]
    port: u16,
    realm: String,
    secret_key: String,
    /// Earlier challenge-binding secrets the server still accepts
    /// Challenges bound with, after a rotation.
    #[serde(default)]
    previous_secret_keys: Vec<String>,
    #[serde(default)]
    requires_auth: bool,
    routes: Vec<RouteInput>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RouteInput {
    path: String,
    offers: Vec<OfferInput>,
    #[serde(default)]
    echo_headers: Vec<String>,
    #[serde(default)]
    bearer_auth: Option<BearerAuthInput>,
    #[serde(default)]
    denied_paid_requests: u64,
    #[serde(default)]
    gone_paid_requests: u64,
}

/// A route's other authentication: the bearer token it accepts and, when
/// set, a token it recognizes but refuses.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BearerAuthInput {
    token: String,
    #[serde(default)]
    denied_token: Option<String>,
}

/// Prefix of a `start` error for a scenario feature the adapter cannot serve,
/// answered with `unsupported_operation` so the pair runner skips the scenario.
pub const UNSUPPORTED: &str = "unsupported: ";

#[derive(Deserialize)]
struct OfferInput {
    method: String,
    #[serde(default)]
    intent: Option<String>,
    request: ChargeRequest,
    #[serde(default)]
    expires: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    meta: Option<Value>,
}

/// The stand-in charge method every offer uses: its payload is
/// `{ type: "transaction", signature }`, it declines the signature
/// `0xdecline`, settles each challenge once and returns a fixed receipt.
/// Its `validate` stage only reads the settled set, so mpp-rs's
/// `validate_credential` checks a credential without settling it;
/// `broadcast` settles.
///
/// mpp-rs's expected-request verification runs Tempo transfer checks on any
/// credential whose method is `tempo`, which the stand-in's request (recipient
/// `merchant`) cannot pass, so each instance carries its route's request and
/// rejects a credential issued for another one, as that verification would.
#[derive(Clone)]
struct ConformanceChargeMethod {
    name: String,
    route_request: ChargeRequest,
    settled: Arc<Mutex<HashSet<String>>>,
    counters: Arc<Counters>,
}

impl ConformanceChargeMethod {
    /// The non-mutating checks: the route's request, the payload's shape,
    /// the declined signature and a challenge already settled. Returns the
    /// signature.
    fn check<'a>(
        &self,
        credential: &'a PaymentCredential,
        request: &ChargeRequest,
    ) -> Result<&'a str, VerificationError> {
        if request.amount != self.route_request.amount
            || request.currency != self.route_request.currency
            || request.recipient != self.route_request.recipient
        {
            return Err(VerificationError::with_code(
                "credential was issued for a different route",
                ErrorCode::InvalidChallenge,
            ));
        }
        let payload = &credential.payload;
        let signature = match (
            payload.get("type").and_then(Value::as_str),
            payload.get("signature").and_then(Value::as_str),
        ) {
            (Some("transaction"), Some(signature)) => signature,
            _ => {
                return Err(VerificationError::with_code(
                    "payload must be { type: \"transaction\", signature: string }",
                    ErrorCode::InvalidPayload,
                ))
            }
        };
        if signature == "0xdecline" {
            return Err(VerificationError::new("payment declined"));
        }
        let used = self
            .settled
            .lock()
            .map(|settled| settled.contains(&credential.challenge.id))
            .unwrap_or(true);
        if used {
            return Err(VerificationError::with_code(
                "credential already used",
                ErrorCode::CredentialReplayed,
            ));
        }
        Ok(signature)
    }

    fn settle(
        &self,
        credential: &PaymentCredential,
        request: &ChargeRequest,
    ) -> Result<Receipt, VerificationError> {
        let signature = self.check(credential, request)?;
        // Checked and recorded under one lock, so of concurrent requests with
        // one credential only the first settles.
        let first_use = self
            .settled
            .lock()
            .map(|mut settled| {
                let first = settled.insert(credential.challenge.id.clone());
                if first {
                    self.counters.settled.fetch_add(1, Ordering::SeqCst);
                }
                first
            })
            .unwrap_or(false);
        if !first_use {
            return Err(VerificationError::with_code(
                "credential already used",
                ErrorCode::CredentialReplayed,
            ));
        }
        let mut receipt = Receipt::success(self.name.as_str(), format!("ref-{signature}"));
        receipt.timestamp = RECEIPT_TIMESTAMP.to_string();
        Ok(receipt)
    }
}

impl ChargeMethod for ConformanceChargeMethod {
    fn method(&self) -> &str {
        &self.name
    }

    fn supports_validation(&self) -> bool {
        true
    }

    fn validate(
        &self,
        credential: &PaymentCredential,
        request: &ChargeRequest,
    ) -> impl Future<Output = Result<ChargeValidation, VerificationError>> + Send {
        let validation = self
            .check(credential, request)
            .map(|_| ChargeValidation::new(credential, request, Value::Null));
        std::future::ready(validation)
    }

    fn broadcast(
        &self,
        credential: &PaymentCredential,
        request: &ChargeRequest,
    ) -> impl Future<Output = Result<Receipt, VerificationError>> + Send {
        std::future::ready(self.settle(credential, request))
    }

    /// mpp releases before the hook was removed require it (see build.rs).
    #[cfg(mpp_charge_verify)]
    fn verify(
        &self,
        credential: &PaymentCredential,
        request: &ChargeRequest,
    ) -> impl Future<Output = Result<Receipt, VerificationError>> + Send {
        std::future::ready(self.settle(credential, request))
    }
}

/// The bearer token check of a route, as an mpp-rs identity verifier: the
/// route's extractor runs it before it issues a challenge or reads the
/// Payment credential, and answers a rejection with its fixed status (401
/// missing or invalid, 403 forbidden).
struct BearerVerifier {
    token: String,
    denied_token: Option<String>,
}

impl BearerVerifier {
    fn check(&self, header: Option<&str>) -> Verification<String> {
        let Some(header) = header else {
            return Rejection::missing()
                .with_header(
                    http::header::WWW_AUTHENTICATE,
                    http::HeaderValue::from_static("Bearer"),
                )
                .into();
        };
        let bearer = |token: &str| header == format!("Bearer {token}");
        if self.denied_token.as_deref().is_some_and(bearer) {
            return Rejection::forbidden("token not allowed").into();
        }
        if !bearer(&self.token) {
            return Rejection::invalid("invalid token")
                .with_header(
                    http::header::WWW_AUTHENTICATE,
                    http::HeaderValue::from_static("Bearer error=\"invalid_token\""),
                )
                .into();
        }
        Verification::Valid(self.token.clone())
    }
}

impl Verifier for BearerVerifier {
    type Value = String;

    fn reads_authorization(&self) -> bool {
        true
    }

    fn verify<'a>(&'a self, request: &'a IdentityRequest) -> BoxFuture<'a, Verification<String>> {
        let outcome = self.check(request.header(http::header::AUTHORIZATION));
        Box::pin(std::future::ready(outcome))
    }
}

/// One offer of a route: its handler and the challenge it issues.
struct RouteOffer {
    payment: Mpp<ConformanceChargeMethod>,
    intent: String,
    request: Base64UrlJson,
    expires: Option<String>,
    description: Option<String>,
    opaque: Option<Base64UrlJson>,
}

/// The route's charge configuration. Its amount is unused: each offer
/// carries the request it charges.
struct RouteCharge;

impl ChargeConfig for RouteCharge {
    fn amount() -> &'static str {
        "0"
    }
}

/// The `ChargeChallenger` of one route for one request: one challenge per
/// offer, with its own intent, ranked by mpp-rs's `compose` from the
/// request's `Accept-Payment`, and each credential verified by the handler
/// of the offer it echoes.
///
/// A request with a body gets Challenges that bind its digest, as the core
/// spec recommends; mpp-rs checks a credential's digest against the body.
struct RouteChallenger {
    secret_key: String,
    offers: Arc<Vec<RouteOffer>>,
    credential_header: String,
    accept_payment: Option<String>,
}

impl RouteChallenger {
    fn offered(&self, digest: Option<&str>) -> Vec<PaymentChallenge> {
        let challenges = self
            .offers
            .iter()
            .map(|offer| {
                let payment = &offer.payment;
                // The adapter builds each challenge itself, so it adds the
                // per-issuance nonce Mpp's issuance would (on by default).
                let opaque = if payment.nonce() {
                    with_issuance_nonce(offer.opaque.clone())
                } else {
                    offer.opaque.clone()
                };
                PaymentChallenge::with_secret_key_full(
                    &self.secret_key,
                    payment.realm(),
                    payment.method_name(),
                    offer.intent.as_str(),
                    offer.request.clone(),
                    offer.expires.as_deref(),
                    digest,
                    offer.description.as_deref(),
                    opaque,
                    payment.requires_auth().then(|| payment.credential_header()),
                )
            })
            .collect();
        compose(challenges, self.accept_payment.as_deref())
    }
}

/// Add a random `_mpp_nonce` (16 bytes, base64url) to a route's opaque, as
/// mpp-rs's challenge issuance does, so no two issued challenges share an id.
/// An opaque that is not a JSON object is issued as configured, as there.
fn with_issuance_nonce(opaque: Option<Base64UrlJson>) -> Option<Base64UrlJson> {
    let mut members = match opaque.as_ref().map(Base64UrlJson::decode_value) {
        None => serde_json::Map::new(),
        Some(Ok(Value::Object(members))) => members,
        Some(_) => return opaque,
    };
    members.insert("_mpp_nonce".to_string(), Value::String(issuance_nonce()));
    Base64UrlJson::from_value(&Value::Object(members))
        .ok()
        .or(opaque)
}

/// 16 bytes, base64url without padding, unique per call. The adapter has no
/// random-number dependency; std's randomly keyed hasher over a counter is
/// enough for unique test challenges.
fn issuance_nonce() -> String {
    use std::hash::{BuildHasher, Hasher};
    static ISSUED: AtomicU64 = AtomicU64::new(0);
    let issued = ISSUED.fetch_add(1, Ordering::Relaxed);
    let mut bytes = [0u8; 16];
    for (half, chunk) in bytes.chunks_mut(8).enumerate() {
        let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
        hasher.write_u64(issued);
        hasher.write_usize(half);
        chunk.copy_from_slice(&hasher.finish().to_le_bytes());
    }
    mpp::protocol::core::base64url_encode(&bytes)
}

/// The offer whose method, intent and request the credential echoes, else
/// the first offer of its method, else the first offer (whose handler
/// rejects it).
fn offer_for<'a>(offers: &'a [RouteOffer], credential: &PaymentCredential) -> &'a RouteOffer {
    let challenge = &credential.challenge;
    let method = challenge.method.as_str();
    offers
        .iter()
        .find(|offer| {
            offer.payment.method_name() == method
                && offer.intent == challenge.intent.as_str()
                && offer.request.raw() == challenge.request.raw()
        })
        .or_else(|| {
            offers
                .iter()
                .find(|offer| offer.payment.method_name() == method)
        })
        .unwrap_or(&offers[0])
}

impl ChargeChallenger for RouteChallenger {
    fn challenge(
        &self,
        _amount: &str,
        _options: ChallengeOptions,
    ) -> Result<PaymentChallenge, String> {
        self.offered(None)
            .into_iter()
            .next()
            .ok_or_else(|| "route has no offers".to_string())
    }

    fn challenges(
        &self,
        _amount: &str,
        _options: ChallengeOptions,
    ) -> Result<Vec<PaymentChallenge>, String> {
        Ok(self.offered(None))
    }

    fn challenges_with_body(
        &self,
        _amount: &str,
        _options: ChallengeOptions,
        body: &[u8],
    ) -> Result<Vec<PaymentChallenge>, String> {
        if body.is_empty() {
            return Ok(self.offered(None));
        }
        let digest = mpp::body_digest::compute(body);
        Ok(self.offered(Some(digest.as_str())))
    }

    fn verify_payment(
        &self,
        credential_str: &str,
    ) -> Pin<Box<dyn Future<Output = Result<Receipt, String>> + Send>> {
        let verified = self.verify_payment_for_route(credential_str, "", None, None);
        Box::pin(async move { verified.await.map_err(|e| e.to_string()) })
    }

    // Settles only when the returned future is polled, after the route's
    // identity verifiers ran.
    fn verify_payment_for_route(
        &self,
        credential_str: &str,
        _amount: &str,
        _mppx_scope: Option<Value>,
        body: Option<&[u8]>,
    ) -> Pin<Box<dyn Future<Output = Result<Receipt, MppError>> + Send>> {
        let offers = Arc::clone(&self.offers);
        let credential = credential_str.to_string();
        let body = body.map(<[u8]>::to_vec);
        Box::pin(async move {
            let credential = parse_authorization(&credential)?;
            let payment = &offer_for(&offers, &credential).payment;
            let receipt = match &body {
                Some(body) => {
                    payment
                        .broadcast_credential_with_body(&credential, body)
                        .await?
                }
                None => payment.broadcast_credential(&credential).await?,
            };
            Ok(receipt)
        })
    }

    fn credential_header(&self) -> &str {
        &self.credential_header
    }
}

/// One payment-protected route: its offers, identity and paid response.
struct Route {
    path: String,
    secret_key: String,
    offers: Arc<Vec<RouteOffer>>,
    credential_header: String,
    identity: Option<RouteIdentity>,
    echo_headers: Vec<String>,
    /// How many more paid requests the route's own handler refuses.
    denied_paid_requests: Mutex<u64>,
    /// How many more validated paid requests the route answers as gone.
    gone_paid_requests: Mutex<u64>,
    counters: Arc<Counters>,
}

impl Route {
    /// Run mpp-rs's extractor for `request`, then answer with the paid
    /// response and its receipt, or with mpp-rs's rejection.
    async fn respond(&self, mut request: http::Request<Body>, has_body: bool) -> Response {
        if let Some(response) = self.gone(&mut request, has_body).await {
            return response;
        }
        let accept_payment = request
            .headers()
            .get("accept-payment")
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        let echoed = self.echoed(request.headers());
        if let Some(identity) = &self.identity {
            request.extensions_mut().insert(identity.clone());
        }
        let challenger: Arc<dyn ChargeChallenger> = Arc::new(RouteChallenger {
            secret_key: self.secret_key.clone(),
            offers: Arc::clone(&self.offers),
            credential_header: self.credential_header.clone(),
            accept_payment,
        });
        let receipt = if has_body {
            MppChargeWithBody::<RouteCharge>::from_request(request, &challenger)
                .await
                .map(|charge| charge.receipt)
        } else {
            let (mut parts, _) = request.into_parts();
            MppCharge::<RouteCharge>::from_request_parts(&mut parts, &challenger)
                .await
                .map(|charge| charge.receipt)
        };
        match receipt {
            Ok(receipt) => WithReceipt {
                receipt,
                body: self.paid(echoed),
            }
            .into_response(),
            Err(rejection) => rejection.into_response(),
        }
    }

    /// While the route has gone paid requests left, a 404 problem with no
    /// challenge for a request whose Payment credential mpp-rs validates
    /// without settling it, so the same credential pays once the resource is
    /// back. Any other request goes on to the route's normal flow.
    async fn gone(&self, request: &mut http::Request<Body>, has_body: bool) -> Option<Response> {
        let left = |gone: &Mutex<u64>| gone.lock().map(|left| *left).unwrap_or(0);
        if left(&self.gone_paid_requests) == 0 {
            return None;
        }
        let header = request
            .headers()
            .get(self.credential_header.as_str())
            .and_then(|value| value.to_str().ok())
            .filter(|value| {
                value
                    .get(..8)
                    .is_some_and(|scheme| scheme.eq_ignore_ascii_case("payment "))
            })?
            .to_string();
        let credential = parse_authorization(&header).ok()?;
        let payment = &offer_for(&self.offers, &credential).payment;
        let validated = if has_body {
            let body = std::mem::take(request.body_mut());
            let bytes = axum::body::to_bytes(body, usize::MAX).await.ok()?;
            *request.body_mut() = Body::from(bytes.clone());
            payment
                .validate_credential_with_body(&credential, &bytes)
                .await
        } else {
            payment.validate_credential(&credential).await
        };
        validated.ok()?;
        let counted = self
            .gone_paid_requests
            .lock()
            .map(|mut left| match left.checked_sub(1) {
                Some(rest) => {
                    *left = rest;
                    true
                }
                None => false,
            })
            .unwrap_or(false);
        if !counted {
            return None;
        }
        let mut response = Response::new(Body::from(GONE_PAID_BODY));
        *response.status_mut() = http::StatusCode::NOT_FOUND;
        response.headers_mut().insert(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("application/problem+json"),
        );
        Some(response)
    }

    /// Each echoed request header's value, or null.
    fn echoed(&self, headers: &http::HeaderMap) -> Vec<(String, Value)> {
        self.echo_headers
            .iter()
            .map(|name| {
                let value = headers
                    .get(name.as_str())
                    .and_then(|value| value.to_str().ok());
                (name.clone(), json!(value))
            })
            .collect()
    }

    /// The route's own answer to a verified payment: a 403 problem for each
    /// of its first `deniedPaidRequests` paid requests, else
    /// `{ ok: true, path }` plus the echoed headers.
    fn paid(&self, echoed: Vec<(String, Value)>) -> Response {
        let denied = self
            .denied_paid_requests
            .lock()
            .map(|mut left| match left.checked_sub(1) {
                Some(rest) => {
                    *left = rest;
                    true
                }
                None => false,
            })
            .unwrap_or(false);
        if denied {
            let mut response = Response::new(Body::from(DENIED_PAID_BODY));
            *response.status_mut() = http::StatusCode::FORBIDDEN;
            response.headers_mut().insert(
                http::header::CONTENT_TYPE,
                http::HeaderValue::from_static("application/problem+json"),
            );
            return response;
        }
        self.counters.handled.fetch_add(1, Ordering::SeqCst);
        let mut body = serde_json::Map::new();
        body.insert("ok".into(), json!(true));
        body.insert("path".into(), json!(self.path));
        body.extend(echoed);
        let mut response = Response::new(Body::from(Value::Object(body).to_string()));
        response.headers_mut().insert(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("application/json"),
        );
        response
    }
}

fn build_routes(
    input: HttpServerInput,
    counters: &Arc<Counters>,
) -> Result<HashMap<String, Arc<Route>>, String> {
    let settled = Arc::new(Mutex::new(HashSet::new()));
    let mut routes = HashMap::new();
    for route in input.routes {
        if route.offers.is_empty() {
            return Err(format!("route {} has no offers", route.path));
        }
        let mut offers = Vec::with_capacity(route.offers.len());
        for offer in route.offers {
            let request = Base64UrlJson::from_typed(&offer.request).map_err(|e| e.to_string())?;
            let opaque = offer
                .meta
                .as_ref()
                .map(Base64UrlJson::from_value)
                .transpose()
                .map_err(|e| e.to_string())?;
            let method = ConformanceChargeMethod {
                name: offer.method,
                route_request: offer.request,
                settled: Arc::clone(&settled),
                counters: Arc::clone(counters),
            };
            let mut payment = Mpp::new(method, input.realm.as_str(), input.secret_key.as_str())
                .with_requires_auth(input.requires_auth)
                .with_previous_secret_keys(input.previous_secret_keys.iter().cloned());
            if let Some(opaque) = &opaque {
                payment = payment.with_opaque(opaque.clone());
            }
            offers.push(RouteOffer {
                payment,
                intent: offer.intent.unwrap_or_else(|| "charge".to_string()),
                request,
                expires: offer.expires,
                description: offer.description,
                opaque,
            });
        }
        let identity = route.bearer_auth.map(|auth| {
            RouteIdentity::new().verifier(Handle::new(BearerVerifier {
                token: auth.token,
                denied_token: auth.denied_token,
            }))
        });
        let credential_header = offers[0].payment.credential_header().to_string();
        let served = Route {
            path: route.path.clone(),
            secret_key: input.secret_key.clone(),
            offers: Arc::new(offers),
            credential_header,
            identity,
            echo_headers: route.echo_headers,
            denied_paid_requests: Mutex::new(route.denied_paid_requests),
            gone_paid_requests: Mutex::new(route.gone_paid_requests),
            counters: Arc::clone(counters),
        };
        routes.insert(route.path, Arc::new(served));
    }
    Ok(routes)
}

/// A started `http.server`: its listener, routes and counters.
pub struct HttpServer {
    listener: TcpListener,
    routes: Arc<HashMap<String, Arc<Route>>>,
    counters: Arc<Counters>,
}

impl HttpServer {
    /// Build the scenario's routes and listen on `127.0.0.1:<port>`.
    pub fn start(input: &Value) -> Result<Self, String> {
        let input: HttpServerInput =
            serde_json::from_value(input.clone()).map_err(|e| e.to_string())?;
        let port = input.port;
        let counters = Arc::new(Counters::default());
        let routes = build_routes(input, &counters)?;
        let listener = TcpListener::bind(("127.0.0.1", port)).map_err(|e| e.to_string())?;
        Ok(Self {
            listener,
            routes: Arc::new(routes),
            counters,
        })
    }

    /// The server's base URL.
    pub fn url(&self) -> Result<String, String> {
        let address = self.listener.local_addr().map_err(|e| e.to_string())?;
        Ok(format!("http://{address}"))
    }

    /// The URL answering GET with the server's counters.
    pub fn counters_url(&self) -> Result<String, String> {
        Ok(format!("{}{COUNTERS_PATH}", self.url()?))
    }

    /// Serve one request per connection until the process is terminated.
    pub fn serve(self) {
        for stream in self.listener.incoming() {
            let Ok(stream) = stream else { continue };
            let routes = Arc::clone(&self.routes);
            let counters = Arc::clone(&self.counters);
            std::thread::spawn(move || {
                let _ = answer(stream, &routes, &counters);
            });
        }
    }
}

fn answer(
    stream: TcpStream,
    routes: &HashMap<String, Arc<Route>>,
    counters: &Counters,
) -> io::Result<()> {
    let invalid = |e: http::Error| io::Error::new(io::ErrorKind::InvalidData, e);
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut request_line = String::new();
    reader.read_line(&mut request_line)?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("GET").to_string();
    let target = parts.next().unwrap_or("/").to_string();
    let mut builder = http::Request::builder()
        .method(method.as_str())
        .uri(target.as_str());
    let mut content_length = 0;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 || line == "\r\n" {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            let value = value.trim();
            if name.eq_ignore_ascii_case("content-length") {
                content_length = value.parse().unwrap_or(0);
            }
            builder = builder.header(name.trim(), value);
        }
    }
    let mut body = vec![0; content_length];
    reader.read_exact(&mut body)?;
    // A request with a body runs the body-bound extractor, so mpp-rs checks
    // a digest the credential's challenge binds against these bytes.
    let has_body = !body.is_empty();
    let request = builder.body(Body::from(body)).map_err(invalid)?;

    let path = target.split('?').next().unwrap_or("/");
    let response = match routes.get(path) {
        None if path == COUNTERS_PATH => http::Response::builder()
            .header(http::header::CONTENT_TYPE, "application/json")
            .body(counters.to_json().into_bytes())
            .map_err(invalid)?,
        Some(route) => {
            let credential = request
                .headers()
                .get(route.credential_header.as_str())
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.get(..8))
                .is_some_and(|scheme| scheme.eq_ignore_ascii_case("payment "));
            if credential {
                counters.credentials.fetch_add(1, Ordering::SeqCst);
            }
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            let response = runtime.block_on(async {
                let (parts, body) = route.respond(request, has_body).await.into_parts();
                let body = axum::body::to_bytes(body, usize::MAX)
                    .await
                    .map_err(io::Error::other)?;
                Ok::<_, io::Error>(http::Response::from_parts(parts, body.to_vec()))
            })?;
            if response.status() == http::StatusCode::PAYMENT_REQUIRED {
                counters.challenged.fetch_add(1, Ordering::SeqCst);
            }
            response
        }
        None => http::Response::builder()
            .status(http::StatusCode::NOT_FOUND)
            .body(b"not found".to_vec())
            .map_err(invalid)?,
    };

    let mut stream = stream;
    let status = response.status();
    write!(
        stream,
        "HTTP/1.1 {} {}\r\n",
        status.as_u16(),
        status.canonical_reason().unwrap_or("")
    )?;
    for (name, value) in response.headers() {
        if name == http::header::CONTENT_LENGTH || name == http::header::CONNECTION {
            continue;
        }
        stream.write_all(name.as_str().as_bytes())?;
        stream.write_all(b": ")?;
        stream.write_all(value.as_bytes())?;
        stream.write_all(b"\r\n")?;
    }
    let body = response.body();
    write!(
        stream,
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )?;
    stream.write_all(body)?;
    stream.flush()
}
