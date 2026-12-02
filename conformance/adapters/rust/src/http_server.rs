//! The `http.server` operation: a payment-protected HTTP server for the pair
//! tests, built on mpp-rs's server engine. Each route runs mpp-rs's Axum
//! extractors (`MppCharge`, or `MppChargeWithBody` for a request with a
//! body) over a `ChargeChallenger` holding one `Mpp` handler per offer, so
//! mpp-rs decides the route's flow: its identity verifiers first, then a 402
//! with the route's challenges ranked by `compose` from the request's
//! `Accept-Payment`, or the Credential's verification and settlement.
//! Connections are read and written here, one request each, like the
//! adapter's other local servers.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::pin::Pin;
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
use mpp::{ChargeMethod, ErrorCode, MppError, VerificationError};
use serde::Deserialize;
use serde_json::{json, Value};

/// The fixed receipt timestamp every stand-in settlement returns.
const RECEIPT_TIMESTAMP: &str = "2026-01-01T00:00:00Z";

/// The problem body a route's own handler answers a denied paid request with.
const DENIED_PAID_BODY: &str = r#"{"type":"about:blank","title":"Forbidden","status":403,"detail":"payment verified; access denied by policy"}"#;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct HttpServerInput {
    #[serde(default)]
    port: u16,
    realm: String,
    secret_key: String,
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
}

impl ConformanceChargeMethod {
    fn settle(
        &self,
        credential: &PaymentCredential,
        request: &ChargeRequest,
    ) -> Result<Receipt, VerificationError> {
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
        let first_use = self
            .settled
            .lock()
            .map(|mut settled| settled.insert(credential.challenge.id.clone()))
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
/// Challenges carry no body digest, as mppx issues them; a credential whose
/// challenge binds one is checked against the request body by mpp-rs.
struct RouteChallenger {
    secret_key: String,
    offers: Arc<Vec<RouteOffer>>,
    credential_header: String,
    accept_payment: Option<String>,
}

impl RouteChallenger {
    fn offered(&self) -> Vec<PaymentChallenge> {
        let challenges = self
            .offers
            .iter()
            .map(|offer| {
                let payment = &offer.payment;
                PaymentChallenge::with_secret_key_full(
                    &self.secret_key,
                    payment.realm(),
                    payment.method_name(),
                    offer.intent.as_str(),
                    offer.request.clone(),
                    offer.expires.as_deref(),
                    None,
                    offer.description.as_deref(),
                    offer.opaque.clone(),
                    payment.requires_auth().then(|| payment.credential_header()),
                )
            })
            .collect();
        compose(challenges, self.accept_payment.as_deref())
    }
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
        self.offered()
            .into_iter()
            .next()
            .ok_or_else(|| "route has no offers".to_string())
    }

    fn challenges(
        &self,
        _amount: &str,
        _options: ChallengeOptions,
    ) -> Result<Vec<PaymentChallenge>, String> {
        Ok(self.offered())
    }

    fn challenges_with_body(
        &self,
        amount: &str,
        options: ChallengeOptions,
        _body: &[u8],
    ) -> Result<Vec<PaymentChallenge>, String> {
        self.challenges(amount, options)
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
}

impl Route {
    /// Run mpp-rs's extractor for `request`, then answer with the paid
    /// response and its receipt, or with mpp-rs's rejection.
    async fn respond(&self, mut request: http::Request<Body>, has_body: bool) -> Response {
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

fn build_routes(input: HttpServerInput) -> Result<HashMap<String, Arc<Route>>, String> {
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
            };
            let mut payment = Mpp::new(method, input.realm.as_str(), input.secret_key.as_str())
                .with_requires_auth(input.requires_auth);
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
        };
        routes.insert(route.path, Arc::new(served));
    }
    Ok(routes)
}

/// A started `http.server`: its listener and routes.
pub struct HttpServer {
    listener: TcpListener,
    routes: Arc<HashMap<String, Arc<Route>>>,
}

impl HttpServer {
    /// Build the scenario's routes and listen on `127.0.0.1:<port>`.
    pub fn start(input: &Value) -> Result<Self, String> {
        let input: HttpServerInput =
            serde_json::from_value(input.clone()).map_err(|e| e.to_string())?;
        let port = input.port;
        let routes = build_routes(input)?;
        let listener = TcpListener::bind(("127.0.0.1", port)).map_err(|e| e.to_string())?;
        Ok(Self {
            listener,
            routes: Arc::new(routes),
        })
    }

    /// The server's base URL.
    pub fn url(&self) -> Result<String, String> {
        let address = self.listener.local_addr().map_err(|e| e.to_string())?;
        Ok(format!("http://{address}"))
    }

    /// Serve one request per connection until the process is terminated.
    pub fn serve(self) {
        for stream in self.listener.incoming() {
            let Ok(stream) = stream else { continue };
            let routes = Arc::clone(&self.routes);
            std::thread::spawn(move || {
                let _ = answer(stream, &routes);
            });
        }
    }
}

fn answer(stream: TcpStream, routes: &HashMap<String, Arc<Route>>) -> io::Result<()> {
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
        Some(route) => {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            runtime.block_on(async {
                let (parts, body) = route.respond(request, has_body).await.into_parts();
                let body = axum::body::to_bytes(body, usize::MAX)
                    .await
                    .map_err(io::Error::other)?;
                Ok::<_, io::Error>(http::Response::from_parts(parts, body.to_vec()))
            })?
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
