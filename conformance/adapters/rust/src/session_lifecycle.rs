//! The `tempo.session.lifecycle_node` operation: mpp-rs's session client pays
//! a local server built on mpp-rs's session method, as its multi-fetch example
//! does, against a dev Tempo node. The client opens a channel with the
//! deposit, pays each request with a voucher, tops up automatically when the
//! deposit runs out, then closes; the server's method broadcasts the open and
//! top-up and closes the channel on chain.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use mpp::client::{Fetch, TempoSessionProvider};
use mpp::protocol::core::extract_payment_scheme;
use mpp::server::{
    deduct_from_channel, tempo, tempo_provider, Mpp, SessionChallengeOptions, SessionChannelStore,
    SessionMethodConfig, TempoChargeMethod, TempoConfig, TempoProvider, TempoSessionMethod,
};
use mpp::tempo::SessionCredentialPayload;
use mpp::{parse_authorization, parse_receipt, PrivateKeySigner};
use serde::Deserialize;
use serde_json::{json, Value};

/// The fixed payee: the dev chain's second funded account.
const PAYEE_KEY: &str = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d";
/// The dev chain's ID.
const DEV_CHAIN_ID: u64 = 1337;
/// The TIP-1034 channel escrow precompile.
const ESCROW: &str = "0x4d50500000000000000000000000000000000000";
/// pathUSD.
const CURRENCY: &str = "0x20c0000000000000000000000000000000000000";

type Handler = Mpp<TempoChargeMethod<TempoProvider>, TempoSessionMethod<TempoProvider>>;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Input {
    rpc_url: String,
    deposit: String,
    price: String,
    requests: u32,
    top_up: String,
}

/// The session server: its handler, channel store, prices and accepted top-ups.
struct Server {
    payment: Handler,
    store: Arc<SessionChannelStore>,
    price: String,
    price_units: u128,
    deposit: String,
    top_ups: AtomicU64,
}

impl Server {
    fn challenge(&self) -> (u16, Vec<(String, String)>, Vec<u8>) {
        let challenge = self.payment.session_challenge_with_details(
            &self.price,
            CURRENCY,
            self.payment.recipient().unwrap_or_default(),
            SessionChallengeOptions {
                unit_type: Some("request"),
                suggested_deposit: Some(&self.deposit),
                ..Default::default()
            },
        );
        match challenge.and_then(|c| c.to_header()) {
            Ok(header) => (
                402,
                vec![("WWW-Authenticate".into(), header)],
                b"Payment required".to_vec(),
            ),
            Err(_) => (500, vec![], vec![]),
        }
    }

    /// Answer one request the way the SDK's session example does.
    async fn respond(&self, authorization: Option<&str>) -> (u16, Vec<(String, String)>, Vec<u8>) {
        let Some(credential) = authorization
            .and_then(extract_payment_scheme)
            .and_then(|s| parse_authorization(s).ok())
        else {
            return self.challenge();
        };
        let payload = credential.payload_as::<SessionCredentialPayload>().ok();
        let Ok(result) = self.payment.verify_session(&credential).await else {
            return self.challenge();
        };
        let Ok(receipt) = result.receipt.to_header() else {
            return (500, vec![], vec![]);
        };
        let headers = vec![("Payment-Receipt".to_string(), receipt)];
        let channel_id = match payload {
            Some(SessionCredentialPayload::Open { channel_id, .. }) => channel_id,
            Some(SessionCredentialPayload::Voucher { .. }) => result.receipt.reference.clone(),
            Some(SessionCredentialPayload::TopUp { .. }) => {
                self.top_ups.fetch_add(1, Ordering::SeqCst);
                return (200, headers, b"{}".to_vec());
            }
            _ => return (200, headers, b"{}".to_vec()),
        };
        match deduct_from_channel(self.store.as_ref(), &channel_id, self.price_units).await {
            Ok(_) => (200, headers, b"paid".to_vec()),
            Err(_) => self.challenge(),
        }
    }
}

/// Read one HTTP/1.1 request, answer it and close the connection.
fn answer(stream: TcpStream, server: &Server, runtime: &tokio::runtime::Runtime) -> io::Result<()> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut line = String::new();
    reader.read_line(&mut line)?;
    let mut authorization = None;
    let mut content_length = 0;
    loop {
        let mut header = String::new();
        if reader.read_line(&mut header)? == 0 || header == "\r\n" {
            break;
        }
        if let Some((name, value)) = header.split_once(':') {
            let value = value.trim().to_string();
            if name.eq_ignore_ascii_case("content-length") {
                content_length = value.parse().unwrap_or(0);
            } else if name.eq_ignore_ascii_case("authorization") {
                authorization = Some(value);
            }
        }
    }
    let mut body = vec![0; content_length];
    reader.read_exact(&mut body)?;
    let (status, headers, body) = runtime.block_on(server.respond(authorization.as_deref()));
    let mut stream = stream;
    write!(stream, "HTTP/1.1 {status} \r\n")?;
    for (name, value) in headers {
        write!(stream, "{name}: {value}\r\n")?;
    }
    write!(
        stream,
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )?;
    stream.write_all(&body)?;
    stream.flush()
}

/// Run the lifecycle and report what the server accepted.
pub fn run(input: &Value, payer_key: &str) -> Result<Value, String> {
    let input: Input = serde_json::from_value(input.clone()).map_err(|e| e.to_string())?;
    let price_units: u128 = input.price.parse().map_err(|_| "invalid price")?;
    let top_up: u128 = input.top_up.parse().map_err(|_| "invalid topUp")?;
    let payee: PrivateKeySigner = PAYEE_KEY.parse().map_err(|_| "invalid payee key")?;
    let payer: PrivateKeySigner = payer_key.parse().map_err(|_| "invalid payer key")?;
    let recipient = format!("{:#x}", payee.address());
    let store = Arc::new(SessionChannelStore::new());
    let method = TempoSessionMethod::new(
        tempo_provider(&input.rpc_url).map_err(|e| e.to_string())?,
        store.clone(),
        SessionMethodConfig {
            escrow_contract: ESCROW.parse().map_err(|_| "invalid escrow")?,
            chain_id: DEV_CHAIN_ID,
            min_voucher_delta: 0,
        },
    )
    .with_close_signer(payee);
    let payment = Mpp::create(
        tempo(TempoConfig {
            recipient: &recipient,
        })
        .rpc_url(&input.rpc_url)
        .chain_id(DEV_CHAIN_ID)
        .currencies([CURRENCY])
        .realm("127.0.0.1")
        // A per-run HMAC key for challenge IDs.
        .secret_key(&PrivateKeySigner::random().to_bytes().to_string()),
    )
    .map_err(|e| e.to_string())?
    .with_session_method(method);
    let server = Arc::new(Server {
        payment,
        store,
        price: input.price.clone(),
        price_units,
        deposit: input.deposit.clone(),
        top_ups: AtomicU64::new(0),
    });

    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let url = format!(
        "http://{}/paid",
        listener.local_addr().map_err(|e| e.to_string())?
    );
    let serving = Arc::clone(&server);
    std::thread::spawn(move || {
        let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        else {
            return;
        };
        for stream in listener.incoming() {
            let Ok(stream) = stream else { continue };
            let _ = answer(stream, &serving, &runtime);
        }
    });

    let provider = TempoSessionProvider::new(payer, &input.rpc_url)
        .map_err(|e| e.to_string())?
        .with_top_up_amount(top_up);
    let client = reqwest::Client::new();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    runtime.block_on(async {
        let mut amounts = Vec::new();
        for _ in 0..input.requests {
            // send_with_payment pays only requests that opt in with Accept-Payment.
            let request = client.get(&url).header("Accept-Payment", "tempo/session");
            let Ok(response) = request.send_with_payment(&provider).await else {
                break;
            };
            let receipt = response
                .headers()
                .get("payment-receipt")
                .and_then(|h| h.to_str().ok())
                .and_then(|s| parse_receipt(s).ok());
            let accepted = receipt
                .as_ref()
                .and_then(|r| r.extensions.get("acceptedCumulative"))
                .and_then(Value::as_str)
                .map(str::to_string);
            match accepted {
                Some(amount) if response.status() == reqwest::StatusCode::OK => {
                    amounts.push(amount)
                }
                _ => break,
            }
        }
        let receipt = provider
            .close(&client, &url)
            .await
            .map_err(|e| e.to_string())?;
        // The provider forgets a channel only once the chain shows its escrow unfunded.
        let closed = receipt.is_some_and(|r| r.is_success())
            && provider.channels().values().all(|entry| !entry.opened);
        Ok(json!({
            "accepted": amounts.len(),
            "topUps": server.top_ups.load(Ordering::SeqCst),
            "voucherAmounts": amounts,
            "closed": closed,
        }))
    })
}
