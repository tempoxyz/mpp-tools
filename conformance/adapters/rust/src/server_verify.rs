//! Route verification uses the SDK's expected-request path. Only the method's
//! terminal payment operation is synthetic.
use mpp::protocol::core::{PaymentCredential, Receipt};
use mpp::protocol::intents::ChargeRequest;
use mpp::{ChargeMethod, ErrorCode, VerificationError};
use serde_json::{json, Value};

#[derive(Clone)]
struct Method {
    name: String,
    refusal: Option<String>,
}

impl ChargeMethod for Method {
    fn method(&self) -> &str {
        &self.name
    }

    async fn broadcast(
        &self,
        _: &PaymentCredential,
        _: &ChargeRequest,
    ) -> Result<Receipt, VerificationError> {
        if let Some(reason) = &self.refusal {
            return Err(VerificationError::new(reason.clone()));
        }
        let mut receipt = Receipt::success(self.name.as_str(), "conformance-receipt");
        receipt.timestamp = "2026-01-29T12:00:00Z".into();
        Ok(receipt)
    }

    #[cfg(feature = "legacy-verify")]
    async fn verify(
        &self,
        credential: &PaymentCredential,
        request: &ChargeRequest,
    ) -> Result<Receipt, VerificationError> {
        self.broadcast(credential, request).await
    }
}

/// Verify a charge Credential against the route and return the SDK verdict.
pub fn run(input: &Value) -> Result<Value, String> {
    if input["intent"] != "charge" {
        return Err("server.verify requires a charge route".into());
    }
    let method = Method {
        name: super::str_field(input, "method"),
        refusal: super::opt_str_field(input, "verificationError"),
    };
    let server = mpp::server::Mpp::new(
        method,
        super::str_field(input, "realm"),
        super::str_field(input, "secretKey"),
    );
    let expected: ChargeRequest =
        serde_json::from_value(input["request"].clone()).map_err(|e| e.to_string())?;
    let echo = &input["credential"];
    let credential = PaymentCredential {
        challenge: super::challenge_from_json(&echo["challenge"])?,
        payload: echo["payload"].clone(),
        source: super::opt_str_field(echo, "source"),
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    match runtime
        .block_on(server.broadcast_credential_with_expected_request(&credential, &expected))
    {
        Ok(receipt) => Ok(json!({"ok":true,"receipt":receipt})),
        Err(error) => {
            let kind = match error.code {
                Some(ErrorCode::InvalidChallenge) => "invalid_challenge",
                Some(ErrorCode::Expired) => "payment_expired",
                None => "verification_failed",
                _ => return Err(format!("unexpected verification code: {:?}", error.code)),
            };
            Ok(json!({"ok":false,"errorType":kind}))
        }
    }
}
