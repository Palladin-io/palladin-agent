//! Agent passkey sign-in messages (`contracts/inject-provider/passkey-v1`). They carry the
//! browser-reported origin and client data in, and only an assertion out; never a key.
use crate::secure_transport::INJECT_PROVIDER_PROTOCOL;
use serde::{Deserialize, Serialize};

/// How long the extension waits for the page's request after the runtime armed the tab.
pub const ARM_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(120);

#[derive(Debug, thiserror::Error)]
#[error("invalid passkey sign-in message")]
pub struct PasskeyMessageError;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PasskeyArm {
    pub protocol: String,
    #[serde(rename = "type")]
    pub message_type: String,
    pub transaction_id: String,
    pub rp_id: String,
}

impl PasskeyArm {
    #[must_use]
    pub fn new(transaction_id: &str, rp_id: &str) -> Self {
        Self {
            protocol: INJECT_PROVIDER_PROTOCOL.into(),
            message_type: "passkey.arm".into(),
            transaction_id: transaction_id.into(),
            rp_id: rp_id.into(),
        }
    }

    pub fn validate(&self) -> Result<(), PasskeyMessageError> {
        valid(
            self.protocol == INJECT_PROVIDER_PROTOCOL
                && self.message_type == "passkey.arm"
                && hex_id(&self.transaction_id)
                && rp_id(&self.rp_id),
        )
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PageRequest {
    pub request_id: String,
    pub origin: String,
    pub rp_id: String,
    #[serde(rename = "clientDataJSON")]
    pub client_data_json: String,
    pub allow_credentials: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PasskeyRequestResult {
    pub protocol: String,
    #[serde(rename = "type")]
    pub message_type: String,
    pub transaction_id: Option<String>,
    pub outcome: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request: Option<PageRequest>,
}

impl PasskeyRequestResult {
    pub fn validate(&self, arm: &PasskeyArm) -> Result<(), PasskeyMessageError> {
        arm.validate()?;
        let request_valid = match (self.outcome.as_str(), &self.request) {
            ("request", Some(request)) => {
                hex_id(&request.request_id)
                    && request.rp_id == arm.rp_id
                    && request.origin.len() <= 2048
                    && base64_url(&request.client_data_json, 4096)
                    && request.allow_credentials.len() <= 64
                    && request
                        .allow_credentials
                        .iter()
                        .all(|id| base64_url(id, 1023))
            }
            ("timeout" | "navigated" | "rejected" | "provider-unavailable", None) => true,
            _ => false,
        };
        valid(
            self.protocol == INJECT_PROVIDER_PROTOCOL
                && self.message_type == "passkey.request"
                && self.transaction_id.as_deref() == Some(arm.transaction_id.as_str())
                && request_valid,
        )
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Assertion {
    pub credential_id: String,
    pub authenticator_data: String,
    pub signature: String,
    pub user_handle: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PasskeyAnswer {
    pub protocol: String,
    #[serde(rename = "type")]
    pub message_type: String,
    pub transaction_id: String,
    pub request_id: String,
    /// `None` refuses the page's request without a credential.
    pub assertion: Option<Assertion>,
}

impl PasskeyAnswer {
    #[must_use]
    pub fn new(transaction_id: &str, request_id: &str, assertion: Option<Assertion>) -> Self {
        Self {
            protocol: INJECT_PROVIDER_PROTOCOL.into(),
            message_type: "passkey.answer".into(),
            transaction_id: transaction_id.into(),
            request_id: request_id.into(),
            assertion,
        }
    }

    pub fn validate(&self) -> Result<(), PasskeyMessageError> {
        let assertion = self.assertion.as_ref().is_none_or(|assertion| {
            base64_url(&assertion.credential_id, 1023)
                && base64_url(&assertion.authenticator_data, 8192)
                && base64_url(&assertion.signature, 8192)
                && assertion
                    .user_handle
                    .as_deref()
                    .is_none_or(|handle| base64_url(handle, 64))
        });
        valid(
            self.protocol == INJECT_PROVIDER_PROTOCOL
                && self.message_type == "passkey.answer"
                && hex_id(&self.transaction_id)
                && hex_id(&self.request_id)
                && assertion,
        )
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PasskeyAnswered {
    pub protocol: String,
    #[serde(rename = "type")]
    pub message_type: String,
    pub transaction_id: Option<String>,
    pub outcome: String,
}

impl PasskeyAnswered {
    pub fn validate(&self, answer: &PasskeyAnswer) -> Result<(), PasskeyMessageError> {
        answer.validate()?;
        valid(
            self.protocol == INJECT_PROVIDER_PROTOCOL
                && self.message_type == "passkey.answered"
                && self.transaction_id.as_deref() == Some(answer.transaction_id.as_str())
                && matches!(self.outcome.as_str(), "delivered" | "rejected"),
        )
    }
}

fn valid(ok: bool) -> Result<(), PasskeyMessageError> {
    if ok { Ok(()) } else { Err(PasskeyMessageError) }
}

fn hex_id(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn rp_id(value: &str) -> bool {
    (1..=253).contains(&value.len())
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'-')
        })
}

fn base64_url(value: &str, max_bytes: usize) -> bool {
    value.len() >= 2
        && value.len() <= max_bytes.div_ceil(3) * 4
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn fixture() -> Value {
        serde_json::from_str(include_str!(
            "../../../contracts/inject-provider/passkey-v1/messages.json"
        ))
        .unwrap()
    }

    #[test]
    fn the_shared_fixture_round_trips_and_every_invalid_message_fails_closed() {
        let fixture = fixture();
        let arm: PasskeyArm = serde_json::from_value(fixture["arm"].clone()).unwrap();
        arm.validate().unwrap();
        let request: PasskeyRequestResult =
            serde_json::from_value(fixture["request"].clone()).unwrap();
        request.validate(&arm).unwrap();
        for answer in ["answer", "refusal"] {
            let answer: PasskeyAnswer = serde_json::from_value(fixture[answer].clone()).unwrap();
            answer.validate().unwrap();
            let answered: PasskeyAnswered =
                serde_json::from_value(fixture["answered"].clone()).unwrap();
            answered.validate(&answer).unwrap();
        }
        for outcome in fixture["endedOutcomes"].as_array().unwrap() {
            let ended: PasskeyRequestResult = serde_json::from_value(serde_json::json!({
                "protocol": INJECT_PROVIDER_PROTOCOL, "type": "passkey.request",
                "transactionId": arm.transaction_id, "outcome": outcome
            }))
            .unwrap();
            ended.validate(&arm).unwrap();
        }
        for case in fixture["invalid"].as_array().unwrap() {
            let message = &case["message"];
            let arm = serde_json::from_value::<PasskeyArm>(message.clone())
                .map_err(|_| PasskeyMessageError)
                .and_then(|arm| arm.validate());
            let answer = serde_json::from_value::<PasskeyAnswer>(message.clone())
                .map_err(|_| PasskeyMessageError)
                .and_then(|answer| answer.validate());
            assert!(arm.is_err() && answer.is_err(), "{}", case["name"]);
        }
    }

    #[test]
    fn a_request_for_another_transaction_or_rp_id_is_refused() {
        let fixture = fixture();
        let arm: PasskeyArm = serde_json::from_value(fixture["arm"].clone()).unwrap();
        let mut request: PasskeyRequestResult =
            serde_json::from_value(fixture["request"].clone()).unwrap();
        request.request.as_mut().unwrap().rp_id = "evil.com".into();
        assert!(request.validate(&arm).is_err());
        let other = PasskeyArm::new(&"c".repeat(32), "example.com");
        let request: PasskeyRequestResult =
            serde_json::from_value(fixture["request"].clone()).unwrap();
        assert!(request.validate(&other).is_err());
    }
}
