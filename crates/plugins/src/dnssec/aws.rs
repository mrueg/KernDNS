//! `key aws_secretsmanager SECRET...`: DNSSEC key pairs from AWS Secrets
//! Manager. Port of `ParseKeyFromAWSSecretsManager` in
//! `plugin/dnssec/dnskey.go`.
//!
//! The secret string is JSON with the DNSKEY record (`key`) and the private
//! key file's text (`private`). The SDK's default configuration applies, as
//! for Go's `config.LoadDefaultConfig`: region, credentials and endpoint
//! from the environment (`AWS_REGION`, `AWS_ACCESS_KEY_ID`,
//! `AWS_PROFILE`, `AWS_ENDPOINT_URL_SECRETS_MANAGER`, ...), the shared
//! config and credentials files, web identity tokens (IRSA), SSO,
//! `credential_process`, and the ECS and EC2 instance metadata endpoints.
//! HTTPS is hyper-rustls with ring, like the rest of KernDNS.

use aws_config::BehaviorVersion;
use aws_sdk_secretsmanager::config::http::HttpResponse;
use aws_sdk_secretsmanager::error::{DisplayErrorContext, ProvideErrorMetadata, SdkError};
use aws_sdk_secretsmanager::operation::RequestId;
use aws_sdk_secretsmanager::operation::get_secret_value::GetSecretValueError;
use aws_smithy_http_client::tls::{self, rustls_provider::CryptoMode};
use kerndns_core::proto::rr::RecordType;
use serde::de::{Deserializer, MapAccess, Visitor};

use super::key::{Key, key_from_parts};
use crate::file::zonefile::new_rr;

/// The configuration `LoadDefaultConfig` gives: the default provider
/// chains, over an HTTPS client with ring.
pub(super) fn default_loader() -> aws_config::ConfigLoader {
    let http = aws_smithy_http_client::Builder::new()
        .tls_provider(tls::Provider::Rustls(CryptoMode::Ring))
        .build_https();
    aws_config::defaults(BehaviorVersion::latest()).http_client(http)
}

/// `ParseKeyFromAWSSecretsManager`: fetch `secret_id` and read the key pair
/// in it. Setup is synchronous, so this runs the SDK on a runtime of its
/// own, on its own thread (setup may run inside the server's runtime).
pub fn parse_key_from_aws_secrets_manager(secret_id: &str) -> Result<Key, String> {
    parse_key_with(default_loader(), secret_id)
}

pub(super) fn parse_key_with(loader: aws_config::ConfigLoader, secret_id: &str) -> Result<Key, String> {
    let secret = std::thread::scope(|s| {
        s.spawn(|| {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| e.to_string())?;
            rt.block_on(get_secret_string(loader, secret_id))
        })
        .join()
        .unwrap_or_else(|_| Err("AWS Secrets Manager client panicked".to_string()))
    })?;
    key_from_secret(&secret)
}

async fn get_secret_string(loader: aws_config::ConfigLoader, secret_id: &str) -> Result<String, String> {
    let cfg = loader.load().await;
    let client = aws_sdk_secretsmanager::Client::new(&cfg);
    let out = client
        .get_secret_value()
        .secret_id(secret_id)
        .send()
        .await
        .map_err(|e| operation_error(&e))?;
    // CoreDNS dereferences SecretString unchecked (a binary secret crashes it)
    out.secret_string
        .ok_or_else(|| format!("secret {secret_id} has no SecretString (binary secrets are not supported)"))
}

/// The error as the Go SDK words it: `operation error Secrets Manager:
/// GetSecretValue, https response error StatusCode: 400, RequestID: ...,
/// ResourceNotFoundException: ...` for an error response, the SDK's own
/// description of the failure otherwise.
fn operation_error(e: &SdkError<GetSecretValueError, HttpResponse>) -> String {
    let detail = match e {
        SdkError::ServiceError(ctx) => format!(
            "https response error StatusCode: {}, RequestID: {}, {}: {}",
            ctx.raw().status().as_u16(),
            e.request_id().unwrap_or_default(),
            e.code().unwrap_or("UnknownError"),
            e.message().unwrap_or_default()
        ),
        _ => DisplayErrorContext(e).to_string(),
    };
    format!("operation error Secrets Manager: GetSecretValue, {detail}")
}

/// The secret's JSON, `SecretKeyData`, decoded like Go's `json.Unmarshal`:
/// field names match case-insensitively, a later duplicate wins, `null`
/// leaves a field empty and a missing one is empty.
#[derive(Default)]
struct SecretKeyData {
    key: String,
    private: String,
}

impl<'de> serde::Deserialize<'de> for SecretKeyData {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = SecretKeyData;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("an object")
            }
            fn visit_unit<E>(self) -> Result<SecretKeyData, E> {
                Ok(SecretKeyData::default())
            }
            fn visit_map<A: MapAccess<'de>>(self, mut m: A) -> Result<SecretKeyData, A::Error> {
                let mut out = SecretKeyData::default();
                let mut type_err = None;
                while let Some(k) = m.next_key::<String>()? {
                    let v: serde_json::Value = m.next_value()?;
                    let field = if k.eq_ignore_ascii_case("key") {
                        ("key", &mut out.key)
                    } else if k.eq_ignore_ascii_case("private") {
                        ("private", &mut out.private)
                    } else {
                        continue;
                    };
                    match v {
                        serde_json::Value::String(s) => *field.1 = s,
                        serde_json::Value::Null => {}
                        other => {
                            type_err.get_or_insert(format!(
                                "json: cannot unmarshal {} into Go struct field SecretKeyData.{} of type string",
                                json_kind(&other),
                                field.0
                            ));
                        }
                    }
                }
                match type_err {
                    Some(e) => Err(serde::de::Error::custom(e)),
                    None => Ok(out),
                }
            }
        }
        d.deserialize_any(V)
    }
}

fn json_kind(v: &serde_json::Value) -> &'static str {
    match v {
        serde_json::Value::Null => "null",
        serde_json::Value::Bool(_) => "bool",
        serde_json::Value::Number(_) => "number",
        serde_json::Value::String(_) => "string",
        serde_json::Value::Array(_) => "array",
        serde_json::Value::Object(_) => "object",
    }
}

/// The key pair in a secret string, with CoreDNS's errors.
pub(super) fn key_from_secret(secret: &str) -> Result<Key, String> {
    let data: SecretKeyData = match serde_json::from_str::<serde_json::Value>(secret) {
        Err(e) if e.is_eof() => return Err("unexpected end of JSON input".into()),
        Err(e) => return Err(e.to_string()),
        Ok(v @ (serde_json::Value::Object(_) | serde_json::Value::Null)) => {
            serde_json::from_value(v).map_err(|e| e.to_string())?
        }
        Ok(v) => {
            return Err(format!(
                "json: cannot unmarshal {} into Go value of type dnssec.SecretKeyData",
                json_kind(&v)
            ));
        }
    };
    let record = new_rr(&data.key)
        .map_err(|e| e.to_string())?
        .filter(|r| r.record_type() == RecordType::DNSKEY)
        .ok_or("invalid public key format")?;
    key_from_parts(record, &data.private)
}
