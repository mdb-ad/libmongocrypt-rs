//! One driver-owned HTTP or KMIP exchange per child. The parent holds stable Arc
//! allocations until kms_done; each child serializes only its own parser.
use crate::{
    Bytes, Result, kmip,
    kms_message::{Parser, Signing, sign},
    provider::{Credentials, Master, Target},
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD},
};
use std::{ffi::CString, sync::Mutex};

pub struct Child {
    pub provider: CString,
    pub endpoint: CString,
    pub message: Bytes,
    exchange: Mutex<Exchange>,
}

enum State {
    Pending,
    Active,
    Retry,
    Complete(Bytes),
    Failed(String),
}
#[derive(Clone, Copy)]
pub enum Protocol {
    Aws,
    Azure,
    Gcp,
}
#[derive(Clone, Copy)]
pub enum Action {
    Auth,
    Encrypt,
    Decrypt,
}

enum Decoder {
    Http {
        parser: Parser,
        protocol: Protocol,
        action: Action,
    },
    Kmip(kmip::Parser),
}

struct Exchange {
    state: State,
    decoder: Decoder,
    attempts: u32,
    delay: i64,
    retry: bool,
    received: usize,
}

#[derive(serde::Deserialize)]
struct Reply<'a> {
    #[serde(rename = "CiphertextBlob")]
    ciphertext_blob: Option<&'a str>,
    #[serde(rename = "Plaintext")]
    aws_plaintext: Option<&'a str>,
    plaintext: Option<&'a str>,
    ciphertext: Option<&'a str>,
    value: Option<&'a str>,
    access_token: Option<&'a str>,
}

fn cloud_error(body: &[u8]) -> String {
    // A provider can include identifiers or secrets in an error description.
    // Keep only the protocol code, never echo an arbitrary identity response.
    #[derive(serde::Deserialize)]
    struct OAuthError<'a> {
        error: &'a str,
    }
    if let Ok(error) = serde_json::from_slice::<OAuthError>(body)
        && matches!(
            error.error,
            "invalid_client"
                | "invalid_grant"
                | "invalid_request"
                | "invalid_scope"
                | "unauthorized_client"
                | "unsupported_grant_type"
        )
    {
        let minimal = format!("{{\"error\": \"{}\"}}", error.error);
        if body == minimal.as_bytes() {
            return format!("Response body=\n{minimal}");
        }
        return format!("OAuth error: {}", error.error);
    }
    if body.windows(8).any(|s| s == b"AKV10032") {
        return "AKV10032: Invalid issuer.".into();
    }
    "Response body withheld.".into()
}

impl Exchange {
    fn retry(&mut self) -> Result<()> {
        let mut bytes = [0; 4];
        getrandom::fill(&mut bytes).map_err(|_| "randomness unavailable")?;
        self.delay = 1 + i64::from(u32::from_ne_bytes(bytes) % (200_000 << self.attempts));
        self.attempts += 1;
        let Decoder::Http { parser, .. } = &mut self.decoder else {
            return Err("KMIP requests cannot be retried");
        };
        *parser = Parser::new()?;
        self.received = 0;
        self.state = State::Retry;
        Ok(())
    }

    fn accept(&mut self, bytes: Option<&[u8]>) -> std::result::Result<(), String> {
        let Some(bytes) = bytes else {
            if !self.retry {
                return Err("KMS request failed due to network error".into());
            }
            if self.attempts >= 3 {
                return Err("KMS request failed after 3 retries due to a network error".into());
            }
            return Ok(self.retry()?);
        };
        let (parser, protocol, action) = match &mut self.decoder {
            Decoder::Kmip(parser) => {
                if let Some(result) = parser.feed(bytes)? {
                    self.state = State::Complete(result);
                }
                return Ok(());
            }
            Decoder::Http {
                parser,
                protocol,
                action,
            } => (parser, *protocol, *action),
        };
        self.received = self
            .received
            .checked_add(bytes.len())
            .filter(|n| *n <= 16 * 1024 * 1024)
            .ok_or("KMS response too large")?;
        let Some((status, body)) = parser.feed(bytes)? else {
            return Ok(());
        };
        if status != 200 {
            let retryable = self.retry
                && match protocol {
                    Protocol::Aws => matches!(status, 408 | 429 | 500 | 502 | 503 | 509),
                    Protocol::Azure => matches!(status, 408 | 429 | 500 | 502 | 503 | 504),
                    Protocol::Gcp => matches!(status, 408 | 429 | 500..=599),
                };
            if retryable && self.attempts < 3 {
                return Ok(self.retry()?);
            }
            let prefix = if retryable {
                "KMS request failed after maximum of 3 retries: "
            } else {
                ""
            };
            let kind = if status < 400 {
                "Unsupported HTTP code in KMS response"
            } else {
                "Error in KMS response"
            };
            let detail = if body.is_empty() {
                "Empty body.".into()
            } else if !matches!(protocol, Protocol::Aws) {
                cloud_error(&body)
            } else {
                format!(
                    "Response body=\n{}",
                    String::from_utf8_lossy(&body[..body.len().min(2048)])
                )
            };
            return Err(format!("{prefix}{kind}. HTTP status={status}. {detail}"));
        }
        // Deserialize borrowed strings: a successful Decrypt body contains key
        // material. Do not include it in diagnostics or create JSON value trees.
        let reply: Reply = serde_json::from_slice(&body).map_err(|err| {
            // Drivers recognize libbson's "parse error". Only report the location:
            // serde's error text may quote values from the response.
            format!(
                "Error parsing JSON in KMS response 'parse error at line {} column {}'. HTTP status={status}.",
                err.line(),
                err.column()
            )
        })?;
        let (value, field) = match (protocol, action) {
            (_, Action::Auth) => {
                if reply.access_token.is_none() {
                    return Err("Invalid KMS response. KMS JSON response does not include field 'access_token'. HTTP status=200.".into());
                }
                self.state = State::Complete(body);
                return Ok(());
            }
            (Protocol::Aws, Action::Encrypt) => (reply.ciphertext_blob, "CiphertextBlob"),
            (Protocol::Aws, Action::Decrypt) => (reply.aws_plaintext, "Plaintext"),
            (Protocol::Azure, _) => (reply.value, "value"),
            (Protocol::Gcp, Action::Encrypt) => (reply.ciphertext, "ciphertext"),
            (Protocol::Gcp, Action::Decrypt) => (reply.plaintext, "plaintext"),
        };
        let value = value.ok_or_else(|| {
            format!("KMS JSON response does not include field '{field}'. HTTP status=200.")
        })?;
        let mut decoded = Bytes::new(vec![0; value.len()]);
        let codec = if matches!(protocol, Protocol::Azure) {
            if value.ends_with('=') {
                URL_SAFE
            } else {
                URL_SAFE_NO_PAD
            }
        } else {
            STANDARD
        };
        let n = codec
            .decode_slice(value, &mut decoded)
            .map_err(|_| "Failed to base64 decode response. HTTP status=200.")?;
        decoded.truncate(n);
        self.state = State::Complete(decoded);
        Ok(())
    }
}

impl Child {
    pub fn new(
        master: &Master,
        creds: &Credentials,
        encrypt: bool,
        data: &[u8],
        retry: bool,
    ) -> Result<Self> {
        let Target::Aws(key) = &master.target else {
            return Err("expected AWS master key");
        };
        let host = key.endpoint.as_deref();
        let endpoint = host
            .map(str::to_owned)
            .unwrap_or_else(|| format!("kms.{}.amazonaws.com", key.region));
        // Match the C driver's distinct custom Host handling for Encrypt and Decrypt.
        let host = if encrypt {
            host.map(|h| h.split(':').next().unwrap_or(h))
        } else {
            host
        };
        let options = Signing {
            access: &creds.access,
            secret: &creds.secret,
            token: creds.token.as_ref().map(|s| s.as_str()),
            region: &key.region,
            host,
        };
        let message = sign(options, encrypt.then_some(key.key.as_str()), data)?;
        Self::request(
            &master.name,
            &endpoint,
            message,
            Protocol::Aws,
            if encrypt {
                Action::Encrypt
            } else {
                Action::Decrypt
            },
            retry,
        )
    }
    pub fn request(
        provider: &str,
        authority: &str,
        message: Bytes,
        protocol: Protocol,
        action: Action,
        retry: bool,
    ) -> Result<Self> {
        Self::build(
            provider,
            authority,
            message,
            Decoder::Http {
                parser: Parser::new()?,
                protocol,
                action,
            },
            retry,
        )
    }
    pub fn kmip(
        provider: &str,
        authority: &str,
        op: kmip::Op,
        id: Option<&str>,
        data: &[u8],
    ) -> Result<Self> {
        // KMIP requests, particularly Register/Create, are not retried by C.
        Self::build(
            provider,
            authority,
            op.request(id, data)?,
            Decoder::Kmip(kmip::Parser::new(op)),
            false,
        )
    }
    pub fn kmip_op(&self) -> Result<Option<kmip::Op>> {
        let exchange = self
            .exchange
            .lock()
            .map_err(|_| "KMS exchange unavailable")?;
        Ok(match &exchange.decoder {
            Decoder::Kmip(parser) => Some(parser.op()),
            Decoder::Http { .. } => None,
        })
    }
    fn build(
        provider: &str,
        authority: &str,
        message: Bytes,
        decoder: Decoder,
        retry: bool,
    ) -> Result<Self> {
        let mut endpoint = authority.to_owned();
        if !endpoint.contains(':') {
            endpoint.push_str(if matches!(decoder, Decoder::Kmip(_)) {
                ":5696"
            } else {
                ":443"
            });
        }
        Ok(Self {
            provider: CString::new(provider).map_err(|_| "invalid provider")?,
            endpoint: CString::new(endpoint).map_err(|_| "invalid endpoint")?,
            message,
            exchange: Mutex::new(Exchange {
                state: State::Pending,
                decoder,
                attempts: 0,
                delay: 0,
                retry,
                received: 0,
            }),
        })
    }
    pub fn issue(&self) -> bool {
        let Ok(mut e) = self.exchange.lock() else {
            return false;
        };
        if !matches!(e.state, State::Pending | State::Retry) {
            return false;
        }
        e.state = State::Active;
        true
    }
    pub fn needed(&self) -> u32 {
        let Ok(e) = self.exchange.lock() else {
            return 0;
        };
        if matches!(e.state, State::Active) {
            match &e.decoder {
                Decoder::Http { parser, .. } => parser.needed(),
                Decoder::Kmip(parser) => parser.needed(),
            }
        } else {
            0
        }
    }
    pub fn delay(&self) -> i64 {
        self.exchange.lock().map_or(0, |e| e.delay)
    }
    pub fn error(&self) -> Option<String> {
        let Ok(e) = self.exchange.lock() else {
            return Some("KMS exchange unavailable".into());
        };
        if let State::Failed(msg) = &e.state {
            Some(msg.clone())
        } else {
            None
        }
    }
    pub fn feed(&self, bytes: Option<&[u8]>) -> Result<bool> {
        let mut e = self
            .exchange
            .lock()
            .map_err(|_| "KMS exchange unavailable")?;
        if !matches!(e.state, State::Active) {
            if !matches!(e.state, State::Failed(_)) {
                e.state = State::Failed("KMS response fed too much data".into());
            }
            return Err("inactive KMS exchange");
        }
        if let Err(msg) = e.accept(bytes) {
            e.state = State::Failed(msg);
            return Err("KMS request failed");
        }
        Ok(matches!(e.state, State::Retry))
    }
    pub fn result(&self) -> std::result::Result<Bytes, String> {
        let mut e = self
            .exchange
            .lock()
            .map_err(|_| "KMS exchange unavailable")?;
        match &mut e.state {
            State::Complete(data) => Ok(std::mem::take(data)),
            State::Failed(msg) => Err(msg.clone()),
            _ => Err("KMS response unfinished".into()),
        }
    }
}
