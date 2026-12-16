//! One driver-owned HTTP exchange per child. The parent holds stable Arc
//! allocations until kms_done; each child serializes only its own parser.
use crate::{
    Bytes, Result,
    aws::{Credentials, Master},
    kms_message::{Parser, Signing, sign},
};
use base64::{Engine, engine::general_purpose::STANDARD};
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
struct Exchange {
    state: State,
    parser: Parser,
    attempts: u32,
    delay: i64,
    retry: bool,
    encrypt: bool,
    received: usize,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Reply<'a> {
    ciphertext_blob: Option<&'a str>,
    plaintext: Option<&'a str>,
}

impl Exchange {
    fn retry(&mut self) -> Result<()> {
        let mut bytes = [0; 4];
        getrandom::fill(&mut bytes).map_err(|_| "randomness unavailable")?;
        self.delay = 1 + i64::from(u32::from_ne_bytes(bytes) % (200_000 << self.attempts));
        self.attempts += 1;
        self.parser = Parser::new()?;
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
        self.received = self
            .received
            .checked_add(bytes.len())
            .filter(|n| *n <= 16 * 1024 * 1024)
            .ok_or("KMS response too large")?;
        let Some((status, body)) = self.parser.feed(bytes)? else {
            return Ok(());
        };
        if status != 200 {
            let retryable = self.retry && matches!(status, 408 | 429 | 500 | 502 | 503 | 509);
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
        let reply: Reply =
            serde_json::from_slice(&body).map_err(|_| "Error parsing JSON in KMS response")?;
        let (value, field) = if self.encrypt {
            (reply.ciphertext_blob, "CiphertextBlob")
        } else {
            (reply.plaintext, "Plaintext")
        };
        let value = value.ok_or_else(|| {
            format!("KMS JSON response does not include field '{field}'. HTTP status=200.")
        })?;
        let mut decoded = Bytes::new(vec![0; value.len()]);
        let n = STANDARD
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
        let key = master.aws.as_ref().ok_or("expected AWS master key")?;
        let host = key.endpoint.as_deref();
        let mut endpoint = host
            .map(str::to_owned)
            .unwrap_or_else(|| format!("kms.{}.amazonaws.com", key.region));
        if !endpoint.contains(':') {
            endpoint.push_str(":443");
        }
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
        let parser = Parser::new()?;
        let message = sign(options, encrypt.then_some(key.key.as_str()), data)?;
        Ok(Self {
            provider: CString::new(master.name.as_str()).map_err(|_| "invalid provider")?,
            endpoint: CString::new(endpoint).map_err(|_| "invalid endpoint")?,
            message,
            exchange: Mutex::new(Exchange {
                state: State::Pending,
                parser,
                attempts: 0,
                delay: 0,
                retry,
                encrypt,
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
            e.parser.needed()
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
