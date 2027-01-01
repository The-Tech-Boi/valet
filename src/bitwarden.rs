//! Borrows the unlocked vault key from the Bitwarden desktop app, so its unlock also unlocks valet.
//!
//! Talks to the pipe Bitwarden's own clients use: length-prefixed JSON, a Noise NN handshake, then
//! encrypted JSON messages to the app's window process. Two ways to get the key, in this order:
//! - shared unlock: an unlocked app simply answers with the key. Needs the server feature flag
//!   `innovation-sprint-shared-unlock-part-2`; without it the app ignores the message.
//! - a Windows Hello prompt, if "Unlock with Windows Hello" is on in the app.
//!
//! This is Bitwarden's internal protocol (read from 2026.11) and may change with any release, so a
//! failure here only means valet asks for the master password.

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Context, Result};
use base64::{engine::general_purpose::STANDARD, engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use ciborium::Value as Cbor;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeClient};
use tokio::time::timeout;
use zeroize::Zeroizing;

use crate::crypto::{uuid, Key};
use crate::ipc;

const SUITE: &str = "Noise_NN_25519_AESGCM_SHA256";
const PEER: &str = "DesktopRenderer";
const SYNC_TOPIC: &str = "password-manager.shared-unlock.sync";
const ANSWER: Duration = Duration::from_secs(5);
/// Bitwarden's own frame limit.
const MAX_FRAME: usize = 1024 * 1024;

/// The vault key of `user_id`, from a running Bitwarden. May show a Windows Hello prompt.
pub async fn user_key(user_id: &str) -> Result<Key> {
    let mut link = connect().await?;
    if let Ok(key) = timeout(Duration::from_secs(1), link.shared_key(user_id)).await {
        return key;
    }
    let status: String = timeout(ANSWER, link.request("GetBiometricsStatus", json!({"user_id": user_id}))).await??;
    if status != "Available" {
        bail!("Bitwarden cannot unlock with Windows Hello: {status}");
    }
    let r: Unlocked = timeout(Duration::from_secs(90), link.request("UnlockBiometrics", json!({"user_id": user_id}))).await??;
    let key = decode(&r.user_key.context("Windows Hello was cancelled")?)?;
    let _ = link.offer(user_id, &key).await; // best effort: unlock the app too
    Ok(key)
}

/// Offers `key` to a running Bitwarden, which unlocks with it if shared unlock is on.
pub async fn share(user_id: &str, key: &Key) -> Result<()> {
    connect().await?.offer(user_id, key).await
}

async fn connect() -> Result<Link<NamedPipeClient>> {
    let home = std::env::var("USERPROFILE")?;
    let name = format!(r"\\.\pipe\{}.s.bw", URL_SAFE_NO_PAD.encode(Sha256::digest(home.as_bytes())));
    let deadline = Instant::now() + Duration::from_secs(2);
    let pipe = loop {
        match ClientOptions::new().open(&name) {
            // Another client is connecting; the app opens the next pipe instance right after.
            Err(e) if e.raw_os_error() == Some(ipc::ERROR_PIPE_BUSY) && Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(50)).await
            }
            r => break r.context("the Bitwarden app is not running")?,
        }
    };
    ipc::check_owner(&pipe, &name)?;
    timeout(ANSWER, Link::open(pipe)).await?
}

#[derive(Deserialize)]
struct Unlocked {
    user_key: Option<Zeroizing<String>>,
}

#[derive(Deserialize)]
struct Sync {
    user_id: String,
    state: SyncState,
}

#[derive(Deserialize)]
struct SyncState {
    lock_state: LockState,
}

#[derive(Deserialize)]
enum LockState {
    Locked,
    Unlocked { user_key: Zeroizing<String> },
}

#[derive(Deserialize)]
struct Response<T> {
    result: std::result::Result<T, Value>,
}

fn decode(b64: &str) -> Result<Key> {
    let key = Zeroizing::new(STANDARD.decode(b64).map_err(|_| anyhow!("Bitwarden sent a malformed key"))?);
    if key.len() != 64 {
        bail!("Bitwarden sent a key type valet does not support");
    }
    Ok(key)
}

/// An encrypted connection to the app's window process.
struct Link<S> {
    pipe: S,
    noise: snow::StatelessTransportState,
    /// Of the last message sent; the first one is 1.
    nonce: u64,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Link<S> {
    async fn open(mut pipe: S) -> Result<Self> {
        write_frame(&mut pipe, br#"{"clientType":"unknown"}"#).await?;
        let mut noise = snow::Builder::new(SUITE.parse()?).build_initiator()?;
        let mut buf = vec![0; 1024];
        let n = noise.write_message(&[], &mut buf)?;
        let start = map([("ciphersuite", SUITE.into()), ("noise_frame", ints(&buf[..n]))]);
        write_message(&mut pipe, None, &map([("HandshakeStart", start)])).await?;
        loop {
            let (_, frame) = read_message(&mut pipe).await?;
            if let Some(answer) = field(&frame, "HandshakeFinish").and_then(bytes) {
                noise.read_message(&answer, &mut buf).context("Bitwarden handshake failed")?;
                return Ok(Link { pipe, noise: noise.into_stateless_transport_mode()?, nonce: 0 });
            }
        }
    }

    async fn send(&mut self, topic: &str, text: &[u8]) -> Result<()> {
        self.nonce += 1;
        let mut buf = vec![0; text.len() + 16];
        let n = self.noise.write_message(self.nonce, text, &mut buf)?;
        buf.truncate(n);
        let frame = map([("payload", Cbor::Bytes(buf)), ("nonce", self.nonce.into())]);
        write_message(&mut self.pipe, Some(topic), &map([("TransportFrame", frame)])).await
    }

    /// The next decrypted message with this topic; others are skipped.
    async fn receive(&mut self, topic: &str) -> Result<Zeroizing<Vec<u8>>> {
        loop {
            let (t, frame) = read_message(&mut self.pipe).await?;
            let Some(frame) = field(&frame, "TransportFrame").filter(|_| t.as_deref() == Some(topic)) else { continue };
            let payload = field(frame, "payload").and_then(bytes).context("malformed Bitwarden message")?;
            let nonce = field(frame, "nonce").and_then(|n| n.as_integer()).and_then(|n| u64::try_from(n).ok());
            let mut text = Zeroizing::new(vec![0; payload.len()]);
            let n = self.noise.read_message(nonce.context("malformed Bitwarden message")?, &payload, &mut text)?;
            text.truncate(n);
            return Ok(text);
        }
    }

    async fn request<T: for<'a> Deserialize<'a>>(&mut self, name: &str, request: Value) -> Result<T> {
        let id = uuid();
        let topic = format!("RpcResponseMessage:{id}");
        let msg = json!({"request": request, "request_id": id, "request_type": name, "response_topic": topic});
        self.send("RpcRequestMessage", msg.to_string().as_bytes()).await?;
        let r: Response<T> = serde_json::from_slice(&self.receive(&topic).await?).map_err(|_| anyhow!("unexpected answer to {name}"))?;
        r.result.map_err(|e| anyhow!("Bitwarden refused {name}: {e}"))
    }

    /// Announces this client as unlocked just now, which a locked app with shared unlock on follows.
    async fn offer(&mut self, user_id: &str, key: &Key) -> Result<()> {
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis();
        let b64 = Zeroizing::new(STANDARD.encode(key));
        let msg = Zeroizing::new(format!(
            r#"{{"user_id":"{user_id}","state":{{"lock_state":{{"Unlocked":{{"user_key":"{}"}}}},"changed_at":{now}}}}}"#,
            *b64
        ));
        self.send(SYNC_TOPIC, msg.as_bytes()).await?;
        // Any answer means the message before it was read, so the pipe can close.
        timeout(ANSWER, self.request::<Value>("DiscoverRequest", Value::Null)).await??;
        Ok(())
    }

    /// Announces this client as locked since time 0, older than any state the app holds, so it
    /// changes nothing there; an app with shared unlock on answers with its own state.
    async fn shared_key(&mut self, user_id: &str) -> Result<Key> {
        let msg = json!({"user_id": user_id, "state": {"lock_state": "Locked", "changed_at": 0}});
        self.send(SYNC_TOPIC, msg.to_string().as_bytes()).await?;
        loop {
            let sync: Sync = serde_json::from_slice(&self.receive(SYNC_TOPIC).await?).map_err(|_| anyhow!("unexpected shared unlock message"))?;
            if let (true, LockState::Unlocked { user_key }) = (sync.user_id == user_id, sync.state.lock_state) {
                return decode(&user_key);
            }
        }
    }
}

async fn write_frame(pipe: &mut (impl AsyncWrite + Unpin), data: &[u8]) -> Result<()> {
    pipe.write_all(&[&u32::try_from(data.len())?.to_ne_bytes(), data].concat()).await?;
    Ok(pipe.flush().await?)
}

async fn write_message(pipe: &mut (impl AsyncWrite + Unpin), topic: Option<&str>, frame: &Cbor) -> Result<()> {
    let mut payload = Vec::new();
    ciborium::into_writer(frame, &mut payload)?;
    let mut message = json!({"destination": PEER, "payload": payload});
    if let Some(t) = topic {
        message["topic"] = t.into();
    }
    write_frame(pipe, json!({"type": "bitwarden-ipc-message", "message": message}).to_string().as_bytes()).await
}

/// The next message from the window process: (topic, decoded frame). The app's main process and
/// the browser protocol share the pipe; their messages are skipped.
async fn read_message(pipe: &mut (impl AsyncRead + Unpin)) -> Result<(Option<String>, Cbor)> {
    loop {
        let mut len = [0; 4];
        pipe.read_exact(&mut len).await.context("Bitwarden closed the connection")?;
        let len = u32::from_ne_bytes(len) as usize;
        if len > MAX_FRAME {
            bail!("oversized Bitwarden message");
        }
        let mut data = vec![0; len];
        pipe.read_exact(&mut data).await?;
        let Ok(v) = serde_json::from_slice::<Value>(&data) else { continue };
        if v["type"] != "forwarded-bitwarden-ipc-message" || v["originalSource"] != PEER {
            continue;
        }
        let Ok(payload) = serde_json::from_value::<Vec<u8>>(v["message"]["payload"].clone()) else { continue };
        if let Ok(frame) = ciborium::from_reader(payload.as_slice()) {
            return Ok((v["message"]["topic"].as_str().map(String::from), frame));
        }
    }
}

fn map<const N: usize>(entries: [(&str, Cbor); N]) -> Cbor {
    Cbor::Map(entries.into_iter().map(|(k, v)| (k.into(), v)).collect())
}

fn field<'a>(v: &'a Cbor, name: &str) -> Option<&'a Cbor> {
    v.as_map()?.iter().find(|(k, _)| k.as_text() == Some(name)).map(|(_, v)| v)
}

/// Handshake bytes travel as a list of numbers, message bytes as a byte string.
fn ints(b: &[u8]) -> Cbor {
    Cbor::Array(b.iter().map(|x| (*x).into()).collect())
}

fn bytes(v: &Cbor) -> Option<Vec<u8>> {
    match v {
        Cbor::Bytes(b) => Some(b.clone()),
        Cbor::Array(a) => a.iter().map(|x| u8::try_from(x.as_integer()?).ok()).collect(),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const USER: &str = "0e000000-0000-4000-8000-000000000001";

    async fn answer(pipe: &mut (impl AsyncWrite + Unpin), topic: Option<&str>, frame: Cbor) {
        let mut payload = Vec::new();
        ciborium::into_writer(&frame, &mut payload).unwrap();
        let m = json!({"type": "forwarded-bitwarden-ipc-message", "originalSource": PEER,
            "message": {"destination": {"BrowserBackground": {"id": {"Id": 1}}}, "payload": payload, "topic": topic}});
        write_frame(pipe, m.to_string().as_bytes()).await.unwrap();
    }

    async fn frame(pipe: &mut (impl AsyncRead + Unpin)) -> Value {
        let len = pipe.read_u32_le().await.unwrap() as usize;
        let mut data = vec![0; len];
        pipe.read_exact(&mut data).await.unwrap();
        serde_json::from_slice(&data).unwrap()
    }

    fn payload(v: &Value) -> Cbor {
        let p: Vec<u8> = serde_json::from_value(v["message"]["payload"].clone()).unwrap();
        ciborium::from_reader(p.as_slice()).unwrap()
    }

    /// The app's side: the handshake, then one reply per message from `reply(topic, text)`.
    async fn app(mut pipe: tokio::io::DuplexStream, reply: impl Fn(&str, Value) -> Option<(String, String)>) {
        assert_eq!(frame(&mut pipe).await, json!({"clientType": "unknown"}));
        let start = payload(&frame(&mut pipe).await);
        let start = field(&start, "HandshakeStart").unwrap();
        assert_eq!(field(start, "ciphersuite").unwrap().as_text(), Some(SUITE));
        let mut noise = snow::Builder::new(SUITE.parse().unwrap()).build_responder().unwrap();
        let mut buf = vec![0; 1024];
        noise.read_message(&bytes(field(start, "noise_frame").unwrap()).unwrap(), &mut buf).unwrap();
        let n = noise.write_message(&[], &mut buf).unwrap();
        write_frame(&mut pipe, br#"{"command":"something else"}"#).await.unwrap();
        answer(&mut pipe, None, map([("HandshakeFinish", ints(&buf[..n]))])).await;
        let noise = noise.into_stateless_transport_mode().unwrap();
        for nonce in 1.. {
            let m = frame(&mut pipe).await;
            let p = payload(&m);
            let f = field(&p, "TransportFrame").unwrap();
            let mut text = vec![0; 4096];
            let n = noise.read_message(nonce, &bytes(field(f, "payload").unwrap()).unwrap(), &mut text).unwrap();
            let Some((topic, text)) = reply(m["message"]["topic"].as_str().unwrap(), serde_json::from_slice(&text[..n]).unwrap()) else { return };
            let mut out = vec![0; text.len() + 16];
            noise.write_message(nonce, text.as_bytes(), &mut out).unwrap();
            answer(&mut pipe, Some(&topic), map([("TransportFrame", map([("payload", Cbor::Bytes(out)), ("nonce", nonce.into())]))])).await;
        }
    }

    #[tokio::test]
    async fn shared_key_and_requests() {
        let key = STANDARD.encode([7u8; 64]);
        let (ours, theirs) = tokio::io::duplex(1 << 16);
        let k = key.clone();
        tokio::spawn(app(theirs, move |topic, msg| {
            if topic == SYNC_TOPIC {
                assert_eq!(msg["state"], json!({"lock_state": "Locked", "changed_at": 0}));
                let state = json!({"lock_state": {"Unlocked": {"user_key": k}}, "changed_at": 5});
                return Some((SYNC_TOPIC.into(), json!({"user_id": USER, "state": state}).to_string()));
            }
            let result = match msg["request_type"].as_str().unwrap() {
                "UnlockBiometrics" => json!({"Ok": {"user_key": null}}),
                _ => json!({"Err": "NoHandlerFound"}),
            };
            Some((msg["response_topic"].as_str().unwrap().into(), json!({"result": result}).to_string()))
        }));
        let mut link = Link::open(ours).await.unwrap();
        assert_eq!(*link.shared_key(USER).await.unwrap(), vec![7u8; 64]);
        let r: Unlocked = link.request("UnlockBiometrics", json!({"user_id": USER})).await.unwrap();
        assert!(r.user_key.is_none());
        let e = link.request::<String>("Nope", Value::Null).await.unwrap_err().to_string();
        assert!(e.contains("NoHandlerFound"), "{e}");
    }

    #[test]
    fn rejects_other_key_types() {
        assert!(decode(&STANDARD.encode([1u8; 64])).is_ok());
        assert!(decode(&STANDARD.encode([1u8; 32])).is_err() && decode("???").is_err());
    }

    /// Against the running app; asks only for its version and Windows Hello status, never a key.
    #[tokio::test]
    #[ignore]
    async fn live_status() {
        let mut link = connect().await.unwrap();
        println!("{}", link.request::<Value>("DiscoverRequest", Value::Null).await.unwrap());
        let id = std::env::var("VALET_TEST_USER_ID").unwrap();
        println!("{}", link.request::<Value>("GetBiometricsStatus", json!({"user_id": id})).await.unwrap());
    }

    /// Against the running, unlocked app with shared unlock on: it must hand over the key unprompted.
    #[tokio::test]
    #[ignore]
    async fn live_shared_unlock() {
        let id = std::env::var("VALET_TEST_USER_ID").unwrap();
        let mut link = connect().await.unwrap();
        let got = timeout(ANSWER, link.shared_key(&id)).await;
        assert!(matches!(got, Ok(Ok(_))), "no key within {ANSWER:?}");
    }
}
