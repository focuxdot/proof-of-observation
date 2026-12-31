// SPDX-License-Identifier: MIT OR Apache-2.0
//
// A WebSocket connection to the upstream that the parent uses for many turns.
//
// The enclave ends the TLS connection and makes the handshake request, so the signed host and path
// are the ones it was made to. After the upstream's 101 it passes bytes both ways and reads along
// (ws_read.rs): the parent is the WebSocket client. When a turn ends by the signed rules
// (ws_turn.rs), its statement follows the bytes that ended it.
//
// Once something was not as it has to be, the bytes keep flowing and nothing on the connection is
// signed any more: an answer the user is reading is worth more than the statement about it.

use crate::frame::{read_frame, write_frame, ERR, RESP_HEAD, RESP_TRAILER, WS_IN, WS_OUT, WS_TURN, WS_UNSIGNED};
use crate::http1::{parse_headers, read_until_headers};
use crate::ws_read::Reader;
use crate::ws_turn::{Rules, Signable, Turns, MAX_ANSWER_BYTES};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use rustls::{ClientConnection, StreamOwned};
use serde::Deserialize;
use serde_json::json;
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::sync::{Mutex, MutexGuard};
use std::thread;
use vsock::VsockStream;

/// Of one request message; the same limit as an HTTP request body.
const MAX_REQUEST_BYTES: usize = 100 * 1024 * 1024;
const MAX_FRAME_BYTES: usize = 100 * 1024 * 1024;
const CHUNK_BYTES: usize = 64 * 1024;

/// A socket that two threads use at once.
pub trait Socket: Read + Write + Send + Sized {
    fn another(&self) -> io::Result<Self>;
    /// Ends it for both of them.
    fn end(&self);
}

impl Socket for VsockStream {
    fn another(&self) -> io::Result<Self> {
        self.try_clone()
    }
    fn end(&self) {
        let _ = self.shutdown(Shutdown::Both);
    }
}

impl Socket for UnixStream {
    fn another(&self) -> io::Result<Self> {
        self.try_clone()
    }
    fn end(&self) {
        let _ = self.shutdown(Shutdown::Both);
    }
}

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// TLS with one thread writing and one reading.
struct Tls<U> {
    conn: Mutex<ClientConnection>,
    /// Held while ciphertext is taken from `conn` and written, so records leave in the order they
    /// were made. Always locked before `conn`; the reader never waits for it while holding `conn`,
    /// so a stalled upload does not stop the download.
    sock: Mutex<U>,
}

impl<U: Socket> Tls<U> {
    fn send(&self, mut plaintext: &[u8]) -> io::Result<()> {
        let mut sock = locked(&self.sock);
        loop {
            let mut ciphertext = Vec::new();
            {
                let mut conn = locked(&self.conn);
                if !plaintext.is_empty() {
                    let taken = conn.writer().write(plaintext)?;
                    plaintext = &plaintext[taken..];
                }
                while conn.wants_write() {
                    conn.write_tls(&mut ciphertext)?;
                }
            }
            sock.write_all(&ciphertext)?;
            if plaintext.is_empty() {
                return Ok(());
            }
        }
    }

    /// Feeds ciphertext in and returns what it decrypts to, and whether the peer closed the stream.
    fn receive(&self, mut ciphertext: &[u8]) -> io::Result<(Vec<u8>, bool)> {
        let mut plaintext = Vec::new();
        let mut closed = false;
        let answer = {
            let mut conn = locked(&self.conn);
            loop {
                if !ciphertext.is_empty() {
                    conn.read_tls(&mut ciphertext)?;
                }
                let state = conn
                    .process_new_packets()
                    .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
                let ready = state.plaintext_bytes_to_read();
                if ready > 0 {
                    let start = plaintext.len();
                    plaintext.resize(start + ready, 0);
                    conn.reader().read_exact(&mut plaintext[start..])?;
                }
                closed |= state.peer_has_closed();
                if ciphertext.is_empty() || closed {
                    break;
                }
            }
            conn.wants_write()
        };
        if answer {
            // E.g. the reply to a key update.
            self.send(&[])?;
        }
        Ok((plaintext, closed))
    }
}

pub struct Session<C, U: Read + Write> {
    control: C,
    tls: StreamOwned<ClientConnection, U>,
    /// Came with the end of the response head.
    leftover: Vec<u8>,
    deflate: bool,
    turns: Turns,
}

/// Sends the handshake and passes the answer's head on. Returns the session and the answer's
/// content type, or `None` when the upstream refused.
pub fn open<C: Socket, U: Socket>(
    control: &mut C,
    mut tls: StreamOwned<ClientConnection, U>,
    request_head: &str,
    turns: Turns,
) -> Result<Option<(Session<C, U>, String)>, String> {
    tls.write_all(request_head.as_bytes())
        .and_then(|()| tls.flush())
        .map_err(|e| format!("write websocket handshake: {e}"))?;
    let (head, leftover) = read_until_headers(&mut tls)?;
    let head = parse_headers(&head)?;
    write_frame(
        control,
        RESP_HEAD,
        json!({ "status": head.status, "headers": head.headers })
            .to_string()
            .as_bytes(),
    )
    .map_err(|e| format!("write RESP_HEAD: {e}"))?;
    if head.status != 101 {
        return Ok(None);
    }
    let extensions = head.headers.get("sec-websocket-extensions");
    let deflate = extensions.is_some_and(|value| {
        value.split(';').next().map(str::trim) == Some("permessage-deflate") && !value.contains(',')
    });
    let session = Session {
        control: control
            .another()
            .map_err(|e| format!("clone control: {e}"))?,
        tls,
        leftover,
        deflate,
        turns,
    };
    Ok(Some((session, head.content_type.unwrap_or_default())))
}

#[derive(Deserialize)]
struct TurnHead {
    nonce: String,
}

/// Both directions' view of what may still be signed; empty once nothing may.
struct Watched<'a, C> {
    turns: Mutex<Option<Turns>>,
    control: &'a Mutex<C>,
}

impl<C: Socket> Watched<'_, C> {
    /// Runs `step` on the open turns; an error ends signing on the connection.
    fn with<T>(&self, step: impl FnOnce(&mut Turns) -> Result<T, String>) -> Option<T> {
        let mut turns = locked(&self.turns);
        match step(turns.as_mut()?) {
            Ok(value) => Some(value),
            Err(reason) => {
                *turns = None;
                drop(turns);
                let notice = json!({ "reason": reason }).to_string();
                let _ = write_frame(&mut *locked(self.control), WS_UNSIGNED, notice.as_bytes());
                None
            }
        }
    }
}

impl<C: Socket, U: Socket> Session<C, U> {
    /// Runs until the parent or the upstream closes. `sign` makes the trailer of a finished turn.
    pub fn run(self, sign: impl Fn(&Rules, Signable) -> Result<String, String> + Sync) -> Result<(), String> {
        let StreamOwned { conn, sock } = self.tls;
        let clone = |e: io::Error| format!("clone websocket socket: {e}");
        let mut upstream = sock.another().map_err(clone)?;
        let mut parent = self.control.another().map_err(clone)?;
        let control = Mutex::new(self.control);
        let tls = Tls {
            conn: Mutex::new(conn),
            sock: Mutex::new(sock),
        };
        let watched = Watched {
            turns: Mutex::new(Some(self.turns)),
            control: &control,
        };
        let deflate = self.deflate;
        let leftover = self.leftover;
        thread::scope(|scope| {
            scope.spawn(|| {
                let end = from_upstream(&tls, &mut upstream, leftover, deflate, &watched, &sign);
                let end = json!({ "code": "websocket_closed", "message": end }).to_string();
                let mut control = locked(&control);
                let _ = write_frame(&mut *control, ERR, end.as_bytes());
                // Wakes the other direction.
                control.end();
            });
            let result = to_upstream(&tls, &mut parent, deflate, &watched);
            locked(&control).end();
            locked(&tls.sock).end();
            result
        })
    }
}

/// Bytes and turns from the parent. Its closing the connection is the normal end.
fn to_upstream<C: Socket, U: Socket>(
    tls: &Tls<U>,
    parent: &mut C,
    deflate: bool,
    watched: &Watched<C>,
) -> Result<(), String> {
    let mut reader = Reader::new(true, deflate, MAX_REQUEST_BYTES);
    loop {
        let (kind, payload) = match read_frame(parent, MAX_FRAME_BYTES) {
            Ok(frame) => frame,
            Err(_) => return Ok(()),
        };
        match kind {
            WS_OUT => {
                // Before it leaves, so the answer cannot come first.
                watched.with(|turns| reader.push(&payload, &mut |message| turns.sent(message)));
                tls.send(&payload)
                    .map_err(|e| format!("write websocket: {e}"))?;
            }
            WS_TURN => {
                watched.with(|turns| {
                    let head: TurnHead =
                        serde_json::from_slice(&payload).map_err(|e| format!("turn: {e}"))?;
                    B64.decode(&head.nonce).map_err(|e| format!("nonce: {e}"))?;
                    turns.begin(head.nonce)
                });
            }
            other => return Err(format!("unexpected frame {other:#x} on a websocket")),
        }
    }
}

/// Bytes from the upstream, and a trailer after those that end a turn. Returns why it ended.
fn from_upstream<C: Socket, U: Socket>(
    tls: &Tls<U>,
    upstream: &mut U,
    leftover: Vec<u8>,
    deflate: bool,
    watched: &Watched<C>,
    sign: &impl Fn(&Rules, Signable) -> Result<String, String>,
) -> String {
    let mut reader = Reader::new(false, deflate, MAX_ANSWER_BYTES);
    let mut pass = |plaintext: &[u8]| -> io::Result<()> {
        for chunk in plaintext.chunks(CHUNK_BYTES) {
            let mut ended = None;
            watched.with(|turns| {
                reader.push(chunk, &mut |message| {
                    if let Some(turn) = turns.received(message)? {
                        ended = Some(turn);
                    }
                    Ok(())
                })
            });
            write_frame(&mut *locked(watched.control), WS_IN, chunk)?;
            if let Some(turn) = ended {
                if let Some(trailer) = watched.with(|turns| sign(turns.rules(), turn)) {
                    write_frame(&mut *locked(watched.control), RESP_TRAILER, trailer.as_bytes())?;
                }
            }
        }
        Ok(())
    };
    let mut buffer = vec![0u8; CHUNK_BYTES];
    let mut run = || -> io::Result<&'static str> {
        pass(&leftover)?;
        // Bytes that arrived with the end of the handshake.
        let (mut plaintext, mut closed) = tls.receive(&[])?;
        loop {
            pass(&plaintext)?;
            if closed {
                return Ok("tls_closed");
            }
            let count = loop {
                match upstream.read(&mut buffer) {
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    other => break other?,
                }
            };
            if count == 0 {
                return Ok("connection_ended");
            }
            (plaintext, closed) = tls.receive(&buffer[..count])?;
        }
    };
    run().map_or_else(|e| format!("connection_failed: {e}"), str::to_string)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ws_turn::parse_rules;
    use openssl::asn1::Asn1Time;
    use openssl::hash::MessageDigest;
    use openssl::pkey::PKey;
    use openssl::rsa::Rsa;
    use openssl::ssl::{SslAcceptor, SslMethod, SslStream};
    use openssl::x509::extension::SubjectAlternativeName;
    use openssl::x509::{X509NameBuilder, X509};
    use rustls::pki_types::{CertificateDer, ServerName};
    use rustls::{ClientConfig, RootCertStore};
    use std::sync::Arc;
    use std::time::Duration;

    const HEAD: &str = "GET /v1/ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\n\r\n";
    const SWITCHING: &str = "HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\nx-note: a\r\n\r\n";

    fn frame(masked: bool, text: &str) -> Vec<u8> {
        assert!(text.len() < 126);
        let mut out = vec![0x81, text.len() as u8 | if masked { 0x80 } else { 0 }];
        if masked {
            out.extend([0; 4]);
        }
        out.extend(text.as_bytes());
        out
    }

    /// Runs `upstream` as the server and a session against it; returns the parent's end.
    fn start(upstream: impl FnOnce(SslStream<UnixStream>) + Send + 'static) -> (UnixStream, thread::JoinHandle<Result<(), String>>) {
        let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "localhost").unwrap();
        let name = name.build();
        let mut cert = X509::builder().unwrap();
        cert.set_version(2).unwrap();
        cert.set_subject_name(&name).unwrap();
        cert.set_issuer_name(&name).unwrap();
        cert.set_pubkey(&key).unwrap();
        cert.set_not_before(&Asn1Time::days_from_now(0).unwrap()).unwrap();
        cert.set_not_after(&Asn1Time::days_from_now(2).unwrap()).unwrap();
        let names = SubjectAlternativeName::new().dns("localhost").build(&cert.x509v3_context(None, None)).unwrap();
        cert.append_extension(names).unwrap();
        cert.sign(&key, MessageDigest::sha256()).unwrap();
        let cert = cert.build();
        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from(cert.to_der().unwrap())).unwrap();
        let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        acceptor.set_private_key(&key).unwrap();
        acceptor.set_certificate(&cert).unwrap();
        let acceptor = acceptor.build();
        let (near, far) = UnixStream::pair().unwrap();
        thread::spawn(move || {
            let mut tls = acceptor.accept(far).unwrap();
            let (head, _) = read_until_headers(&mut tls).unwrap();
            assert_eq!(head, HEAD.trim_end().as_bytes());
            upstream(tls);
        });
        let config = ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let conn = ClientConnection::new(Arc::new(config), ServerName::try_from("localhost").unwrap()).unwrap();
        let tls = StreamOwned::new(conn, near);
        let (mut control, parent) = UnixStream::pair().unwrap();
        parent.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let session = thread::spawn(move || {
            let rules = parse_rules("event=/type;send=a.*;end=a.end", "/after").unwrap();
            match open(&mut control, tls, HEAD, Turns::new(rules, None, None))? {
                None => Err("refused".into()),
                Some((session, _)) => {
                    drop(control);
                    session.run(|rules, turn| {
                        assert_eq!(rules.context_rule, "/after");
                        if turn.nonce == "YmFk" {
                            return Err("no signature".into());
                        }
                        Ok(format!("{}|{}|{}", turn.nonce, turn.request_context, turn.response_sha256.len()))
                    })
                }
            }
        });
        (parent, session)
    }

    fn next(parent: &mut UnixStream) -> (u8, String) {
        let (kind, payload) = read_frame(parent, 1 << 20).unwrap();
        (kind, String::from_utf8_lossy(&payload).into_owned())
    }

    fn ask(parent: &mut UnixStream, nonce: &str, message: &str) {
        write_frame(parent, WS_TURN, format!("{{\"nonce\":\"{nonce}\"}}").as_bytes()).unwrap();
        write_frame(parent, WS_OUT, &frame(true, message)).unwrap();
    }

    /// Answers every request with one event that ends the turn.
    fn echo(mut tls: SslStream<UnixStream>) {
        tls.write_all(SWITCHING.as_bytes()).unwrap();
        let mut buffer = [0u8; 1024];
        while tls.ssl_read(&mut buffer).is_ok() {
            tls.write_all(&frame(false, r#"{"type":"a.end"}"#)).unwrap();
        }
    }

    #[test]
    fn a_trailer_follows_the_bytes_that_end_each_turn() {
        let (mut parent, session) = start(echo);
        let (kind, head) = next(&mut parent);
        assert_eq!(kind, RESP_HEAD);
        assert!(head.contains(r#""status":101"#) && head.contains(r#""x-note":"a""#), "{head}");
        for (nonce, message, context) in [("MQ==", r#"{"q":1}"#, ""), ("Mg==", r#"{"after":"one"}"#, "one")] {
            ask(&mut parent, nonce, message);
            assert_eq!(next(&mut parent).0, WS_IN);
            assert_eq!(next(&mut parent), (RESP_TRAILER, format!("{nonce}|{context}|64")));
        }
        drop(parent);
        assert!(session.join().unwrap().is_ok());
    }

    #[test]
    fn after_a_refusal_to_sign_bytes_still_flow() {
        let (mut parent, _session) = start(echo);
        next(&mut parent);
        write_frame(&mut parent, WS_OUT, &frame(true, r#"{"hidden":1}"#)).unwrap();
        let (kind, reason) = next(&mut parent);
        assert_eq!(kind, WS_UNSIGNED);
        assert!(reason.contains("outside a turn"), "{reason}");
        assert_eq!(next(&mut parent).0, WS_IN);
        ask(&mut parent, "MQ==", "{}");
        assert_eq!(next(&mut parent).0, WS_IN);
        ask(&mut parent, "Mg==", "{}");
        // No trailer in between.
        assert_eq!(next(&mut parent).0, WS_IN);

        let (mut parent, _session) = start(echo);
        next(&mut parent);
        ask(&mut parent, "YmFk", "{}");
        assert_eq!(next(&mut parent).0, WS_IN);
        assert_eq!(next(&mut parent), (WS_UNSIGNED, r#"{"reason":"no signature"}"#.into()));
    }

    #[test]
    fn tells_a_refused_handshake_and_how_a_connection_ended() {
        let (mut parent, session) = start(|mut tls| {
            tls.write_all(b"HTTP/1.1 403 Forbidden\r\ncontent-length: 0\r\n\r\n").unwrap();
        });
        assert!(next(&mut parent).1.contains(r#""status":403"#));
        assert_eq!(session.join().unwrap().unwrap_err(), "refused");

        for (properly, message) in [(true, "tls_closed"), (false, "connection_ended")] {
            let (mut parent, session) = start(move |mut tls| {
                tls.write_all(SWITCHING.as_bytes()).unwrap();
                if properly {
                    tls.shutdown().unwrap();
                }
            });
            next(&mut parent);
            assert_eq!(next(&mut parent), (ERR, format!(r#"{{"code":"websocket_closed","message":"{message}"}}"#)));
            assert!(session.join().unwrap().is_ok());
        }
    }
}
