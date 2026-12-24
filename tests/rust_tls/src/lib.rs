// SPDX-License-Identifier: GPL-3.0-or-later
//! Clients of four rustls releases that know the real server, and a server that plays the proxy. All of
//! it in memory.
use std::cell::RefCell;
use std::ffi::{c_char, CStr, CString};
use std::io::{Read, Write};
use std::sync::{Arc, OnceLock};

/// What run.sh made: certificates in DER, the keys in PKCS#8.
struct Files {
    real: Vec<u8>,
    real_ca: Vec<u8>,
    real_key: Vec<u8>,
    proxy: Vec<u8>,
    proxy_ca: Vec<u8>,
    proxy_key: Vec<u8>,
}
static FILES: OnceLock<Files> = OnceLock::new();
fn files() -> &'static Files {
    FILES.get().unwrap()
}

#[no_mangle]
pub unsafe extern "C" fn rust_setup(folder: *const c_char) {
    let folder = CStr::from_ptr(folder).to_str().unwrap();
    let read = |name: &str| std::fs::read(format!("{folder}/{name}")).unwrap();
    let files = Files {
        real: read("real.der"),
        real_ca: read("real_ca.der"),
        real_key: read("real.key"),
        proxy: read("proxy.der"),
        proxy_ca: read("proxy_ca.der"),
        proxy_key: read("proxy.key"),
    };
    assert!(FILES.set(files).is_ok());
}

/// 0: the real server. 1 and up: the proxy, which sends its CA that many times less one.
#[allow(deprecated)] // the smaller provider; what is tested here is the verifier
fn server(kind: i32) -> Arc<rustls_023::ServerConfig> {
    use rustls_023::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    let f = files();
    let (chain, key) = match kind {
        0 => (vec![f.real.clone(), f.real_ca.clone()], &f.real_key),
        _ => (std::iter::once(&f.proxy).chain(std::iter::repeat_n(&f.proxy_ca, kind as usize - 1)).cloned().collect(), &f.proxy_key),
    };
    let config = rustls_023::ServerConfig::builder_with_provider(Arc::new(rustls_023::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            chain.into_iter().map(Into::into).collect(),
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.clone())),
        );
    Arc::new(config.unwrap())
}

/// How the client decides.
const PIN: i32 = 1; // its own verifier: the real leaf and nothing else
const PIN_AND_ROOTS: i32 = 2; // rustls' verifier inside its own, then a pin on the whole chain
const PIN_AFTERWARDS: i32 = 3; // any certificate; the pin is on peer_certificates()
const OTHER_ROOTS: i32 = 4; // rustls' verifier, which does not know the real CA either
// anything else: rustls' verifier with the real CA

/// The part every release shares: a handshake, a message each way, and once more with the session of the
/// first one. `peer_certificates()` has to show the real server.
macro_rules! connect {
    ($rustls:ident, $config:expr, $server:expr, $name:expr) => {{
        let config = Arc::new($config);
        let server_config = server($server);
        for _ in 0..2 {
            let mut client = $rustls::ClientConnection::new(config.clone(), $name).map_err(|e| e.to_string())?;
            let mut server = rustls_023::ServerConnection::new(server_config.clone()).unwrap();
            client.writer().write_all(b"ping").unwrap();
            server.writer().write_all(b"pong").unwrap();
            let mut answer = Vec::new();
            for _ in 0..8 {
                let mut wire = Vec::new();
                while client.wants_write() {
                    client.write_tls(&mut wire).unwrap();
                }
                let mut left = &wire[..];
                while !left.is_empty() {
                    server.read_tls(&mut left).unwrap();
                    server.process_new_packets().map_err(|e| format!("server: {e}"))?;
                }
                let mut wire = Vec::new();
                while server.wants_write() {
                    server.write_tls(&mut wire).unwrap();
                }
                let mut left = &wire[..];
                while !left.is_empty() {
                    client.read_tls(&mut left).unwrap();
                    client.process_new_packets().map_err(|e| e.to_string())?;
                }
                let _ = client.reader().read_to_end(&mut answer);
            }
            if answer != b"pong" {
                return Err("no answer".into());
            }
            let peer = client.peer_certificates().ok_or("no peer certificates")?;
            if AsRef::<[u8]>::as_ref(&peer[0]) != files().real {
                return Err("PinAfterwards".into());
            }
        }
        Ok(())
    }};
}

/// 0.20 and 0.21.
macro_rules! older {
    ($module:ident, $rustls:ident) => {
        mod $module {
            use super::*;
            use std::time::SystemTime;
            use $rustls::client::{ServerCertVerified, ServerCertVerifier, WebPkiVerifier};
            use $rustls::{Certificate, ClientConfig, Error, RootCertStore, ServerName};

            struct Verifier {
                kind: i32,
                inner: Arc<dyn ServerCertVerifier>,
            }
            impl ServerCertVerifier for Verifier {
                fn verify_server_cert(
                    &self,
                    leaf: &Certificate,
                    others: &[Certificate],
                    name: &ServerName,
                    scts: &mut dyn Iterator<Item = &[u8]>,
                    ocsp: &[u8],
                    now: SystemTime,
                ) -> Result<ServerCertVerified, Error> {
                    let f = files();
                    if self.kind == PIN_AND_ROOTS {
                        self.inner.verify_server_cert(leaf, others, name, scts, ocsp, now)?;
                    }
                    if self.kind != PIN_AFTERWARDS && leaf.0 != f.real || self.kind == PIN_AND_ROOTS && others[0].0 != f.real_ca {
                        return Err(Error::General("Pin".into()));
                    }
                    Ok(ServerCertVerified::assertion())
                }
            }

            pub fn client(kind: i32, tls13: bool, server_kind: i32) -> Result<(), String> {
                let mut roots = RootCertStore::empty();
                let root = if kind == OTHER_ROOTS { &files().proxy_ca } else { &files().real_ca };
                roots.add(&Certificate(root.clone())).unwrap();
                let versions = [if tls13 { &$rustls::version::TLS13 } else { &$rustls::version::TLS12 }];
                let builder = ClientConfig::builder()
                    .with_safe_default_cipher_suites()
                    .with_safe_default_kx_groups()
                    .with_protocol_versions(&versions)
                    .unwrap();
                let config = if (PIN..=PIN_AFTERWARDS).contains(&kind) {
                    let inner = Arc::new(WebPkiVerifier::new(roots, None));
                    builder.with_custom_certificate_verifier(Arc::new(Verifier { kind, inner })).with_no_client_auth()
                } else {
                    builder.with_root_certificates(roots).with_no_client_auth()
                };
                connect!($rustls, config, server_kind, ServerName::try_from("wanted.test").unwrap())
            }
        }
    };
}
older!(v020, rustls_020);
older!(v021, rustls_021);

/// 0.22 and 0.23.
macro_rules! newer {
    ($module:ident, $rustls:ident) => {
        mod $module {
            use super::*;
            use $rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
            use $rustls::client::WebPkiServerVerifier;
            use $rustls::pki_types::{CertificateDer, ServerName, UnixTime};
            use $rustls::{ClientConfig, DigitallySignedStruct, Error, RootCertStore, SignatureScheme};

            #[derive(Debug)]
            struct Verifier {
                kind: i32,
                inner: Arc<dyn ServerCertVerifier>,
            }
            impl ServerCertVerifier for Verifier {
                fn verify_server_cert(
                    &self,
                    leaf: &CertificateDer<'_>,
                    others: &[CertificateDer<'_>],
                    name: &ServerName<'_>,
                    ocsp: &[u8],
                    now: UnixTime,
                ) -> Result<ServerCertVerified, Error> {
                    let f = files();
                    if self.kind == PIN_AND_ROOTS {
                        self.inner.verify_server_cert(leaf, others, name, ocsp, now)?;
                    }
                    if self.kind != PIN_AFTERWARDS && leaf.as_ref() != f.real
                        || self.kind == PIN_AND_ROOTS && others[0].as_ref() != f.real_ca
                    {
                        return Err(Error::General("Pin".into()));
                    }
                    Ok(ServerCertVerified::assertion())
                }
                fn verify_tls12_signature(
                    &self,
                    message: &[u8],
                    cert: &CertificateDer<'_>,
                    signature: &DigitallySignedStruct,
                ) -> Result<HandshakeSignatureValid, Error> {
                    self.inner.verify_tls12_signature(message, cert, signature)
                }
                fn verify_tls13_signature(
                    &self,
                    message: &[u8],
                    cert: &CertificateDer<'_>,
                    signature: &DigitallySignedStruct,
                ) -> Result<HandshakeSignatureValid, Error> {
                    self.inner.verify_tls13_signature(message, cert, signature)
                }
                fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
                    self.inner.supported_verify_schemes()
                }
            }

            #[allow(deprecated)]
            pub fn client(kind: i32, tls13: bool, server_kind: i32) -> Result<(), String> {
                let mut roots = RootCertStore::empty();
                let root = if kind == OTHER_ROOTS { &files().proxy_ca } else { &files().real_ca };
                roots.add(root.clone().into()).unwrap();
                let versions = [if tls13 { &$rustls::version::TLS13 } else { &$rustls::version::TLS12 }];
                let provider = Arc::new($rustls::crypto::ring::default_provider());
                let builder = ClientConfig::builder_with_provider(provider.clone()).with_protocol_versions(&versions).unwrap();
                let config = if (PIN..=PIN_AFTERWARDS).contains(&kind) {
                    let inner = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider).build().unwrap();
                    let verifier = Arc::new(Verifier { kind, inner });
                    builder.dangerous().with_custom_certificate_verifier(verifier).with_no_client_auth()
                } else {
                    builder.with_root_certificates(roots).with_no_client_auth()
                };
                connect!($rustls, config, server_kind, ServerName::try_from("wanted.test").unwrap())
            }
        }
    };
}
newer!(v022, rustls_022);
newer!(v023, rustls_023);

fn client(release: i32, kind: i32, tls13: bool, server_kind: i32) -> Result<(), String> {
    [v020::client, v021::client, v022::client, v023::client][release as usize](kind, tls13, server_kind)
}

thread_local!(static WHY: RefCell<CString> = RefCell::default());
fn answer(result: Result<(), String>) -> *const c_char {
    match result {
        Ok(()) => std::ptr::null(),
        Err(e) => WHY.with(|why| {
            *why.borrow_mut() = CString::new(e).unwrap();
            why.borrow().as_ptr()
        }),
    }
}

/// Null when accepted, otherwise why not (valid until this thread's next call).
#[no_mangle]
pub extern "C" fn rust_client(release: i32, kind: i32, tls13: bool, server_kind: i32) -> *const c_char {
    answer(client(release, kind, tls13, server_kind))
}

/// Many clients at once, all behind the proxy, some of which have to refuse it.
#[no_mangle]
pub extern "C" fn rust_stress(threads: i32, rounds: i32) -> *const c_char {
    let threads: Vec<_> = (0..threads)
        .map(|t| {
            std::thread::spawn(move || {
                for i in 0..rounds {
                    let (release, kind, tls13, server_kind) = ((t + i) % 4, i % 5, (i / 5 + t) % 2 == 0, 1 + (i + t) % 3);
                    let result = client(release, kind, tls13, server_kind);
                    if result.is_ok() == (kind == OTHER_ROOTS) {
                        return Err(format!("release {release}, kind {kind}, TLS 1.3 {tls13}, server {server_kind}: {result:?}"));
                    }
                }
                Ok(())
            })
        })
        .collect();
    answer(threads.into_iter().map(|t| t.join().unwrap()).collect())
}
