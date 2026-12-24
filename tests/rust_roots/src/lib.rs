// SPDX-License-Identifier: GPL-3.0-or-later
//! TLS clients that trust the public roots compiled into this library, set up the way the crates'
//! own documentation shows.
use std::cell::RefCell;
use std::ffi::{c_char, CStr, CString};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::ParsedCertificate;
use rustls::{DigitallySignedStruct, Error, SignatureScheme};

fn tcp(address: &str) -> Result<TcpStream, String> {
    let tcp = TcpStream::connect(address).map_err(|e| e.to_string())?;
    tcp.set_read_timeout(Some(Duration::from_secs(20))).map_err(|e| e.to_string())?;
    Ok(tcp)
}

#[allow(deprecated)] // the smaller provider; what is tested here is the roots
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn current(address: &str, name: &str, roots: rustls::RootCertStore) -> Result<(), String> {
    let config = rustls::ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
    connect(address, name, config)
}

fn connect(address: &str, name: &str, config: rustls::ClientConfig) -> Result<(), String> {
    let name = ServerName::try_from(name.to_string()).map_err(|e| e.to_string())?;
    let mut tls = rustls::ClientConnection::new(Arc::new(config), name).map_err(|e| e.to_string())?;
    let mut tcp = tcp(address)?;
    while tls.is_handshaking() {
        tls.complete_io(&mut tcp).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn anchors(address: &str, name: &str) -> Result<(), String> {
    current(address, name, rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() })
}

/// rustls' own check with the public roots, then one of the pins somewhere in the chain.
#[derive(Debug)]
struct Pinned {
    roots: Arc<WebPkiServerVerifier>,
    pins: String, // sha256 of a public key in base64, with commas between them
}

fn base64(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut text = String::new();
    for group in bytes.chunks(3) {
        let bits = group.iter().fold(0, |n, b| n << 8 | *b as usize) << (8 * (3 - group.len()));
        (0..4).for_each(|i| text.push(if i > group.len() { '=' } else { DIGITS[bits >> (18 - 6 * i) & 63] as char }));
    }
    text
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        others: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        self.roots.verify_server_cert(leaf, others, name, ocsp, now)?;
        for certificate in std::iter::once(leaf).chain(others) {
            let key = ParsedCertificate::try_from(certificate)?.subject_public_key_info();
            let pin = base64(ring::digest::digest(&ring::digest::SHA256, &key).as_ref());
            if self.pins.split(',').any(|p| p == pin) {
                return Ok(ServerCertVerified::assertion());
            }
        }
        Err(Error::General("no certificate has a pinned key".into()))
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.roots.verify_tls12_signature(message, cert, signature)
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.roots.verify_tls13_signature(message, cert, signature)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.roots.supported_verify_schemes()
    }
}

fn pinned(address: &str, name: &str, pins: &str) -> Result<(), String> {
    let roots = rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
    let roots = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider()).build().map_err(|e| e.to_string())?;
    let config = rustls::ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Pinned { roots, pins: pins.into() }))
        .with_no_client_auth();
    connect(address, name, config)
}

fn certificates(address: &str, name: &str) -> Result<(), String> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add_parsable_certificates(webpki_root_certs::TLS_SERVER_ROOT_CERTS.iter().cloned());
    current(address, name, roots)
}

fn anchors_before_2024(address: &str, name: &str) -> Result<(), String> {
    let mut roots = rustls_021::RootCertStore::empty();
    roots.add_trust_anchors(webpki_roots_025::TLS_SERVER_ROOTS.iter().map(|ta| {
        rustls_021::OwnedTrustAnchor::from_subject_spki_name_constraints(ta.subject, ta.spki, ta.name_constraints)
    }));
    let config = rustls_021::ClientConfig::builder()
        .with_safe_defaults()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = rustls_021::ServerName::try_from(name).map_err(|e| e.to_string())?;
    let mut tls = rustls_021::ClientConnection::new(Arc::new(config), name).map_err(|e| e.to_string())?;
    let mut tcp = tcp(address)?;
    while tls.is_handshaking() {
        tls.complete_io(&mut tcp).map_err(|e| e.to_string())?;
    }
    Ok(())
}

thread_local!(static WHY: RefCell<CString> = RefCell::default());

/// Null when connected, otherwise why not (valid until this thread's next call). `address` is host:port, `name` what the
/// certificate must be for, `pins` what form 3 wants to see.
#[no_mangle]
pub unsafe extern "C" fn rust_client(form: i32, address: *const c_char, name: *const c_char, pins: *const c_char) -> *const c_char {
    let (address, name) = (CStr::from_ptr(address).to_str().unwrap(), CStr::from_ptr(name).to_str().unwrap());
    let result = match form {
        0 => anchors_before_2024(address, name),
        1 => anchors(address, name),
        2 => certificates(address, name),
        _ => pinned(address, name, CStr::from_ptr(pins).to_str().unwrap()),
    };
    match result {
        Ok(()) => std::ptr::null(),
        Err(e) => WHY.with(|why| {
            *why.borrow_mut() = CString::new(e).unwrap();
            why.borrow().as_ptr()
        }),
    }
}
