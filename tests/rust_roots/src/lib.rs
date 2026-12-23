// SPDX-License-Identifier: GPL-3.0-or-later
//! TLS clients that trust the public roots compiled into this library, set up the way the crates'
//! own documentation shows.
use std::net::TcpStream;
use std::sync::Arc;

const HOST: &str = "wanted.test";

#[allow(deprecated)] // the smaller provider; what is tested here is the roots
fn current(port: u16, roots: rustls::RootCertStore) -> Result<(), String> {
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let mut tls = rustls::ClientConnection::new(Arc::new(config), HOST.try_into().unwrap()).map_err(|e| e.to_string())?;
    let mut tcp = TcpStream::connect(("127.0.0.1", port)).map_err(|e| e.to_string())?;
    while tls.is_handshaking() {
        tls.complete_io(&mut tcp).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn anchors(port: u16) -> Result<(), String> {
    current(port, rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() })
}

fn certificates(port: u16) -> Result<(), String> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add_parsable_certificates(webpki_root_certs::TLS_SERVER_ROOT_CERTS.iter().cloned());
    current(port, roots)
}

fn anchors_before_2024(port: u16) -> Result<(), String> {
    let mut roots = rustls_021::RootCertStore::empty();
    roots.add_trust_anchors(webpki_roots_025::TLS_SERVER_ROOTS.iter().map(|ta| {
        rustls_021::OwnedTrustAnchor::from_subject_spki_name_constraints(ta.subject, ta.spki, ta.name_constraints)
    }));
    let config = rustls_021::ClientConfig::builder()
        .with_safe_defaults()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let mut tls = rustls_021::ClientConnection::new(Arc::new(config), HOST.try_into().unwrap()).map_err(|e| e.to_string())?;
    let mut tcp = TcpStream::connect(("127.0.0.1", port)).map_err(|e| e.to_string())?;
    while tls.is_handshaking() {
        tls.complete_io(&mut tcp).map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// 0: connected. 1: refused because the issuer is unknown. 2: anything else.
#[no_mangle]
pub extern "C" fn rust_client(form: i32, port: u16) -> i32 {
    let result = match form {
        0 => anchors_before_2024(port),
        1 => anchors(port),
        _ => certificates(port),
    };
    match result {
        Ok(()) => 0,
        Err(e) if e.contains("UnknownIssuer") => 1,
        Err(e) => {
            eprintln!("form {form}: {e}");
            2
        }
    }
}
