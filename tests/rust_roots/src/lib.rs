// SPDX-License-Identifier: GPL-3.0-or-later
//! TLS clients that trust the public roots compiled into this library, set up the way the crates'
//! own documentation shows.
use std::cell::RefCell;
use std::ffi::{c_char, CStr, CString};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;

fn tcp(address: &str) -> Result<TcpStream, String> {
    let tcp = TcpStream::connect(address).map_err(|e| e.to_string())?;
    tcp.set_read_timeout(Some(Duration::from_secs(20))).map_err(|e| e.to_string())?;
    Ok(tcp)
}

#[allow(deprecated)] // the smaller provider; what is tested here is the roots
fn current(address: &str, name: &str, roots: rustls::RootCertStore) -> Result<(), String> {
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = rustls::pki_types::ServerName::try_from(name.to_string()).map_err(|e| e.to_string())?;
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
/// certificate must be for.
#[no_mangle]
pub unsafe extern "C" fn rust_client(form: i32, address: *const c_char, name: *const c_char) -> *const c_char {
    let (address, name) = (CStr::from_ptr(address).to_str().unwrap(), CStr::from_ptr(name).to_str().unwrap());
    let result = match form {
        0 => anchors_before_2024(address, name),
        1 => anchors(address, name),
        _ => certificates(address, name),
    };
    match result {
        Ok(()) => std::ptr::null(),
        Err(e) => WHY.with(|why| {
            *why.borrow_mut() = CString::new(e).unwrap();
            why.borrow().as_ptr()
        }),
    }
}
