//! The TLS library entry points a linked REA build binds on Linux.
//!
//! REA's Linux transport asks the linker for the system TLS library and drives a
//! session through its C entry points. RLLM links no outside library, so the
//! product answers those entry points itself, on top of the TLS client in
//! `tls_client.rs`. The session verifies the peer certificate chain and the peer
//! name exactly as the product's own HTTPS does, and the caller keeps the socket
//! it handed in: the session works on its own duplicate of that descriptor.
use super::tls_client;
use std::cell::RefCell;
use std::collections::VecDeque;
use std::ffi::{c_char, c_int, c_long, c_void, CStr};
use std::io::{self, Read, Write};
use std::mem::ManuallyDrop;
use std::net::TcpStream;
use std::os::fd::FromRawFd;
use std::ptr;

const SSL_CTRL_SET_TLSEXT_HOSTNAME: c_int = 55;
const SSL_CTRL_SET_MIN_PROTO_VERSION: c_int = 123;
const SSL_CTRL_SET_MAX_PROTO_VERSION: c_int = 124;
const TLSEXT_NAMETYPE_HOST_NAME: c_long = 0;
const TLS1_2_VERSION: c_long = 0x0303;
const TLS1_3_VERSION: c_long = 0x0304;

const SSL_VERIFY_NONE: c_int = 0;
const SSL_VERIFY_PEER: c_int = 1;

const SSL_ERROR_NONE: c_int = 0;
const SSL_ERROR_SSL: c_int = 1;
const SSL_ERROR_WANT_READ: c_int = 2;
const SSL_ERROR_WANT_WRITE: c_int = 3;
const SSL_ERROR_SYSCALL: c_int = 5;
const SSL_ERROR_ZERO_RETURN: c_int = 6;

const X509_V_OK: c_long = 0;
/// No peer certificate has been verified on this session yet.
const X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY: c_long = 20;

/// How many recorded messages one thread keeps for `ERR_error_string_n`.
const ERROR_HISTORY: usize = 256;

thread_local! {
    static ERRORS: RefCell<Errors> = RefCell::new(Errors::default());
}

#[derive(Default)]
struct Errors {
    last: u64,
    pending: VecDeque<(u64, String)>,
    recent: VecDeque<(u64, String)>,
}

fn push_error(message: String) {
    ERRORS.with(|cell| {
        let mut errors = cell.borrow_mut();
        errors.last += 1;
        let code = errors.last;
        errors.pending.push_back((code, message.clone()));
        errors.recent.push_back((code, message));
        while errors.recent.len() > ERROR_HISTORY {
            errors.recent.pop_front();
        }
    });
}

fn take_error() -> u64 {
    ERRORS.with(|cell| cell.borrow_mut().pending.pop_front().map_or(0, |(code, _)| code))
}

fn error_text(code: u64) -> String {
    ERRORS.with(|cell| {
        cell.borrow().recent.iter().find(|(known, _)| *known == code).map_or_else(|| format!("TLS library error {code}"), |(_, message)| message.clone())
    })
}

/// The method handle a caller passes to `SSL_CTX_new`.
struct Method;

/// The settings a caller puts on a context before it opens a session.
pub struct SslContext {
    min_version: c_long,
    max_version: c_long,
    verify_mode: c_int,
}

/// One session. The socket descriptor belongs to the caller, so the session
/// reads and writes through its own duplicate and never closes the original.
pub struct Ssl {
    min_version: c_long,
    max_version: c_long,
    verify_mode: c_int,
    fd: Option<c_int>,
    host: Option<String>,
    server_name: Option<String>,
    client: Option<tls_client::Client>,
    error: c_int,
    verify_result: c_long,
    attempted: bool,
}

static CLIENT_METHOD: Method = Method;

fn version_range(minimum: c_long, maximum: c_long) -> bool {
    (minimum == 0 || (TLS1_2_VERSION..=TLS1_3_VERSION).contains(&minimum))
        && (maximum == 0 || (TLS1_2_VERSION..=TLS1_3_VERSION).contains(&maximum))
        && (minimum == 0 || maximum == 0 || minimum <= maximum)
}

/// The error code a caller reads back after a read or a write stopped.
fn classify(error: &io::Error, reading: bool) -> c_int {
    match error.kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted => {
            if reading { SSL_ERROR_WANT_READ } else { SSL_ERROR_WANT_WRITE }
        }
        io::ErrorKind::InvalidData | io::ErrorKind::ConnectionAborted => SSL_ERROR_SSL,
        _ => SSL_ERROR_SYSCALL,
    }
}

fn retryable(code: c_int) -> bool {
    code == SSL_ERROR_WANT_READ || code == SSL_ERROR_WANT_WRITE
}

impl Ssl {
    fn fail(&mut self, message: String) -> c_int {
        self.error = SSL_ERROR_SSL;
        push_error(message);
        0
    }
}

#[no_mangle]
pub extern "C" fn OPENSSL_init_ssl(_opts: u64, _settings: *const c_void) -> c_int {
    1
}

#[no_mangle]
pub extern "C" fn TLS_client_method() -> *const Method {
    &CLIENT_METHOD
}

#[no_mangle]
pub extern "C" fn SSL_CTX_new(_method: *const Method) -> *mut SslContext {
    Box::into_raw(Box::new(SslContext { min_version: 0, max_version: 0, verify_mode: SSL_VERIFY_NONE }))
}

#[no_mangle]
pub extern "C" fn SSL_CTX_free(ctx: *mut SslContext) {
    if !ctx.is_null() {
        drop(unsafe { Box::from_raw(ctx) });
    }
}

#[no_mangle]
pub extern "C" fn SSL_CTX_set_verify(ctx: *mut SslContext, mode: c_int, _callback: *const c_void) {
    if ctx.is_null() {
        return;
    }
    unsafe {
        (*ctx).verify_mode = mode;
    }
}

/// The trust anchors are the system certificate files the product's own client
/// reads when the session starts, so there is nothing to load here.
#[no_mangle]
pub extern "C" fn SSL_CTX_set_default_verify_paths(_ctx: *mut SslContext) -> c_int {
    1
}

#[no_mangle]
pub extern "C" fn SSL_CTX_ctrl(ctx: *mut SslContext, command: c_int, larg: c_long, _parg: *mut c_void) -> c_long {
    if ctx.is_null() {
        return 0;
    }
    let context = unsafe { &mut *ctx };
    let (minimum, maximum) = match command {
        SSL_CTRL_SET_MIN_PROTO_VERSION => (larg, context.max_version),
        SSL_CTRL_SET_MAX_PROTO_VERSION => (context.min_version, larg),
        _ => return 0,
    };
    if !version_range(minimum, maximum) {
        return 0;
    }
    match command {
        SSL_CTRL_SET_MIN_PROTO_VERSION => context.min_version = larg,
        _ => context.max_version = larg,
    }
    1
}

#[no_mangle]
pub extern "C" fn SSL_new(ctx: *mut SslContext) -> *mut Ssl {
    if ctx.is_null() {
        return ptr::null_mut();
    }
    let context = unsafe { &*ctx };
    Box::into_raw(Box::new(Ssl {
        min_version: context.min_version,
        max_version: context.max_version,
        verify_mode: context.verify_mode,
        fd: None,
        host: None,
        server_name: None,
        client: None,
        error: SSL_ERROR_NONE,
        verify_result: X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY,
        attempted: false,
    }))
}

#[no_mangle]
pub extern "C" fn SSL_free(ssl: *mut Ssl) {
    if !ssl.is_null() {
        drop(unsafe { Box::from_raw(ssl) });
    }
}

#[no_mangle]
pub extern "C" fn SSL_set_fd(ssl: *mut Ssl, fd: c_int) -> c_int {
    if ssl.is_null() || fd < 0 {
        return 0;
    }
    unsafe {
        (*ssl).fd = Some(fd);
    }
    1
}

#[no_mangle]
pub extern "C" fn SSL_set_connect_state(_ssl: *mut Ssl) {}

#[no_mangle]
pub extern "C" fn SSL_ctrl(ssl: *mut Ssl, command: c_int, larg: c_long, parg: *mut c_void) -> c_long {
    if ssl.is_null() {
        return 0;
    }
    let session = unsafe { &mut *ssl };
    match command {
        SSL_CTRL_SET_TLSEXT_HOSTNAME => {
            if larg != TLSEXT_NAMETYPE_HOST_NAME || parg.is_null() {
                return 0;
            }
            let name = unsafe { CStr::from_ptr(parg as *const c_char) };
            match name.to_str() {
                Ok(name) if !name.is_empty() => {
                    session.server_name = Some(name.to_string());
                    1
                }
                _ => 0,
            }
        }
        SSL_CTRL_SET_MIN_PROTO_VERSION | SSL_CTRL_SET_MAX_PROTO_VERSION => {
            let (minimum, maximum) = if command == SSL_CTRL_SET_MIN_PROTO_VERSION { (larg, session.max_version) } else { (session.min_version, larg) };
            if !version_range(minimum, maximum) {
                return 0;
            }
            if command == SSL_CTRL_SET_MIN_PROTO_VERSION {
                session.min_version = larg;
            } else {
                session.max_version = larg;
            }
            1
        }
        _ => 0,
    }
}

#[no_mangle]
pub extern "C" fn SSL_set1_host(ssl: *mut Ssl, host: *const c_char) -> c_int {
    if ssl.is_null() || host.is_null() {
        return 0;
    }
    let name = unsafe { CStr::from_ptr(host) };
    match name.to_str() {
        Ok(name) if !name.is_empty() => {
            unsafe {
                (*ssl).host = Some(name.to_string());
            }
            1
        }
        _ => 0,
    }
}

#[no_mangle]
pub extern "C" fn SSL_connect(ssl: *mut Ssl) -> c_int {
    if ssl.is_null() {
        return 0;
    }
    let session = unsafe { &mut *ssl };
    if session.client.is_some() {
        return 1;
    }
    if session.attempted {
        // The socket already carries handshake bytes, so it cannot be reused.
        return session.fail("TLS session already attempted a handshake on this socket".into());
    }
    session.attempted = true;
    let Some(fd) = session.fd else {
        return session.fail("TLS session has no socket".into());
    };
    let Some(host) = session.host.clone() else {
        return session.fail("TLS session has no peer name to verify".into());
    };
    if session.verify_mode != SSL_VERIFY_PEER {
        return session.fail("TLS session must verify the peer certificate".into());
    }
    if session.server_name.as_deref().is_some_and(|name| name != host) {
        return session.fail("TLS server name differs from the peer name".into());
    }
    // The caller keeps the descriptor it passed in; this session works on a
    // duplicate, so closing it here never closes the caller's socket.
    let borrowed = ManuallyDrop::new(unsafe { TcpStream::from_raw_fd(fd) });
    let stream = match borrowed.try_clone() {
        Ok(stream) => stream,
        Err(error) => return session.fail(format!("TLS socket: {error}")),
    };
    let client = match tls_client::Client::open(stream, &host) {
        Ok(client) => client,
        Err(message) => return session.fail(message),
    };
    let version = c_long::from(client.version());
    if (session.min_version != 0 && version < session.min_version) || (session.max_version != 0 && version > session.max_version) {
        return session.fail(format!("TLS version {version:#06x} is outside the requested range"));
    }
    session.client = Some(client);
    session.verify_result = X509_V_OK;
    session.error = SSL_ERROR_NONE;
    1
}

#[no_mangle]
pub extern "C" fn SSL_get_error(ssl: *const Ssl, _result: c_int) -> c_int {
    if ssl.is_null() {
        return SSL_ERROR_SSL;
    }
    unsafe { (*ssl).error }
}

#[no_mangle]
pub extern "C" fn SSL_get_verify_result(ssl: *const Ssl) -> c_long {
    if ssl.is_null() {
        return X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY;
    }
    unsafe { (*ssl).verify_result }
}

#[no_mangle]
pub extern "C" fn SSL_read(ssl: *mut Ssl, buf: *mut c_void, length: c_int) -> c_int {
    if ssl.is_null() || buf.is_null() || length <= 0 {
        return 0;
    }
    let session = unsafe { &mut *ssl };
    let Some(client) = session.client.as_mut() else {
        session.error = SSL_ERROR_SSL;
        return -1;
    };
    let bytes = unsafe { std::slice::from_raw_parts_mut(buf as *mut u8, length as usize) };
    match client.read(bytes) {
        Ok(0) => {
            session.error = SSL_ERROR_ZERO_RETURN;
            0
        }
        Ok(read) => {
            session.error = SSL_ERROR_NONE;
            read as c_int
        }
        Err(error) => {
            session.error = classify(&error, true);
            if !retryable(session.error) {
                push_error(format!("TLS read: {error}"));
            }
            -1
        }
    }
}

#[no_mangle]
pub extern "C" fn SSL_write(ssl: *mut Ssl, buf: *const c_void, length: c_int) -> c_int {
    if ssl.is_null() || buf.is_null() || length <= 0 {
        return 0;
    }
    let session = unsafe { &mut *ssl };
    let Some(client) = session.client.as_mut() else {
        session.error = SSL_ERROR_SSL;
        return -1;
    };
    let bytes = unsafe { std::slice::from_raw_parts(buf as *const u8, length as usize) };
    match client.write(bytes) {
        Ok(written) => {
            session.error = SSL_ERROR_NONE;
            written as c_int
        }
        Err(error) => {
            session.error = classify(&error, false);
            if !retryable(session.error) {
                push_error(format!("TLS write: {error}"));
            }
            -1
        }
    }
}

/// Sends this side's close_notify. The peer's answer is not awaited, so the
/// shutdown is reported as started rather than finished.
#[no_mangle]
pub extern "C" fn SSL_shutdown(ssl: *mut Ssl) -> c_int {
    if ssl.is_null() {
        return 0;
    }
    let session = unsafe { &mut *ssl };
    let Some(client) = session.client.as_mut() else {
        return 0;
    };
    if let Err(error) = client.shutdown() {
        session.error = classify(&error, false);
        if !retryable(session.error) {
            push_error(format!("TLS shutdown: {error}"));
        }
    }
    0
}

#[no_mangle]
pub extern "C" fn ERR_get_error() -> u64 {
    take_error()
}

#[no_mangle]
pub extern "C" fn ERR_error_string_n(error: u64, buffer: *mut c_char, length: usize) {
    if buffer.is_null() || length == 0 {
        return;
    }
    let text = error_text(error);
    let bytes = text.as_bytes();
    let take = bytes.len().min(length - 1);
    unsafe {
        ptr::copy_nonoverlapping(bytes.as_ptr(), buffer as *mut u8, take);
        *buffer.add(take) = 0;
    }
}
