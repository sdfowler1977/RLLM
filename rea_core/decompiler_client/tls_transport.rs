//! OS TLS for the JEB MCP client. HTTPS writes no HTTP until the handshake finishes.
//! Windows uses Schannel, macOS uses Secure Transport, and Linux uses the
//! product's own TLS 1.3 client.
//! Each implementation validates the peer certificate and server name.
use std::io::{Read, Write};
use std::net::TcpStream;
#[cfg(any(windows, target_os = "macos"))]
use std::ptr::null_mut;

pub struct TlsStream {
    #[cfg(windows)]
    inner: WindowsTls,
    #[cfg(target_os = "macos")]
    inner: MacosTls,
    #[cfg(target_os = "linux")]
    inner: LinuxTls,
    #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
    _unused: (),
}

pub fn wrap(tcp: TcpStream, server_name: &str) -> std::io::Result<TlsStream> {
    #[cfg(windows)]
    {
        return Ok(TlsStream { inner: WindowsTls::handshake(tcp, server_name)? });
    }
    #[cfg(target_os = "macos")]
    {
        return Ok(TlsStream { inner: MacosTls::handshake(tcp, server_name)? });
    }
    #[cfg(target_os = "linux")]
    {
        return Ok(TlsStream { inner: LinuxTls::handshake(tcp, server_name)? });
    }
    #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
    {
        let _ = (tcp, server_name);
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "native TLS is not available on this host",
        ))
    }
}

/// Resolve a named host, connect, and complete the TLS 1.3 handshake.
///
/// Linux uses the product's own client, which resolves the host and
/// connects by name, and the deadline bounds every record the connection
/// reads and writes. The platform libraries connect over a socket the
/// caller opened, so this helper opens it for them and bounds the connect
/// with the same deadline.
pub fn wrap_host(
    host: &str,
    port: u16,
    server_name: &str,
    deadline: Option<std::time::Instant>,
) -> std::io::Result<TlsStream> {
    #[cfg(target_os = "linux")]
    {
        return Ok(TlsStream { inner: LinuxTls::from_host(host, port, server_name, deadline)? });
    }
    #[cfg(not(target_os = "linux"))]
    {
        let connect_timeout = match deadline {
            Some(deadline) => {
                let now = std::time::Instant::now();
                if now >= deadline {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "The connection reached its deadline.",
                    ));
                }
                Some(deadline - now)
            }
            None => None,
        };
        let tcp = crate::tls_client::open_tcp(host, port, connect_timeout)?;
        wrap(tcp, server_name)
    }
}

/// The error the platform TLS path returns when it cannot hold the peer to
/// the requested trust mode.
///
/// The platform libraries validate the peer against the system trust store and
/// expose no way to hold it to an anchor set or to an exact certificate
/// without turning the check off, so those modes are refused by name here
/// rather than quietly weakened.
fn unsupported_trust_mode() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "This host's TLS library validates the peer against the system trust store and cannot hold it to an anchor set or to an exact certificate.",
    )
}

/// Wrap a socket in TLS with an explicit trust decision.
///
/// Linux carries the decision into the product's own client. The platform
/// libraries keep their full verification and refuse the modes they cannot
/// express.
pub fn wrap_with_trust(
    tcp: TcpStream,
    server_name: &str,
    trust: crate::tls_client::Trust,
) -> std::io::Result<TlsStream> {
    #[cfg(windows)]
    {
        if !matches!(trust, crate::tls_client::Trust::System) {
            return Err(unsupported_trust_mode());
        }
        return Ok(TlsStream { inner: WindowsTls::handshake(tcp, server_name)? });
    }
    #[cfg(target_os = "macos")]
    {
        if !matches!(trust, crate::tls_client::Trust::System) {
            return Err(unsupported_trust_mode());
        }
        return Ok(TlsStream { inner: MacosTls::handshake(tcp, server_name)? });
    }
    #[cfg(target_os = "linux")]
    {
        return Ok(TlsStream { inner: LinuxTls::handshake_with_trust(tcp, server_name, trust)? });
    }
    #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
    {
        let _ = (tcp, server_name, trust);
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "native TLS is not available on this host",
        ))
    }
}

/// Resolve a named host, connect, and complete the TLS 1.3 handshake with an
/// explicit trust decision.
///
/// The deadline bounds the connect and every record the connection reads and
/// writes.
pub fn wrap_host_with_trust(
    host: &str,
    port: u16,
    server_name: &str,
    trust: crate::tls_client::Trust,
    deadline: Option<std::time::Instant>,
) -> std::io::Result<TlsStream> {
    #[cfg(target_os = "linux")]
    {
        return Ok(TlsStream { inner: LinuxTls::from_host_with_trust(host, port, server_name, trust, deadline)? });
    }
    #[cfg(not(target_os = "linux"))]
    {
        if !matches!(trust, crate::tls_client::Trust::System) {
            return Err(unsupported_trust_mode());
        }
        let connect_timeout = match deadline {
            Some(deadline) => {
                let now = std::time::Instant::now();
                if now >= deadline {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "The connection reached its deadline.",
                    ));
                }
                Some(deadline - now)
            }
            None => None,
        };
        let tcp = crate::tls_client::open_tcp(host, port, connect_timeout)?;
        wrap(tcp, server_name)
    }
}

impl TlsStream {
    /// The peer certificate chain the product's TLS client verified.
    ///
    /// The platform libraries do not expose their chain through this
    /// switch, so a connection made over one reports an empty chain.
    pub fn peer_certificates(&self) -> Vec<crate::tls_client::certificate::Certificate> {
        #[cfg(target_os = "linux")]
        {
            self.inner.peer_certificates()
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = self;
            Vec::new()
        }
    }
}

impl Read for TlsStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        #[cfg(windows)]
        {
            return self.inner.read(buf);
        }
        #[cfg(target_os = "macos")]
        {
            return self.inner.read(buf);
        }
        #[cfg(target_os = "linux")]
        {
            return self.inner.read(buf);
        }
        #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
        {
            let _ = buf;
            Err(std::io::Error::new(std::io::ErrorKind::Unsupported, "native TLS is not available on this host"))
        }
    }
}

impl Write for TlsStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        #[cfg(windows)]
        {
            return self.inner.write(buf);
        }
        #[cfg(target_os = "macos")]
        {
            return self.inner.write(buf);
        }
        #[cfg(target_os = "linux")]
        {
            return self.inner.write(buf);
        }
        #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
        {
            let _ = buf;
            Err(std::io::Error::new(std::io::ErrorKind::Unsupported, "native TLS is not available on this host"))
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        #[cfg(windows)]
        {
            return self.inner.flush();
        }
        #[cfg(target_os = "macos")]
        {
            return self.inner.flush();
        }
        #[cfg(target_os = "linux")]
        {
            return self.inner.flush();
        }
        #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
        {
            Ok(())
        }
    }
}

#[cfg(windows)]
mod windows {
    use super::*;
    use std::sync::OnceLock;

    const SEC_E_OK: i32 = 0;
    const SEC_I_CONTINUE_NEEDED: i32 = 0x0009_0312;
    const SEC_E_INCOMPLETE_MESSAGE: i32 = 0x8009_0318u32 as i32;
    const SEC_I_CONTEXT_EXPIRED: i32 = 0x0009_0317;
    const SECPKG_CRED_OUTBOUND: u32 = 2;
    const SECURITY_NATIVE_DREP: u32 = 0x10;
    const ISC_REQ_REPLAY_DETECT: u32 = 0x0000_0004;
    const ISC_REQ_SEQUENCE_DETECT: u32 = 0x0000_0008;
    const ISC_REQ_CONFIDENTIALITY: u32 = 0x0000_0010;
    const ISC_REQ_ALLOCATE_MEMORY: u32 = 0x0000_0100;
    const ISC_REQ_EXTENDED_ERROR: u32 = 0x0000_4000;
    const ISC_REQ_STREAM: u32 = 0x0000_8000;
    const SECBUFFER_VERSION: u32 = 0;
    const SECBUFFER_EMPTY: u32 = 0;
    const SECBUFFER_DATA: u32 = 1;
    const SECBUFFER_TOKEN: u32 = 2;
    const SECBUFFER_EXTRA: u32 = 5;
    const SECBUFFER_STREAM_TRAILER: u32 = 6;
    const SECBUFFER_STREAM_HEADER: u32 = 7;
    const SECPKG_ATTR_STREAM_SIZES: u32 = 4;
    const SCHANNEL_CRED_VERSION: u32 = 4;
    const SCH_CRED_AUTO_CRED_VALIDATION: u32 = 0x0000_0020;
    const SCH_USE_STRONG_CRYPTO: u32 = 0x0040_0000;
    const REQUEST_FLAGS: u32 = ISC_REQ_REPLAY_DETECT
        | ISC_REQ_SEQUENCE_DETECT
        | ISC_REQ_CONFIDENTIALITY
        | ISC_REQ_ALLOCATE_MEMORY
        | ISC_REQ_EXTENDED_ERROR
        | ISC_REQ_STREAM;

    #[repr(C)]
    struct SecHandle {
        lower: usize,
        upper: usize,
    }

    #[repr(C)]
    struct SecBuffer {
        cb_buffer: u32,
        buffer_type: u32,
        buffer: *mut u8,
    }

    #[repr(C)]
    struct SecBufferDesc {
        version: u32,
        buffers: u32,
        buffer: *mut SecBuffer,
    }

    #[repr(C)]
    struct SChannelCred {
        version: u32,
        creds: u32,
        certs: *mut std::ffi::c_void,
        root_store: *mut std::ffi::c_void,
        mappers: u32,
        mapper_handles: *mut std::ffi::c_void,
        supported_algs: u32,
        algs: *mut u32,
        enabled_protocols: u32,
        minimum_cipher_strength: u32,
        maximum_cipher_strength: u32,
        session_lifespan: u32,
        flags: u32,
        cred_format: u32,
    }

    #[repr(C)]
    struct StreamSizes {
        header: u32,
        trailer: u32,
        maximum_message: u32,
        buffers: u32,
        block_size: u32,
    }

    type AcquireFn = unsafe extern "system" fn(
        *const u16,
        *const u16,
        u32,
        *mut std::ffi::c_void,
        *mut std::ffi::c_void,
        *mut std::ffi::c_void,
        *mut std::ffi::c_void,
        *mut SecHandle,
        *mut std::ffi::c_void,
    ) -> i32;
    type InitFn = unsafe extern "system" fn(
        *const SecHandle,
        *const SecHandle,
        *const u16,
        u32,
        u32,
        u32,
        *const SecBufferDesc,
        u32,
        *mut SecHandle,
        *mut SecBufferDesc,
        *mut u32,
        *mut std::ffi::c_void,
    ) -> i32;
    type QueryFn = unsafe extern "system" fn(*const SecHandle, u32, *mut std::ffi::c_void) -> i32;
    type EncryptFn = unsafe extern "system" fn(*const SecHandle, u32, *mut SecBufferDesc, u32) -> i32;
    type DecryptFn = unsafe extern "system" fn(*const SecHandle, *mut SecBufferDesc, u32, *mut u32) -> i32;
    type FreeBufFn = unsafe extern "system" fn(*mut std::ffi::c_void) -> i32;
    type FreeCredFn = unsafe extern "system" fn(*mut SecHandle) -> i32;
    type DeleteFn = unsafe extern "system" fn(*mut SecHandle) -> i32;

    struct Api {
        acquire: AcquireFn,
        initialize: InitFn,
        query: QueryFn,
        encrypt: EncryptFn,
        decrypt: DecryptFn,
        free_buffer: FreeBufFn,
        free_credentials: FreeCredFn,
        delete_context: DeleteFn,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn LoadLibraryW(name: *const u16) -> *mut std::ffi::c_void;
        fn GetProcAddress(module: *mut std::ffi::c_void, name: *const u8) -> *mut std::ffi::c_void;
    }

    fn wide(value: &str) -> Vec<u16> {
        value.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn load_api() -> std::io::Result<Api> {
        unsafe {
            let module = LoadLibraryW(wide("secur32.dll").as_ptr());
            if module.is_null() {
                return Err(std::io::Error::last_os_error());
            }
            Ok(Api {
                acquire: proc(module, b"AcquireCredentialsHandleW\0")?,
                initialize: proc(module, b"InitializeSecurityContextW\0")?,
                query: proc(module, b"QueryContextAttributesW\0")?,
                encrypt: proc(module, b"EncryptMessage\0")?,
                decrypt: proc(module, b"DecryptMessage\0")?,
                free_buffer: proc(module, b"FreeContextBuffer\0")?,
                free_credentials: proc(module, b"FreeCredentialsHandle\0")?,
                delete_context: proc(module, b"DeleteSecurityContext\0")?,
            })
        }
    }

    unsafe fn proc<T>(module: *mut std::ffi::c_void, name: &[u8]) -> std::io::Result<T> {
        let address = GetProcAddress(module, name.as_ptr());
        if address.is_null() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "secur32 is missing a Schannel entry point",
            ));
        }
        Ok(std::mem::transmute_copy(&address))
    }

    fn api() -> std::io::Result<&'static Api> {
        static API: OnceLock<Api> = OnceLock::new();
        if let Some(api) = API.get() {
            return Ok(api);
        }
        let loaded = load_api()?;
        Ok(API.get_or_init(|| loaded))
    }

    fn status_error(status: i32) -> std::io::Error {
        std::io::Error::new(std::io::ErrorKind::Other, format!("Schannel status {status:#x}"))
    }

    fn read_more(tcp: &mut TcpStream, incoming: &mut Vec<u8>) -> std::io::Result<()> {
        let mut buf = [0u8; 16_384];
        let read = tcp.read(&mut buf)?;
        if read == 0 {
            return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "TLS handshake closed"));
        }
        incoming.extend_from_slice(&buf[..read]);
        Ok(())
    }

    fn extra_bytes(buffers: &[SecBuffer]) -> Vec<u8> {
        buffers
            .iter()
            .find(|buffer| buffer.buffer_type == SECBUFFER_EXTRA && !buffer.buffer.is_null() && buffer.cb_buffer > 0)
            .map(|buffer| unsafe { std::slice::from_raw_parts(buffer.buffer, buffer.cb_buffer as usize).to_vec() })
            .unwrap_or_default()
    }

    pub struct WindowsTls {
        tcp: TcpStream,
        cred: SecHandle,
        ctx: SecHandle,
        cred_live: bool,
        ctx_live: bool,
        sizes: StreamSizes,
        pending: Vec<u8>,
        incoming: Vec<u8>,
    }

    impl WindowsTls {
        pub fn handshake(mut tcp: TcpStream, server_name: &str) -> std::io::Result<Self> {
            let api = api()?;
            let mut cred = SecHandle { lower: 0, upper: 0 };
            let mut schannel = SChannelCred {
                version: SCHANNEL_CRED_VERSION,
                creds: 0,
                certs: null_mut(),
                root_store: null_mut(),
                mappers: 0,
                mapper_handles: null_mut(),
                supported_algs: 0,
                algs: null_mut(),
                enabled_protocols: 0,
                minimum_cipher_strength: 0,
                maximum_cipher_strength: 0,
                session_lifespan: 0,
                flags: SCH_CRED_AUTO_CRED_VALIDATION | SCH_USE_STRONG_CRYPTO,
                cred_format: 0,
            };
            let package = wide("Microsoft Unified Security Protocol Provider");
            let acquired = unsafe {
                (api.acquire)(
                    std::ptr::null(),
                    package.as_ptr(),
                    SECPKG_CRED_OUTBOUND,
                    null_mut(),
                    &mut schannel as *mut SChannelCred as *mut std::ffi::c_void,
                    null_mut(),
                    null_mut(),
                    &mut cred,
                    null_mut(),
                )
            };
            if acquired != SEC_E_OK {
                return Err(status_error(acquired));
            }
            let target = wide(server_name);
            let mut ctx = SecHandle { lower: 0, upper: 0 };
            let mut have_ctx = false;
            let mut incoming = Vec::new();
            let mut rounds = 0u32;
            loop {
                rounds += 1;
                if rounds > 32 {
                    unsafe { (api.free_credentials)(&mut cred); }
                    if have_ctx {
                        unsafe { (api.delete_context)(&mut ctx); }
                    }
                    return Err(std::io::Error::new(std::io::ErrorKind::Other, "TLS handshake did not finish"));
                }
                let mut output = SecBuffer { cb_buffer: 0, buffer_type: SECBUFFER_TOKEN, buffer: null_mut() };
                let mut output_desc = SecBufferDesc { version: SECBUFFER_VERSION, buffers: 1, buffer: &mut output };
                let mut input_buffers = [
                    SecBuffer {
                        cb_buffer: incoming.len() as u32,
                        buffer_type: SECBUFFER_TOKEN,
                        buffer: if incoming.is_empty() { null_mut() } else { incoming.as_mut_ptr() },
                    },
                    SecBuffer { cb_buffer: 0, buffer_type: SECBUFFER_EMPTY, buffer: null_mut() },
                ];
                let input_desc = SecBufferDesc {
                    version: SECBUFFER_VERSION,
                    buffers: 2,
                    buffer: input_buffers.as_mut_ptr(),
                };
                let mut attrs = 0u32;
                let status = unsafe {
                    (api.initialize)(
                        &cred,
                        if have_ctx { &ctx } else { std::ptr::null() },
                        target.as_ptr(),
                        REQUEST_FLAGS,
                        0,
                        SECURITY_NATIVE_DREP,
                        if incoming.is_empty() && !have_ctx { std::ptr::null() } else { &input_desc },
                        0,
                        &mut ctx,
                        &mut output_desc,
                        &mut attrs,
                        null_mut(),
                    )
                };
                have_ctx = true;
                if !output.buffer.is_null() && output.cb_buffer > 0 {
                    let bytes = unsafe { std::slice::from_raw_parts(output.buffer, output.cb_buffer as usize) };
                    let written = tcp.write_all(bytes);
                    unsafe { (api.free_buffer)(output.buffer as *mut std::ffi::c_void); }
                    written?;
                    tcp.flush()?;
                }
                if status == SEC_E_OK {
                    break;
                }
                if status == SEC_E_INCOMPLETE_MESSAGE {
                    read_more(&mut tcp, &mut incoming)?;
                    continue;
                }
                if status == SEC_I_CONTINUE_NEEDED {
                    incoming = extra_bytes(&input_buffers);
                    if incoming.is_empty() {
                        read_more(&mut tcp, &mut incoming)?;
                    }
                    continue;
                }
                unsafe {
                    (api.delete_context)(&mut ctx);
                    (api.free_credentials)(&mut cred);
                }
                return Err(status_error(status));
            }
            let mut sizes = StreamSizes { header: 0, trailer: 0, maximum_message: 0, buffers: 0, block_size: 0 };
            let queried = unsafe { (api.query)(&ctx, SECPKG_ATTR_STREAM_SIZES, &mut sizes as *mut StreamSizes as *mut std::ffi::c_void) };
            if queried != SEC_E_OK || sizes.maximum_message == 0 {
                unsafe {
                    (api.delete_context)(&mut ctx);
                    (api.free_credentials)(&mut cred);
                }
                return Err(status_error(queried));
            }
            Ok(Self {
                tcp,
                cred,
                ctx,
                cred_live: true,
                ctx_live: true,
                sizes,
                pending: Vec::new(),
                incoming: Vec::new(),
            })
        }

        fn encrypt(&mut self, data: &[u8]) -> std::io::Result<()> {
            let api = api()?;
            let header = self.sizes.header as usize;
            let trailer = self.sizes.trailer as usize;
            let mut message = vec![0u8; header + data.len() + trailer];
            message[header..header + data.len()].copy_from_slice(data);
            let mut buffers = [
                SecBuffer { cb_buffer: self.sizes.header, buffer_type: SECBUFFER_STREAM_HEADER, buffer: message.as_mut_ptr() },
                SecBuffer {
                    cb_buffer: data.len() as u32,
                    buffer_type: SECBUFFER_DATA,
                    buffer: unsafe { message.as_mut_ptr().add(header) },
                },
                SecBuffer {
                    cb_buffer: self.sizes.trailer,
                    buffer_type: SECBUFFER_STREAM_TRAILER,
                    buffer: unsafe { message.as_mut_ptr().add(header + data.len()) },
                },
                SecBuffer { cb_buffer: 0, buffer_type: SECBUFFER_EMPTY, buffer: null_mut() },
            ];
            let mut desc = SecBufferDesc { version: SECBUFFER_VERSION, buffers: 4, buffer: buffers.as_mut_ptr() };
            let status = unsafe { (api.encrypt)(&self.ctx, 0, &mut desc, 0) };
            if status != SEC_E_OK {
                return Err(status_error(status));
            }
            let mut encoded = Vec::new();
            for buffer in &buffers[..3] {
                if buffer.cb_buffer > 0 && !buffer.buffer.is_null() {
                    encoded.extend_from_slice(unsafe { std::slice::from_raw_parts(buffer.buffer, buffer.cb_buffer as usize) });
                }
            }
            self.tcp.write_all(&encoded)?;
            Ok(())
        }

        fn decrypt_available(&mut self) -> std::io::Result<()> {
            let api = api()?;
            loop {
                if self.incoming.is_empty() {
                    return Ok(());
                }
                let mut buffers = [
                    SecBuffer {
                        cb_buffer: self.incoming.len() as u32,
                        buffer_type: SECBUFFER_DATA,
                        buffer: self.incoming.as_mut_ptr(),
                    },
                    SecBuffer { cb_buffer: 0, buffer_type: SECBUFFER_EMPTY, buffer: null_mut() },
                    SecBuffer { cb_buffer: 0, buffer_type: SECBUFFER_EMPTY, buffer: null_mut() },
                    SecBuffer { cb_buffer: 0, buffer_type: SECBUFFER_EMPTY, buffer: null_mut() },
                ];
                let mut desc = SecBufferDesc { version: SECBUFFER_VERSION, buffers: 4, buffer: buffers.as_mut_ptr() };
                let status = unsafe { (api.decrypt)(&self.ctx, &mut desc, 0, null_mut()) };
                if status == SEC_E_INCOMPLETE_MESSAGE {
                    return Ok(());
                }
                if status == SEC_I_CONTEXT_EXPIRED {
                    self.incoming.clear();
                    return Ok(());
                }
                if status != SEC_E_OK {
                    return Err(status_error(status));
                }
                let mut plain = Vec::new();
                let mut extra = Vec::new();
                for buffer in &buffers {
                    if buffer.buffer.is_null() || buffer.cb_buffer == 0 {
                        continue;
                    }
                    let bytes = unsafe { std::slice::from_raw_parts(buffer.buffer, buffer.cb_buffer as usize) };
                    if buffer.buffer_type == SECBUFFER_DATA {
                        plain.extend_from_slice(bytes);
                    } else if buffer.buffer_type == SECBUFFER_EXTRA {
                        extra.extend_from_slice(bytes);
                    }
                }
                self.pending.extend_from_slice(&plain);
                self.incoming = extra;
                if !plain.is_empty() {
                    return Ok(());
                }
            }
        }
    }

    impl Drop for WindowsTls {
        fn drop(&mut self) {
            if let Ok(api) = api() {
                unsafe {
                    if self.ctx_live {
                        (api.delete_context)(&mut self.ctx);
                    }
                    if self.cred_live {
                        (api.free_credentials)(&mut self.cred);
                    }
                }
            }
        }
    }

    impl Read for WindowsTls {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            while self.pending.is_empty() {
                self.decrypt_available()?;
                if !self.pending.is_empty() {
                    break;
                }
                let mut chunk = [0u8; 16_384];
                let read = self.tcp.read(&mut chunk)?;
                if read == 0 {
                    return if self.incoming.is_empty() {
                        Ok(0)
                    } else {
                        Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "TLS record truncated"))
                    };
                }
                self.incoming.extend_from_slice(&chunk[..read]);
            }
            let count = buf.len().min(self.pending.len());
            buf[..count].copy_from_slice(&self.pending[..count]);
            self.pending.drain(..count);
            Ok(count)
        }
    }

    impl Write for WindowsTls {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            let max = (self.sizes.maximum_message as usize).max(1);
            let count = buf.len().min(max);
            self.encrypt(&buf[..count])?;
            Ok(count)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            self.tcp.flush()
        }
    }
}

#[cfg(windows)]
use windows::WindowsTls;

#[cfg(target_os = "macos")]
mod macos {
    use super::*;

    const ERR_SSL_WOULD_BLOCK: i32 = -9803;
    const ERR_SSL_CLOSED_GRACEFUL: i32 = -9805;
    const ERR_SSL_PEER_AUTH_COMPLETED: i32 = -9841;
    const TLS_PROTOCOL_12: i32 = 8;

    struct Io {
        tcp: TcpStream,
        timed_out: bool,
    }

    pub struct MacosTls {
        io: Box<Io>,
        context: *mut std::ffi::c_void,
    }

    unsafe impl Send for MacosTls {}

    #[link(name = "Security", kind = "framework")]
    extern "C" {
        fn SSLCreateContext(alloc: *mut std::ffi::c_void, side: i32, kind: i32) -> *mut std::ffi::c_void;
        fn SSLSetIOFuncs(
            context: *mut std::ffi::c_void,
            read: unsafe extern "C" fn(*mut std::ffi::c_void, *mut u8, *mut usize) -> i32,
            write: unsafe extern "C" fn(*mut std::ffi::c_void, *const u8, *mut usize) -> i32,
        ) -> i32;
        fn SSLSetConnection(context: *mut std::ffi::c_void, connection: *mut std::ffi::c_void) -> i32;
        fn SSLSetPeerDomainName(context: *mut std::ffi::c_void, name: *const u8, length: usize) -> i32;
        fn SSLSetProtocolVersionMin(context: *mut std::ffi::c_void, version: i32) -> i32;
        fn SSLHandshake(context: *mut std::ffi::c_void) -> i32;
        fn SSLRead(context: *mut std::ffi::c_void, data: *mut u8, length: usize, processed: *mut usize) -> i32;
        fn SSLWrite(context: *mut std::ffi::c_void, data: *const u8, length: usize, processed: *mut usize) -> i32;
        fn SSLClose(context: *mut std::ffi::c_void) -> i32;
    }

    #[link(name = "CoreFoundation", kind = "framework")]
    extern "C" {
        fn CFRelease(value: *mut std::ffi::c_void);
    }

    unsafe extern "C" fn ssl_read(connection: *mut std::ffi::c_void, data: *mut u8, length: *mut usize) -> i32 {
        let io = &mut *(connection as *mut Io);
        let want = *length;
        let buf = std::slice::from_raw_parts_mut(data, want);
        match io.tcp.read(buf) {
            Ok(0) => {
                *length = 0;
                ERR_SSL_CLOSED_GRACEFUL
            }
            Ok(read) => {
                *length = read;
                0
            }
            Err(error) if error.kind() == std::io::ErrorKind::TimedOut || error.kind() == std::io::ErrorKind::WouldBlock => {
                io.timed_out = error.kind() == std::io::ErrorKind::TimedOut;
                *length = 0;
                ERR_SSL_WOULD_BLOCK
            }
            Err(_) => {
                *length = 0;
                -36
            }
        }
    }

    unsafe extern "C" fn ssl_write(connection: *mut std::ffi::c_void, data: *const u8, length: *mut usize) -> i32 {
        let io = &mut *(connection as *mut Io);
        let want = *length;
        let buf = std::slice::from_raw_parts(data, want);
        match io.tcp.write(buf) {
            Ok(0) => {
                *length = 0;
                -36
            }
            Ok(written) => {
                *length = written;
                0
            }
            Err(error) if error.kind() == std::io::ErrorKind::TimedOut || error.kind() == std::io::ErrorKind::WouldBlock => {
                io.timed_out = error.kind() == std::io::ErrorKind::TimedOut;
                *length = 0;
                ERR_SSL_WOULD_BLOCK
            }
            Err(_) => {
                *length = 0;
                -36
            }
        }
    }

    impl MacosTls {
        pub fn handshake(tcp: TcpStream, server_name: &str) -> std::io::Result<Self> {
            unsafe {
                let context = SSLCreateContext(null_mut(), 1, 0);
                if context.is_null() {
                    return Err(std::io::Error::new(std::io::ErrorKind::Other, "SSLCreateContext failed"));
                }
                let io = Box::new(Io { tcp, timed_out: false });
                let io_ptr = Box::into_raw(io);
                let fail = |context, io_ptr| unsafe {
                    CFRelease(context);
                    drop(Box::from_raw(io_ptr));
                };
                if SSLSetIOFuncs(context, ssl_read, ssl_write) != 0
                    || SSLSetConnection(context, io_ptr as *mut std::ffi::c_void) != 0
                    || SSLSetPeerDomainName(context, server_name.as_ptr(), server_name.len()) != 0
                    || SSLSetProtocolVersionMin(context, TLS_PROTOCOL_12) != 0
                {
                    fail(context, io_ptr);
                    return Err(std::io::Error::new(std::io::ErrorKind::Other, "Secure Transport setup failed"));
                }
                let mut auth_notes = 0u32;
                loop {
                    (*io_ptr).timed_out = false;
                    let status = SSLHandshake(context);
                    if status == 0 {
                        break;
                    }
                    if status == ERR_SSL_WOULD_BLOCK {
                        if (*io_ptr).timed_out {
                            fail(context, io_ptr);
                            return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "TLS handshake timed out"));
                        }
                        continue;
                    }
                    if status == ERR_SSL_PEER_AUTH_COMPLETED {
                        auth_notes += 1;
                        if auth_notes > 4 {
                            fail(context, io_ptr);
                            return Err(std::io::Error::new(std::io::ErrorKind::Other, "TLS peer authentication did not finish"));
                        }
                        continue;
                    }
                    fail(context, io_ptr);
                    return Err(std::io::Error::new(std::io::ErrorKind::Other, format!("Secure Transport status {status}")));
                }
                Ok(Self { io: Box::from_raw(io_ptr), context })
            }
        }
    }

    impl Drop for MacosTls {
        fn drop(&mut self) {
            unsafe {
                SSLClose(self.context);
                CFRelease(self.context);
            }
        }
    }

    impl Read for MacosTls {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            let mut processed = 0usize;
            self.io.timed_out = false;
            let status = unsafe { SSLRead(self.context, buf.as_mut_ptr(), buf.len(), &mut processed) };
            if status == 0 || (status == ERR_SSL_CLOSED_GRACEFUL && processed > 0) || (status == ERR_SSL_WOULD_BLOCK && processed > 0) {
                return Ok(processed);
            }
            if status == ERR_SSL_CLOSED_GRACEFUL {
                return Ok(0);
            }
            if status == ERR_SSL_WOULD_BLOCK && self.io.timed_out {
                return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "TLS read timed out"));
            }
            Err(std::io::Error::new(std::io::ErrorKind::Other, format!("Secure Transport read status {status}")))
        }
    }

    impl Write for MacosTls {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            let mut processed = 0usize;
            self.io.timed_out = false;
            let status = unsafe { SSLWrite(self.context, buf.as_ptr(), buf.len(), &mut processed) };
            if (status == 0 || status == ERR_SSL_WOULD_BLOCK) && processed > 0 {
                return Ok(processed);
            }
            if status == ERR_SSL_WOULD_BLOCK && self.io.timed_out {
                return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "TLS write timed out"));
            }
            if status == 0 {
                return Ok(0);
            }
            Err(std::io::Error::new(std::io::ErrorKind::Other, format!("Secure Transport write status {status}")))
        }

        fn flush(&mut self) -> std::io::Result<()> {
            self.io.tcp.flush()
        }
    }
}

#[cfg(target_os = "macos")]
use macos::MacosTls;

#[cfg(target_os = "linux")]
mod linux {
    use super::*;

    /// The product's own TLS 1.3 client.
    ///
    /// The client validates the peer chain against the system trust store
    /// and matches the server name, as the platform library did.
    pub struct LinuxTls {
        stream: crate::tls_client::TlsStream,
    }

    impl LinuxTls {
        /// Complete the TLS handshake over the socket.
        ///
        /// The peer chain is validated against the system trust store and
        /// the server name is matched against the peer certificate.
        pub fn handshake(tcp: TcpStream, server_name: &str) -> std::io::Result<Self> {
            let stream = crate::tls_client::connect(tcp, server_name)?;
            Ok(Self { stream })
        }

        /// Complete the TLS handshake over the socket with an explicit trust
        /// decision.
        ///
        /// The decision travels into the product's own client, so the peer is
        /// held to the anchor set or the exact certificate the caller named.
        pub fn handshake_with_trust(
            tcp: TcpStream,
            server_name: &str,
            trust: crate::tls_client::Trust,
        ) -> std::io::Result<Self> {
            let stream = crate::tls_client::connect_with_trust(tcp, server_name, trust, None)?;
            Ok(Self { stream })
        }

        /// Resolve the host, connect, and complete the handshake before a
        /// deadline. The deadline bounds every record the connection reads
        /// and writes, and a write past it is refused with a timeout.
        pub fn from_host(
            host: &str,
            port: u16,
            server_name: &str,
            deadline: Option<std::time::Instant>,
        ) -> std::io::Result<Self> {
            let stream = crate::tls_client::connect_to_host(host, port, server_name, deadline)?;
            Ok(Self { stream })
        }

        /// Resolve the host, connect, and complete the handshake before a
        /// deadline with an explicit trust decision.
        pub fn from_host_with_trust(
            host: &str,
            port: u16,
            server_name: &str,
            trust: crate::tls_client::Trust,
            deadline: Option<std::time::Instant>,
        ) -> std::io::Result<Self> {
            let stream = crate::tls_client::connect_to_host_with_trust(host, port, server_name, trust, deadline)?;
            Ok(Self { stream })
        }

        /// The peer certificate chain the product's TLS client verified.
        pub fn peer_certificates(&self) -> Vec<crate::tls_client::certificate::Certificate> {
            self.stream.peer_certificates().to_vec()
        }
    }

    impl Read for LinuxTls {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.stream.read(buf)
        }
    }

    impl Write for LinuxTls {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.stream.write(buf)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            self.stream.flush()
        }
    }
}

#[cfg(target_os = "linux")]
use linux::LinuxTls;
