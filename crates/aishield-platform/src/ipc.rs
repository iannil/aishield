use anyhow::{bail, Context, Result};
use std::fmt;
use std::io::{ErrorKind, Read, Write};
use std::time::Duration;

/// Maximum IPC frame payload size in bytes (1 MiB) to bound memory usage.
pub const MAX_IPC_FRAME_BYTES: usize = 1024 * 1024;

/// OS-native local IPC endpoint (no TCP ports).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IpcEndpoint {
    #[cfg(unix)]
    UnixSocket(std::path::PathBuf),
    #[cfg(windows)]
    NamedPipe(String),
}

impl fmt::Display for IpcEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            #[cfg(unix)]
            IpcEndpoint::UnixSocket(path) => write!(f, "{}", path.display()),
            #[cfg(windows)]
            IpcEndpoint::NamedPipe(name) => write!(f, "{name}"),
        }
    }
}

/// Returns the default per-user OS-native IPC endpoint.
pub fn default_ipc_endpoint() -> Result<IpcEndpoint> {
    #[cfg(unix)]
    {
        let paths = crate::paths::default_app_paths()?;
        Ok(IpcEndpoint::UnixSocket(paths.socket_path()))
    }
    #[cfg(windows)]
    {
        let name = windows_impl::default_pipe_name()?;
        Ok(IpcEndpoint::NamedPipe(name))
    }
}

/// OS-native local IPC server listening on a user-only endpoint.
pub struct IpcServer {
    endpoint: IpcEndpoint,
    #[cfg(unix)]
    inner: unix_impl::UnixIpcServer,
    #[cfg(windows)]
    inner: windows_impl::WindowsIpcServer,
}

impl IpcServer {
    /// Binds a user-only local IPC server at `endpoint`.
    pub fn bind(endpoint: &IpcEndpoint) -> Result<Self> {
        #[cfg(unix)]
        let inner = match endpoint {
            IpcEndpoint::UnixSocket(path) => unix_impl::UnixIpcServer::bind(path)?,
        };
        #[cfg(windows)]
        let inner = match endpoint {
            IpcEndpoint::NamedPipe(name) => windows_impl::WindowsIpcServer::bind(name)?,
        };
        Ok(Self {
            endpoint: endpoint.clone(),
            inner,
        })
    }

    /// Accepts a single incoming client connection.
    pub fn accept(&self) -> Result<IpcStream> {
        self.inner.accept()
    }

    /// Returns the endpoint this server is bound to.
    pub fn endpoint(&self) -> &IpcEndpoint {
        &self.endpoint
    }

    /// Configures non-blocking mode for `accept()`.
    pub fn set_nonblocking(&self, nonblocking: bool) -> std::io::Result<()> {
        self.inner.set_nonblocking(nonblocking)
    }
}

/// Bidirectional byte stream over the OS-native local IPC transport.
pub struct IpcStream {
    #[cfg(unix)]
    inner: std::os::unix::net::UnixStream,
    #[cfg(windows)]
    inner: windows_impl::WindowsIpcStream,
}

impl IpcStream {
    /// Sets the read timeout on this stream (returns `ErrorKind::Unsupported` on Windows).
    pub fn set_read_timeout(&self, dur: Option<Duration>) -> std::io::Result<()> {
        #[cfg(unix)]
        {
            self.inner.set_read_timeout(dur)
        }
        #[cfg(windows)]
        {
            let _ = dur;
            Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "named pipe I/O timeouts are not yet supported on Windows",
            ))
        }
    }

    /// Sets the write timeout on this stream (returns `ErrorKind::Unsupported` on Windows).
    pub fn set_write_timeout(&self, dur: Option<Duration>) -> std::io::Result<()> {
        #[cfg(unix)]
        {
            self.inner.set_write_timeout(dur)
        }
        #[cfg(windows)]
        {
            let _ = dur;
            Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "named pipe I/O timeouts are not yet supported on Windows",
            ))
        }
    }
}

impl Read for IpcStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.inner.read(buf)
    }
}

impl Write for IpcStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.inner.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// Connects to a local `IpcServer` at `endpoint`, respecting `timeout`.
pub fn connect(endpoint: &IpcEndpoint, timeout: Duration) -> Result<IpcStream> {
    #[cfg(unix)]
    match endpoint {
        IpcEndpoint::UnixSocket(path) => unix_impl::connect(path, timeout),
    }
    #[cfg(windows)]
    match endpoint {
        IpcEndpoint::NamedPipe(name) => windows_impl::connect(name, timeout),
    }
}

/// Reads a single newline-delimited UTF-8 frame up to `MAX_IPC_FRAME_BYTES`.
///
/// Returns `Ok(None)` on clean EOF at a frame boundary. Bails if the payload exceeds
/// `MAX_IPC_FRAME_BYTES`, contains invalid UTF-8, or hits EOF mid-frame.
pub fn read_frame_bounded<R: Read>(reader: &mut R) -> Result<Option<String>> {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];

    loop {
        match reader.read(&mut byte) {
            Ok(0) => {
                if buf.is_empty() {
                    return Ok(None);
                }
                bail!("unexpected EOF in IPC frame before newline delimiter");
            }
            Ok(_) => {
                let b = byte[0];
                if b == b'\n' {
                    if buf.last() == Some(&b'\r') {
                        buf.pop();
                    }
                    let line = String::from_utf8(buf).context("IPC frame is not valid UTF-8")?;
                    return Ok(Some(line));
                }
                if buf.len() >= MAX_IPC_FRAME_BYTES {
                    bail!(
                        "IPC frame exceeds maximum size of {} bytes",
                        MAX_IPC_FRAME_BYTES
                    );
                }
                buf.push(b);
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e).context("failed reading IPC frame"),
        }
    }
}

/// Writes a single newline-delimited frame after checking length and newline safety.
pub fn write_frame<W: Write>(writer: &mut W, json_line: &str) -> Result<()> {
    if json_line.len() > MAX_IPC_FRAME_BYTES {
        bail!(
            "IPC frame payload ({} bytes) exceeds maximum {} bytes",
            json_line.len(),
            MAX_IPC_FRAME_BYTES
        );
    }
    if json_line.contains('\n') || json_line.contains('\r') {
        bail!("IPC frame payload must not contain embedded newlines");
    }
    writer
        .write_all(json_line.as_bytes())
        .context("failed writing IPC frame payload")?;
    writer
        .write_all(b"\n")
        .context("failed writing IPC frame delimiter")?;
    writer.flush().context("failed flushing IPC frame")?;
    Ok(())
}

#[cfg(unix)]
mod unix_impl {
    use super::IpcStream;
    use anyhow::{bail, Context, Result};
    use std::fs;
    use std::io::ErrorKind;
    use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};
    use std::time::{Duration, Instant};

    pub(super) struct UnixIpcServer {
        listener: UnixListener,
        owned: Option<(PathBuf, u64, u64)>,
    }

    impl UnixIpcServer {
        pub(super) fn bind(socket_path: &Path) -> Result<Self> {
            let parent = socket_path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .context("IPC socket path must have a parent directory")?;

            ensure_private_dir(parent)?;
            ensure_socket_path_ready(socket_path)?;

            let listener = UnixListener::bind(socket_path)
                .with_context(|| format!("failed to bind IPC socket at {}", socket_path.display()))?;

            let meta = match fs::symlink_metadata(socket_path) {
                Ok(m) => m,
                Err(e) => {
                    let _ = fs::remove_file(socket_path);
                    return Err(e).with_context(|| {
                        format!("failed to stat bound IPC socket {}", socket_path.display())
                    });
                }
            };

            if let Err(e) = fs::set_permissions(socket_path, fs::Permissions::from_mode(0o600)) {
                let _ = fs::remove_file(socket_path);
                return Err(e).with_context(|| {
                    format!("failed to set 0600 mode on IPC socket {}", socket_path.display())
                });
            }

            Ok(Self {
                listener,
                owned: Some((socket_path.to_path_buf(), meta.dev(), meta.ino())),
            })
        }

        pub(super) fn accept(&self) -> Result<IpcStream> {
            let (stream, _) = self.listener.accept().context("IPC accept failed")?;
            Ok(IpcStream { inner: stream })
        }

        pub(super) fn set_nonblocking(&self, nonblocking: bool) -> std::io::Result<()> {
            self.listener.set_nonblocking(nonblocking)
        }
    }

    impl Drop for UnixIpcServer {
        fn drop(&mut self) {
            if let Some((path, expected_dev, expected_ino)) = self.owned.take() {
                if let Ok(meta) = fs::symlink_metadata(&path) {
                    if meta.file_type().is_socket()
                        && (meta.dev(), meta.ino()) == (expected_dev, expected_ino)
                    {
                        let _ = fs::remove_file(&path);
                    }
                }
            }
        }
    }

    fn ensure_private_dir(parent: &Path) -> Result<()> {
        match fs::symlink_metadata(parent) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    bail!(
                        "refusing to use symlinked IPC socket directory: {}",
                        parent.display()
                    );
                }
                if !meta.is_dir() {
                    bail!(
                        "IPC socket parent path is not a directory: {}",
                        parent.display()
                    );
                }
                fs::set_permissions(parent, fs::Permissions::from_mode(0o700)).with_context(|| {
                    format!("failed to enforce 0700 mode on {}", parent.display())
                })?;
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(parent)
                    .with_context(|| {
                        format!("failed to create IPC socket directory {}", parent.display())
                    })?;
                // Re-apply 0700 explicitly in case the process umask masked bits during create.
                fs::set_permissions(parent, fs::Permissions::from_mode(0o700)).with_context(|| {
                    format!("failed to enforce 0700 mode on {}", parent.display())
                })?;
            }
            Err(e) => {
                return Err(e).with_context(|| {
                    format!("failed to inspect IPC socket directory {}", parent.display())
                });
            }
        }
        Ok(())
    }

    fn ensure_socket_path_ready(socket_path: &Path) -> Result<()> {
        match fs::symlink_metadata(socket_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    bail!(
                        "refusing to bind IPC socket over symlink: {}",
                        socket_path.display()
                    );
                }
                if !meta.file_type().is_socket() {
                    bail!(
                        "refusing to overwrite non-socket file at {}",
                        socket_path.display()
                    );
                }
                match UnixStream::connect(socket_path) {
                    Ok(_) => bail!("daemon already running at {}", socket_path.display()),
                    Err(e) if e.kind() == ErrorKind::ConnectionRefused => {
                        match fs::remove_file(socket_path) {
                            Ok(()) => Ok(()),
                            Err(rm_err) if rm_err.kind() == ErrorKind::NotFound => Ok(()),
                            Err(rm_err) => Err(rm_err).with_context(|| {
                                format!(
                                    "failed to remove stale IPC socket {}",
                                    socket_path.display()
                                )
                            }),
                        }
                    }
                    Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
                    Err(e) => bail!(
                        "existing IPC socket {} could not be verified as stale: {e}",
                        socket_path.display()
                    ),
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e).with_context(|| {
                format!("failed to inspect IPC socket path {}", socket_path.display())
            }),
        }
    }

    pub(super) fn connect(socket_path: &Path, timeout: Duration) -> Result<IpcStream> {
        let meta = fs::symlink_metadata(socket_path).with_context(|| {
            format!("failed to stat IPC socket at {}", socket_path.display())
        })?;
        if meta.file_type().is_symlink() {
            bail!(
                "refusing to connect to symlinked IPC socket: {}",
                socket_path.display()
            );
        }
        if !meta.file_type().is_socket() {
            bail!(
                "refusing to connect to non-socket IPC path: {}",
                socket_path.display()
            );
        }

        let deadline = Instant::now() + timeout;
        let stream = loop {
            match UnixStream::connect(socket_path) {
                Ok(s) => break s,
                Err(e)
                    if matches!(
                        e.kind(),
                        ErrorKind::WouldBlock | ErrorKind::Interrupted | ErrorKind::TimedOut
                    ) && Instant::now() < deadline =>
                {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) => {
                    return Err(e).with_context(|| {
                        format!("failed to connect to IPC socket at {}", socket_path.display())
                    });
                }
            }
        };

        if !timeout.is_zero() {
            stream
                .set_read_timeout(Some(timeout))
                .context("failed setting IPC read timeout")?;
            stream
                .set_write_timeout(Some(timeout))
                .context("failed setting IPC write timeout")?;
        }
        Ok(IpcStream { inner: stream })
    }
}

#[cfg(windows)]
mod windows_impl {
    use super::IpcStream;
    use anyhow::{bail, Context, Result};
    use sha2::{Digest, Sha256};
    use std::ffi::OsStr;
    use std::io::{self, Read, Write};
    use std::mem::size_of;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;
    use std::sync::Mutex;
    use std::time::{Duration, Instant};
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, LocalFree, ERROR_BROKEN_PIPE, ERROR_INSUFFICIENT_BUFFER,
        ERROR_NO_DATA, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, ERROR_PIPE_LISTENING, GENERIC_READ,
        GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenUser, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY,
        TOKEN_USER,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, ReadFile, WriteFile, FILE_FLAG_FIRST_PIPE_INSTANCE, OPEN_EXISTING,
        PIPE_ACCESS_DUPLEX,
    };
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, SetNamedPipeHandleState, WaitNamedPipeW, PIPE_NOWAIT,
        PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    const PIPE_BUFFER_BYTES: u32 = 64 * 1024;
    const MAX_PIPE_INSTANCES: u32 = 64;

    pub(super) fn default_pipe_name() -> Result<String> {
        let seed = dirs::home_dir()
            .or_else(dirs::data_local_dir)
            .map(|p| p.to_string_lossy().into_owned())
            .or_else(|| std::env::var("USERNAME").ok())
            .context("unable to resolve user identity for Windows named pipe")?;
        let digest = Sha256::digest(seed.as_bytes());
        let hex_digest = hex::encode(digest);
        Ok(format!(r"\\.\pipe\aishield-{}", &hex_digest[..16]))
    }

    fn to_wide_null(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(Some(0)).collect()
    }

    struct PipeHandle(HANDLE);

    unsafe impl Send for PipeHandle {}
    unsafe impl Sync for PipeHandle {}

    impl Drop for PipeHandle {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    struct SecurityDescriptorGuard(PSECURITY_DESCRIPTOR);

    impl Drop for SecurityDescriptorGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    LocalFree(self.0);
                }
            }
        }
    }

    struct TokenHandle(HANDLE);

    impl Drop for TokenHandle {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    struct SidStringGuard(windows_sys::core::PWSTR);

    impl Drop for SidStringGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    LocalFree(self.0.cast());
                }
            }
        }
    }

    fn current_user_sid_string() -> Result<String> {
        let mut token_raw: HANDLE = ptr::null_mut();
        let opened = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token_raw) };
        if opened == 0 {
            return Err(io::Error::last_os_error()).context("OpenProcessToken failed");
        }
        let token = TokenHandle(token_raw);

        let mut needed_len: u32 = 0;
        let probe_ok = unsafe {
            GetTokenInformation(token.0, TokenUser, ptr::null_mut(), 0, &mut needed_len)
        };
        if probe_ok != 0 {
            bail!("GetTokenInformation(TokenUser) unexpectedly succeeded with zero-length buffer");
        }
        let probe_err = io::Error::last_os_error();
        if probe_err.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32) || needed_len == 0 {
            return Err(probe_err).context("GetTokenInformation(TokenUser) size query failed");
        }

        // Allocate pointer-aligned storage for TOKEN_USER.
        let word_count = (needed_len as usize).div_ceil(size_of::<usize>());
        let mut buf = vec![0usize; word_count];
        let mut actual_len: u32 = 0;
        let info_ok = unsafe {
            GetTokenInformation(
                token.0,
                TokenUser,
                buf.as_mut_ptr().cast(),
                needed_len,
                &mut actual_len,
            )
        };
        if info_ok == 0 {
            return Err(io::Error::last_os_error()).context("GetTokenInformation(TokenUser) failed");
        }
        if (actual_len as usize) < size_of::<TOKEN_USER>() {
            bail!(
                "GetTokenInformation(TokenUser) returned truncated buffer ({actual_len} bytes)"
            );
        }

        let token_user = unsafe { &*(buf.as_ptr().cast::<TOKEN_USER>()) };
        let user_sid = token_user.User.Sid;
        if user_sid.is_null() {
            bail!("GetTokenInformation(TokenUser) returned null SID");
        }

        let mut sid_str_ptr: windows_sys::core::PWSTR = ptr::null_mut();
        let conv_ok = unsafe { ConvertSidToStringSidW(user_sid, &mut sid_str_ptr) };
        if conv_ok == 0 || sid_str_ptr.is_null() {
            return Err(io::Error::last_os_error()).context("ConvertSidToStringSidW failed");
        }
        let _sid_guard = SidStringGuard(sid_str_ptr);

        let mut len = 0usize;
        unsafe {
            while *sid_str_ptr.add(len) != 0 {
                len += 1;
            }
            let slice = std::slice::from_raw_parts(sid_str_ptr, len);
            String::from_utf16(slice).context("SID string is not valid UTF-16")
        }
    }

    fn create_pipe_instance(pipe_name: &str, first_instance: bool, nonblocking: bool) -> Result<PipeHandle> {
        let wide_name = to_wide_null(pipe_name);
        // Protected DACL (`D:P`) granting Generic All solely to the current token user SID
        // so elevated and non-elevated processes of the same user interoperate safely.
        let sid = current_user_sid_string()?;
        let sddl = format!("D:P(A;;GA;;;{sid})");
        let wide_sddl = to_wide_null(&sddl);

        let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide_sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error())
                .context("failed to build owner-only Windows security descriptor");
        }
        let _sd_guard = SecurityDescriptorGuard(sd);

        let sa = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };

        let mut open_mode = PIPE_ACCESS_DUPLEX;
        if first_instance {
            open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
        }
        let wait_mode = if nonblocking { PIPE_NOWAIT } else { PIPE_WAIT };
        let pipe_mode = PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | wait_mode | PIPE_REJECT_REMOTE_CLIENTS;

        let handle = unsafe {
            CreateNamedPipeW(
                wide_name.as_ptr(),
                open_mode,
                pipe_mode,
                MAX_PIPE_INSTANCES,
                PIPE_BUFFER_BYTES,
                PIPE_BUFFER_BYTES,
                0,
                &sa,
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            let err = io::Error::last_os_error();
            if first_instance {
                bail!("daemon already running or pipe unavailable at {pipe_name}: {err}");
            }
            return Err(err).with_context(|| format!("failed to create named pipe {pipe_name}"));
        }
        Ok(PipeHandle(handle))
    }

    struct PipeServerState {
        pending: Option<PipeHandle>,
        nonblocking: bool,
    }

    pub(super) struct WindowsIpcServer {
        pipe_name: String,
        state: Mutex<PipeServerState>,
    }

    impl WindowsIpcServer {
        pub(super) fn bind(pipe_name: &str) -> Result<Self> {
            let first = create_pipe_instance(pipe_name, true, false)?;
            Ok(Self {
                pipe_name: pipe_name.to_string(),
                state: Mutex::new(PipeServerState {
                    pending: Some(first),
                    nonblocking: false,
                }),
            })
        }

        fn ensure_pending(&self) -> Result<()> {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| anyhow::anyhow!("pipe server mutex poisoned"))?;
            if guard.pending.is_none() {
                let handle = create_pipe_instance(&self.pipe_name, false, guard.nonblocking)?;
                guard.pending = Some(handle);
            }
            Ok(())
        }

        fn restore_or_replace_pending(
            &self,
            handle: PipeHandle,
            handle_nonblocking: bool,
        ) -> Result<()> {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| anyhow::anyhow!("pipe server mutex poisoned"))?;
            if guard.pending.is_some() {
                drop(handle);
                return Ok(());
            }
            if guard.nonblocking != handle_nonblocking {
                let mode =
                    PIPE_READMODE_BYTE | if guard.nonblocking { PIPE_NOWAIT } else { PIPE_WAIT };
                let ok = unsafe {
                    SetNamedPipeHandleState(handle.0, &mode, ptr::null(), ptr::null())
                };
                if ok == 0 {
                    drop(handle);
                    let fresh = create_pipe_instance(&self.pipe_name, false, guard.nonblocking)?;
                    guard.pending = Some(fresh);
                    return Ok(());
                }
            }
            guard.pending = Some(handle);
            Ok(())
        }

        pub(super) fn accept(&self) -> Result<IpcStream> {
            let (handle, nonblocking) = {
                let mut guard = self
                    .state
                    .lock()
                    .map_err(|_| anyhow::anyhow!("pipe server mutex poisoned"))?;
                let nonblocking = guard.nonblocking;
                let handle = match guard.pending.take() {
                    Some(h) => h,
                    None => create_pipe_instance(&self.pipe_name, false, nonblocking)?,
                };
                (handle, nonblocking)
            };

            let connected = unsafe { ConnectNamedPipe(handle.0, ptr::null_mut()) };
            if connected == 0 {
                let code = unsafe { GetLastError() };
                if nonblocking && code == ERROR_PIPE_LISTENING {
                    self.restore_or_replace_pending(handle, nonblocking)?;
                    return Err(io::Error::from(io::ErrorKind::WouldBlock).into());
                }
                if nonblocking && (code == ERROR_NO_DATA || code == ERROR_BROKEN_PIPE) {
                    let ensured = self.ensure_pending();
                    drop(handle);
                    ensured?;
                    return Err(io::Error::from(io::ErrorKind::WouldBlock).into());
                }
                if code != ERROR_PIPE_CONNECTED {
                    let _ = self.ensure_pending();
                    drop(handle);
                    return Err(io::Error::from_raw_os_error(code as i32))
                        .context("ConnectNamedPipe failed");
                }
            }

            // Ensure the connected client stream uses blocking I/O even if accept was non-blocking.
            if nonblocking {
                let mode = PIPE_READMODE_BYTE | PIPE_WAIT;
                let ok = unsafe {
                    SetNamedPipeHandleState(handle.0, &mode, ptr::null(), ptr::null())
                };
                if ok == 0 {
                    let err = io::Error::last_os_error();
                    let _ = self.ensure_pending();
                    drop(handle);
                    return Err(err).context("failed to restore PIPE_WAIT on accepted named pipe");
                }
            }

            // Replenish the standby listening instance before returning the connected stream
            // so the pipe instance count never drops to zero while `IpcServer` lives.
            self.ensure_pending()?;

            Ok(IpcStream {
                inner: WindowsIpcStream { handle },
            })
        }

        pub(super) fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| io::Error::other("pipe server mutex poisoned"))?;
            if let Some(handle) = guard.pending.as_ref() {
                let mode = PIPE_READMODE_BYTE | if nonblocking { PIPE_NOWAIT } else { PIPE_WAIT };
                let ok = unsafe {
                    SetNamedPipeHandleState(handle.0, &mode, ptr::null(), ptr::null())
                };
                if ok == 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            guard.nonblocking = nonblocking;
            Ok(())
        }
    }

    pub(super) struct WindowsIpcStream {
        handle: PipeHandle,
    }

    impl Read for WindowsIpcStream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            let max_len = buf.len().min(u32::MAX as usize) as u32;
            let mut bytes_read: u32 = 0;
            let ok = unsafe {
                ReadFile(
                    self.handle.0,
                    buf.as_mut_ptr(),
                    max_len,
                    &mut bytes_read,
                    ptr::null_mut(),
                )
            };
            if ok == 0 {
                let code = unsafe { GetLastError() };
                if code == ERROR_BROKEN_PIPE || code == ERROR_NO_DATA {
                    return Ok(0);
                }
                return Err(io::Error::from_raw_os_error(code as i32));
            }
            Ok(bytes_read as usize)
        }
    }

    impl Write for WindowsIpcStream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            let max_len = buf.len().min(u32::MAX as usize) as u32;
            let mut bytes_written: u32 = 0;
            let ok = unsafe {
                WriteFile(
                    self.handle.0,
                    buf.as_ptr(),
                    max_len,
                    &mut bytes_written,
                    ptr::null_mut(),
                )
            };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(bytes_written as usize)
        }

        fn flush(&mut self) -> io::Result<()> {
            // WriteFile writes directly to the kernel pipe buffer; calling FlushFileBuffers
            // on a named pipe blocks indefinitely until the remote drains all bytes,
            // deadlocking bidirectional callers.
            Ok(())
        }
    }

    pub(super) fn connect(pipe_name: &str, timeout: Duration) -> Result<IpcStream> {
        let wide_name = to_wide_null(pipe_name);
        let deadline = Instant::now() + timeout;

        loop {
            let handle = unsafe {
                CreateFileW(
                    wide_name.as_ptr(),
                    GENERIC_READ | GENERIC_WRITE,
                    0,
                    ptr::null(),
                    OPEN_EXISTING,
                    0,
                    ptr::null_mut(),
                )
            };
            if handle != INVALID_HANDLE_VALUE {
                return Ok(IpcStream {
                    inner: WindowsIpcStream {
                        handle: PipeHandle(handle),
                    },
                });
            }

            let code = unsafe { GetLastError() };
            if code != ERROR_PIPE_BUSY {
                return Err(io::Error::from_raw_os_error(code as i32))
                    .with_context(|| format!("failed to connect to named pipe {pipe_name}"));
            }

            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(io::Error::from(io::ErrorKind::TimedOut))
                    .with_context(|| format!("timed out waiting for named pipe {pipe_name}"));
            }

            let wait_ms = remaining.as_millis().clamp(1, (u32::MAX - 1) as u128) as u32;
            let waited = unsafe { WaitNamedPipeW(wide_name.as_ptr(), wait_ms) };
            if waited == 0 {
                return Err(io::Error::last_os_error())
                    .with_context(|| format!("WaitNamedPipeW failed for {pipe_name}"));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn read_frame_bounded_handles_eof_crlf_and_pipelined_frames() {
        let mut empty = Cursor::new(Vec::<u8>::new());
        assert_eq!(read_frame_bounded(&mut empty).unwrap(), None);

        let mut data = Cursor::new(b"{\"op\":\"ping\"}\r\n{\"op\":\"ack\"}\n".to_vec());
        assert_eq!(
            read_frame_bounded(&mut data).unwrap(),
            Some("{\"op\":\"ping\"}".to_string())
        );
        assert_eq!(
            read_frame_bounded(&mut data).unwrap(),
            Some("{\"op\":\"ack\"}".to_string())
        );
        assert_eq!(read_frame_bounded(&mut data).unwrap(), None);
    }

    #[test]
    fn read_frame_bounded_accepts_max_and_rejects_oversized_and_truncated() {
        let exact = format!("{}\n", "a".repeat(MAX_IPC_FRAME_BYTES));
        let mut exact_reader = Cursor::new(exact.into_bytes());
        let parsed = read_frame_bounded(&mut exact_reader).unwrap().unwrap();
        assert_eq!(parsed.len(), MAX_IPC_FRAME_BYTES);

        let oversized = format!("{}\n", "a".repeat(MAX_IPC_FRAME_BYTES + 1));
        let mut oversized_reader = Cursor::new(oversized.into_bytes());
        assert!(read_frame_bounded(&mut oversized_reader).is_err());

        let mut truncated = Cursor::new(b"{\"op\":\"ping\"".to_vec());
        assert!(read_frame_bounded(&mut truncated).is_err());
    }

    #[test]
    fn write_frame_rejects_embedded_newlines_and_oversized() {
        let mut out = Vec::new();
        assert!(write_frame(&mut out, "line1\nline2").is_err());
        assert!(write_frame(&mut out, "line1\rline2").is_err());
        assert!(out.is_empty());

        let huge = "x".repeat(MAX_IPC_FRAME_BYTES + 1);
        assert!(write_frame(&mut out, &huge).is_err());
        assert!(out.is_empty());

        write_frame(&mut out, r#"{"op":"ping"}"#).unwrap();
        assert_eq!(out, b"{\"op\":\"ping\"}\n");
    }

    #[cfg(unix)]
    #[test]
    fn unix_socket_roundtrip_permissions_and_cleanup() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let sock_dir = dir.path().join("ipc");
        let sock_path = sock_dir.join("aishield.sock");
        let endpoint = IpcEndpoint::UnixSocket(sock_path.clone());

        let server = IpcServer::bind(&endpoint).expect("bind unix ipc server");
        let dir_mode = std::fs::metadata(&sock_dir).unwrap().permissions().mode() & 0o777;
        let sock_mode = std::fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);
        assert_eq!(sock_mode, 0o600);

        let ep_client = endpoint.clone();
        let handle = std::thread::spawn(move || {
            let mut client = connect(&ep_client, Duration::from_secs(2)).expect("client connect");
            write_frame(&mut client, r#"{"op":"ping"}"#).expect("client write");
            read_frame_bounded(&mut client).expect("client read")
        });

        let mut conn = server.accept().expect("server accept");
        let req = read_frame_bounded(&mut conn).expect("server read");
        assert_eq!(req.as_deref(), Some(r#"{"op":"ping"}"#));
        write_frame(&mut conn, r#"{"op":"pong"}"#).expect("server write");

        let resp = handle.join().unwrap();
        assert_eq!(resp.as_deref(), Some(r#"{"op":"pong"}"#));

        drop(server);
        assert!(!sock_path.exists());
    }

    #[cfg(unix)]
    #[test]
    fn unix_second_bind_refuses_live_daemon_without_unlinking() {
        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("aishield.sock");
        let endpoint = IpcEndpoint::UnixSocket(sock_path.clone());

        let server = IpcServer::bind(&endpoint).expect("first bind");
        let second = IpcServer::bind(&endpoint);
        assert!(second.is_err());
        assert!(sock_path.exists(), "live socket must not be unlinked");

        // Verify the first server still accepts connections after failed second bind.
        let ep_client = endpoint.clone();
        let client_thread = std::thread::spawn(move || {
            let mut c = connect(&ep_client, Duration::from_secs(2)).unwrap();
            write_frame(&mut c, "still-alive").unwrap();
        });
        // The failed second bind probes the live socket and disconnects (EOF), so skip probe EOFs.
        let mut received = None;
        for _ in 0..4 {
            let mut accepted = server.accept().unwrap();
            if let Some(frame) = read_frame_bounded(&mut accepted).unwrap() {
                received = Some(frame);
                break;
            }
        }
        assert_eq!(received.as_deref(), Some("still-alive"));
        client_thread.join().unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn unix_bind_cleans_stale_socket_and_rejects_symlinks() {
        use std::os::unix::fs::symlink;
        use std::os::unix::net::UnixListener;

        let dir = tempfile::tempdir().unwrap();
        let stale_path = dir.path().join("stale.sock");
        let raw_listener = UnixListener::bind(&stale_path).unwrap();
        drop(raw_listener); // Leaves stale socket file on disk with no listener.
        assert!(stale_path.exists());

        let endpoint = IpcEndpoint::UnixSocket(stale_path.clone());
        let server = IpcServer::bind(&endpoint).expect("should clean stale socket and bind");
        drop(server);
        assert!(!stale_path.exists());

        // Symlink socket path must be rejected.
        let real_target = dir.path().join("real.sock");
        let link_sock = dir.path().join("link.sock");
        symlink(&real_target, &link_sock).unwrap();
        assert!(IpcServer::bind(&IpcEndpoint::UnixSocket(link_sock)).is_err());

        // Symlink parent directory must be rejected.
        let real_dir = dir.path().join("real_dir");
        std::fs::create_dir_all(&real_dir).unwrap();
        let link_dir = dir.path().join("link_dir");
        symlink(&real_dir, &link_dir).unwrap();
        assert!(IpcServer::bind(&IpcEndpoint::UnixSocket(link_dir.join("aishield.sock"))).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn unix_drop_does_not_unlink_replaced_socket() {
        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("aishield.sock");
        let endpoint = IpcEndpoint::UnixSocket(sock_path.clone());

        let old_server = IpcServer::bind(&endpoint).expect("bind old server");
        // Simulate external unlink and replacement by a new server at the same path.
        std::fs::remove_file(&sock_path).expect("remove old socket path");
        let new_server = IpcServer::bind(&endpoint).expect("bind replacement server");
        assert!(sock_path.exists());

        // Dropping the old server must NOT unlink the replacement server's socket.
        drop(old_server);
        assert!(
            sock_path.exists(),
            "dropping old server must preserve replacement socket at same path"
        );

        let ep_client = endpoint.clone();
        let client_thread = std::thread::spawn(move || {
            let mut c = connect(&ep_client, Duration::from_secs(2)).expect("connect replacement");
            write_frame(&mut c, "replacement-alive").expect("write frame");
        });
        let mut accepted = new_server.accept().expect("replacement accept");
        assert_eq!(
            read_frame_bounded(&mut accepted).unwrap().as_deref(),
            Some("replacement-alive")
        );
        client_thread.join().unwrap();

        drop(new_server);
        assert!(!sock_path.exists());
    }
}
