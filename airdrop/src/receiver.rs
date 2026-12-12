//! AirDrop's receiving endpoints, as sharingd (AirDrop/1.0, macOS 15) and iOS
//! actually send them:
//!
//! - `/Discover` and `/Ask` arrive chunked with no Content-Length, so their
//!   bodies go through the same bounded reader as an upload's. Each body is
//!   read from the connection exactly once, in place: Ask and Upload share one
//!   TLS connection, and a swapped-out reader once made the keep-alive loop see
//!   EOF.
//! - `/Upload` arrives as `application/x-dvzip` and is decoded while it streams.
//!   iOS 16 labels the same compressed archive `application/x-cpio`; that body
//!   is decoded alike.
//!
//! Anything else POSTed is answered 400, GET and HEAD a bare 200, and every
//! other method 501. One thread per connection, because sharingd opens several
//! at once and a stalled one must not hold `/Discover` behind it.
//!
//! The receiver decides nothing about the user: the [`Handler`] says who may
//! see us ([`Visibility`]), whom we know ([`ContactBook`]), and whether the
//! user accepts each transfer. Adapted from omdrop-plugin's `omdrop-receiver`
//! (MIT), which settled these behaviours against real iPhones and Macs.

use std::collections::HashMap;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use plist::{Dictionary, Value};
use rustls::{ServerConfig, ServerConnection, StreamOwned};

use crate::archive::{
    self, ArchiveError, ExtractLimits, ExtractProgress, IO_CHUNK_BYTES, MAX_ARCHIVE_MEMBERS,
    Partials, open_new, safe_name,
};
use crate::contacts::{self, ContactBook, Outcome, Visibility};
use crate::http::{
    self, BodyError, BodyReader, HeadError, MAX_METADATA_BYTES, Patience, READ_IDLE_TIMEOUT,
    ReadDeadline, Request,
};
use crate::{safeplist, tls};

/// Free space an upload must leave on the download disk.
pub const MIN_FREE_BYTES: u64 = 1 << 30;
pub const MAX_CONCURRENT_UPLOADS: usize = 2;
/// Connections served at once. sharingd opens a handful; this bounds threads,
/// not transfers. When it is reached, the connection that has waited longest
/// for its handshake or its next request is closed to make room, so slow or
/// silent connections can never lock real senders out.
pub const MAX_CONNECTIONS: usize = 64;
/// Connections one peer address may hold at once.
pub const MAX_CONNECTIONS_PER_PEER: usize = 8;
/// The whole TLS handshake, and each request head, must arrive within this: a
/// peer trickling one byte every 25 s would otherwise hold a connection for
/// days under the 30 s idle timeout alone.
pub const HEAD_DEADLINE: Duration = Duration::from_secs(30);
/// How long an accepted Ask waits for its Upload on the same connection. The
/// sender uploads straight after the Ask is answered, but a poor AWDL link can
/// delay that request past the idle limit; 60 s covers the roughly 45 s a Mac
/// sender has been seen waiting.
pub const UPLOAD_WAIT: Duration = Duration::from_secs(60);
/// The step an upload waits in at a chunk boundary before asking whether the
/// archive is already whole ([`Patience`]).
pub const UPLOAD_STEP: Duration = Duration::from_secs(3);
/// After an upload answered without its closing chunk: read what the sender
/// still has in flight until it closes or goes quiet this long...
pub const DRAIN_QUIET: Duration = Duration::from_secs(1);
/// ...and never for longer than this in all.
pub const DRAIN_LIMIT: Duration = Duration::from_secs(10);
/// How often an upload reports progress.
const PROGRESS_EVERY: Duration = Duration::from_millis(250);
/// `ReceiverMediaCapabilities`, in both the Discover and the Ask answer: the
/// version 3 codec and profile table a MacBook Pro sends, byte for byte. With
/// it an iPhone sends photos and videos in their original formats (HEIC,
/// HEVC); with the codec-free `{"Version": 1}` it converted them to JPEG and
/// H.264 first.
const MEDIA_CAPABILITIES: &[u8] = include_bytes!("media-capabilities.json");

/// Uploads in progress, removed if the receiver is stopped mid-upload.
pub static PARTIALS: Partials = Partials::new();

type Io = BufReader<StreamOwned<ServerConnection, Sock>>;

// ----------------------------------------------------------------- the handler

/// What a sender proposes.
#[derive(Clone, Debug)]
pub struct AskRequest {
    pub transfer_id: String,
    pub sender_name: String,
    pub sender_model: String,
    pub files: Vec<AskFile>,
    /// URLs of a `links` transfer: the Ask is the whole transfer.
    pub links: Vec<String>,
    /// The thumbnail the sender attached (JPEG), if any.
    pub icon: Option<Vec<u8>>,
    /// The sender's link-local address with its zone.
    pub peer: String,
    /// The Apple account the sender proved (its certificate chains to Apple
    /// and names the same account as its validation record), if it did.
    pub account: Option<String>,
    /// The proven account is in our contacts.
    pub known_contact: bool,
}

#[derive(Clone, Debug)]
pub struct AskFile {
    pub name: String,
    /// A UTI such as `public.jpeg`.
    pub kind: String,
    pub size: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Accept,
    /// Answered 406, which is how a Mac or iPhone says "Decline".
    Decline,
}

/// A finished transfer.
#[derive(Clone, Debug)]
pub struct Stored {
    pub transfer_id: String,
    pub dir: PathBuf,
    /// The names the files were stored under (never an existing file's).
    pub names: Vec<String>,
    /// For a `links` transfer, the stored `.url` shortcuts and their URLs.
    pub links: Vec<(String, String)>,
    pub bytes: u64,
}

/// What the receiver asks of whoever uses it.
pub trait Handler: Send + Sync + 'static {
    /// Re-read on every request, so changing it takes effect at once.
    fn visibility(&self) -> Visibility {
        Visibility::Everyone
    }

    /// Whom we accept from in Contacts Only mode; re-read on every request.
    fn contacts(&self) -> ContactBook {
        ContactBook::new()
    }

    /// Our validation record, offered to Contacts Only senders.
    fn record(&self) -> Option<Vec<u8>> {
        None
    }

    /// The name and model senders see.
    fn name(&self) -> (String, String);

    /// Accept or decline. Blocks the sender's `/Ask` until it returns, which is
    /// what a Mac does while its user decides.
    fn ask(&self, _request: &AskRequest) -> Decision {
        Decision::Accept
    }

    /// Bytes received so far of an accepted transfer. `total` is the size the
    /// sender announced, or 0.
    fn progress(&self, _transfer_id: &str, _received: u64, _total: u64) {}

    fn stored(&self, _stored: &Stored) {}

    /// An accepted transfer did not complete.
    fn failed(&self, _transfer_id: &str, _reason: &str) {}
}

// ------------------------------------------------------------------ settings

/// Connection limits; tests shrink them.
#[derive(Clone, Copy, Debug)]
pub struct ConnLimits {
    pub max_connections: usize,
    pub max_per_peer: usize,
    pub head_deadline: Duration,
    /// How long a read waits for any byte before the request is given up.
    pub idle_timeout: Duration,
    pub upload_wait: Duration,
    pub upload_step: Duration,
    pub drain_quiet: Duration,
    pub drain_limit: Duration,
}

impl Default for ConnLimits {
    fn default() -> Self {
        ConnLimits {
            max_connections: MAX_CONNECTIONS,
            max_per_peer: MAX_CONNECTIONS_PER_PEER,
            head_deadline: HEAD_DEADLINE,
            idle_timeout: READ_IDLE_TIMEOUT,
            upload_wait: UPLOAD_WAIT,
            upload_step: UPLOAD_STEP,
            drain_quiet: DRAIN_QUIET,
            drain_limit: DRAIN_LIMIT,
        }
    }
}

/// Everything a request needs, fixed at start.
pub struct Settings {
    /// Where received files go.
    pub dest: PathBuf,
    /// An upload may use at most this share of the free space.
    pub max_receive_percent: u64,
    pub min_free_bytes: u64,
    pub limits: ConnLimits,
    /// Serve only the connections that arrive on this interface. A listener on
    /// the wildcard address is reachable from every network the machine is on;
    /// AirDrop peers only ever come over the AWDL link.
    pub interface: Option<String>,
}

impl Settings {
    pub fn new(dest: impl Into<PathBuf>) -> Settings {
        Settings {
            dest: dest.into(),
            max_receive_percent: 90,
            min_free_bytes: MIN_FREE_BYTES,
            limits: ConnLimits::default(),
            interface: None,
        }
    }
}

/// Whether `peer` reached us over `iface`. Only a link-local peer says which
/// interface it is on, and AWDL carries nothing else; an IPv4 peer, a routable
/// one or a link-local one on another link is somewhere else.
fn arrived_on(peer: &SocketAddr, iface: &str) -> bool {
    match peer {
        SocketAddr::V6(peer) => {
            peer.ip().is_unicast_link_local()
                && crate::net::scope_id(iface).is_ok_and(|scope| scope == peer.scope_id())
        }
        SocketAddr::V4(_) => false,
    }
}

// ---------------------------------------------------------------- the socket

/// A connection's socket. Each read waits at most the idle timeout for data,
/// or the override while one is set, and while a deadline is set (the TLS
/// handshake, a request head) no longer than what is left of it.
pub struct Sock {
    inner: TcpStream,
    idle: Duration,
    /// Replaces `idle` while non-zero, in milliseconds. Shared, so a reader
    /// that holds the connection (an upload's [`Patience`]) can set it.
    wait: Arc<AtomicU64>,
    deadline: Option<Instant>,
    timeout: Option<Duration>,
}

impl Sock {
    fn new(inner: TcpStream, idle: Duration) -> Self {
        Sock {
            inner,
            idle,
            wait: Arc::new(AtomicU64::new(0)),
            deadline: None,
            timeout: None,
        }
    }

    fn set_wait(&self, wait: Option<Duration>) {
        set_wait(&self.wait, wait);
    }
}

fn set_wait(cell: &AtomicU64, wait: Option<Duration>) {
    let ms = wait.map_or(0, |d| {
        u64::try_from(d.as_millis()).unwrap_or(u64::MAX).max(1)
    });
    cell.store(ms, Ordering::Relaxed);
}

impl Read for Sock {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let base = match self.wait.load(Ordering::Relaxed) {
            0 => self.idle,
            ms => Duration::from_millis(ms),
        };
        let wait = match self.deadline {
            None => base,
            Some(deadline) => {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return Err(io::Error::new(io::ErrorKind::TimedOut, "timed out"));
                }
                left.clamp(Duration::from_millis(1), base)
            }
        };
        if self.timeout != Some(wait) {
            self.inner.set_read_timeout(Some(wait))?;
            self.timeout = Some(wait);
        }
        self.inner.read(buf)
    }
}

impl Write for Sock {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.inner.write(data)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// An open connection, as the accept loop sees it.
struct Live {
    sock: TcpStream,
    ip: IpAddr,
    /// Since when it has been waiting for its handshake or next request head;
    /// `None` while a request is being served.
    waiting_since: Option<Instant>,
}

/// The peer's address with its zone, as `fe80::1%awdl0`.
fn host(addr: &SocketAddr) -> String {
    match addr {
        SocketAddr::V6(v6) if v6.scope_id() != 0 => {
            let mut name = [0 as libc::c_char; libc::IF_NAMESIZE];
            // SAFETY: `name` has IF_NAMESIZE bytes, as if_indextoname requires.
            let ok = !unsafe { libc::if_indextoname(v6.scope_id(), name.as_mut_ptr()) }.is_null();
            let zone = if ok {
                // SAFETY: if_indextoname succeeded and NUL-terminated `name`.
                unsafe { std::ffi::CStr::from_ptr(name.as_ptr()) }
                    .to_string_lossy()
                    .into_owned()
            } else {
                v6.scope_id().to_string()
            };
            format!("{}%{zone}", v6.ip())
        }
        SocketAddr::V6(v6) => v6.ip().to_string(),
        SocketAddr::V4(v4) => v4.ip().to_string(),
    }
}

fn set_reset_on_close(sock: &TcpStream) {
    use std::os::fd::AsRawFd;
    let linger = libc::linger {
        l_onoff: 1,
        l_linger: 0,
    };
    // SAFETY: a valid socket fd and a correctly sized linger struct.
    unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_LINGER,
            (&linger as *const libc::linger).cast(),
            std::mem::size_of::<libc::linger>() as libc::socklen_t,
        );
    }
}

struct Slot<'a>(&'a AtomicUsize);

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Take one of `max` upload slots, or `None` when all are taken.
fn try_slot(counter: &AtomicUsize, max: usize) -> Option<Slot<'_>> {
    let mut n = counter.load(Ordering::SeqCst);
    while n < max {
        match counter.compare_exchange_weak(n, n + 1, Ordering::SeqCst, Ordering::SeqCst) {
            Ok(_) => return Some(Slot(counter)),
            Err(now) => n = now,
        }
    }
    None
}

// -------------------------------------------------------------- upload budget

/// One upload's byte budget: a share of the download disk's current free
/// space, never eating into the reserve.
#[derive(Debug, PartialEq, Eq)]
pub struct ReceiveBudget {
    pub free_bytes: u64,
    pub byte_limit: u64,
    pub percent: u64,
}

impl ReceiveBudget {
    pub fn compute(free_bytes: u64, percent: u64, min_free: u64) -> Result<Self, String> {
        let percent_bytes = (u128::from(free_bytes) * u128::from(percent) / 100) as u64;
        let byte_limit = percent_bytes.min(free_bytes.saturating_sub(min_free));
        if byte_limit == 0 {
            return Err(format!(
                "not enough free space while preserving {min_free} bytes"
            ));
        }
        Ok(ReceiveBudget {
            free_bytes,
            byte_limit,
            percent,
        })
    }

    #[allow(clippy::useless_conversion, reason = "u32 fields on 32-bit targets")]
    pub fn of(dest: &Path, percent: u64, min_free: u64) -> io::Result<Result<Self, String>> {
        use std::os::unix::ffi::OsStrExt;
        let path = std::ffi::CString::new(dest.as_os_str().as_bytes())
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
        let mut st = std::mem::MaybeUninit::<libc::statvfs>::uninit();
        // SAFETY: a valid C string and a valid out-pointer.
        if unsafe { libc::statvfs(path.as_ptr(), st.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: statvfs returned 0, so it filled `st`.
        let st = unsafe { st.assume_init() };
        let free = u64::from(st.f_bavail).saturating_mul(u64::from(st.f_frsize));
        Ok(Self::compute(free, percent, min_free))
    }
}

/// The URL a `links` Ask carries, stored in `dest` as an inert `.url`
/// shortcut; returns the stored name. INI form (`[InternetShortcut]`) because
/// it is plain text, needs no execute bit, and is what browsers and file
/// managers already open; a `.desktop` `Type=Link` invites the
/// executable-desktop-entry class of problem for no gain. The URL is written
/// as a value, never interpreted, and nothing here launches anything.
pub fn store_link(url: &str, dest: &Path) -> io::Result<String> {
    let rest = url.split_once("://").map(|(_, r)| r).unwrap_or(url);
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (netloc, tail) = rest.split_at(authority_end);
    let path = tail.split(['?', '#']).next().unwrap_or_default();
    let segment = path
        .trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or_default();
    let stem: Vec<&str> = [netloc, segment]
        .into_iter()
        .filter(|p| !p.is_empty())
        .collect();
    let mut base = safe_name(&stem.join("-"), "link");
    // Room for ".url" in a 255-byte name.
    while base.len() > archive::MAX_FILE_NAME_BYTES - 4 {
        base.pop();
    }
    let (name, mut file) = open_new(dest, &format!("{base}.url"))?;
    file.write_all(format!("[InternetShortcut]\nURL={url}\n").as_bytes())?;
    Ok(name)
}

/// The TransferID as it appears in logs and file names: ASCII letters,
/// digits, `-`, `_` and `.` only, at most 64 of them (a real one is a UUID),
/// else `upload`.
pub fn transfer_label(header: &str) -> String {
    let label: String = header
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .take(64)
        .collect();
    let label = label.trim_start_matches('.');
    if label.is_empty() {
        "upload".into()
    } else {
        label.to_string()
    }
}

/// The names in a `TransferType` (a dictionary's keys, or an array's strings).
fn transfer_types(ask: &Dictionary) -> Vec<String> {
    match ask.get("TransferType") {
        Some(Value::Dictionary(d)) => d.keys().cloned().collect(),
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(Value::as_string)
            .map(str::to_string)
            .collect(),
        _ => Vec::new(),
    }
}

fn binary_plist(dict: Dictionary) -> Vec<u8> {
    let mut out = Vec::new();
    // Writing a dictionary of strings and data into a Vec cannot fail.
    let _ = Value::Dictionary(dict).to_writer_binary(&mut out);
    out
}

// ------------------------------------------------------------------ the server

enum Flow {
    Keep,
    Close,
}

/// Per-connection state.
struct Conn<'a> {
    server: &'a Receiver,
    id: u64,
    host: String,
    /// The Apple account proven by an Ask, kept for its Upload: Ask and Upload
    /// share one TLS session, so an Upload that never passed an accepted Ask
    /// has nothing vouching for it.
    asked: Option<Asked>,
    /// Set when an accepted Ask expects an Upload on this connection, and
    /// cleared when the next request's first byte arrives.
    awaiting_upload: bool,
}

struct Asked {
    transfer_id: String,
    total: u64,
}

pub struct Receiver {
    settings: Settings,
    tls: Arc<ServerConfig>,
    handler: Arc<dyn Handler>,
    live: Mutex<HashMap<u64, Live>>,
    next_id: AtomicU64,
    uploads: AtomicUsize,
    stopping: AtomicBool,
}

impl Receiver {
    pub fn new(settings: Settings, tls: Arc<ServerConfig>, handler: Arc<dyn Handler>) -> Self {
        Receiver {
            settings,
            tls,
            handler,
            live: Mutex::new(HashMap::new()),
            next_id: AtomicU64::new(0),
            uploads: AtomicUsize::new(0),
            stopping: AtomicBool::new(false),
        }
    }

    /// Make [`Receiver::serve`] return, reset the live sessions and remove
    /// unfinished uploads. Safe to call from any thread, more than once.
    pub fn stop(&self) {
        self.stopping.store(true, Ordering::SeqCst);
        self.reset_sessions();
        PARTIALS.remove_all();
    }

    /// Accept until [`Receiver::stop`], one thread per connection.
    pub fn serve(self: Arc<Self>, listener: TcpListener) {
        // Polled, so stopping needs no wake-up connection.
        if let Err(e) = listener.set_nonblocking(true) {
            log::error!("cannot poll the listener: {e}");
            return;
        }
        loop {
            if self.stopping.load(Ordering::SeqCst) {
                return;
            }
            let (sock, peer) = match listener.accept() {
                Ok(pair) => pair,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(50));
                    continue;
                }
                Err(e) => {
                    // EMFILE and friends: back off rather than spin.
                    log::warn!("accept failed: {e}");
                    std::thread::sleep(Duration::from_millis(100));
                    continue;
                }
            };
            if let Some(iface) = &self.settings.interface
                && !arrived_on(&peer, iface)
            {
                // Dropped before the handshake: nothing is read from it.
                log::info!("connection from outside {iface} refused");
                continue;
            }
            // Linux does not pass the listener's O_NONBLOCK on; others may.
            let _ = sock.set_nonblocking(false);
            log::info!("connection from [{}]:{}", host(&peer), peer.port());
            let Some(id) = self.admit(&sock, peer) else {
                continue;
            };
            let server = Arc::clone(&self);
            let spawned = std::thread::Builder::new()
                .name("airdrop-connection".into())
                .spawn(move || server.connection(id, sock, peer));
            if let Err(e) = spawned {
                self.forget(id);
                log::error!("could not start a connection thread: {e}");
            }
        }
    }

    /// Register a new connection, or refuse it: past the per-peer cap it is
    /// refused; past the total cap the connection that has waited longest for
    /// a handshake or request head is closed to make room, and only when every
    /// connection is mid-request is the new one refused.
    fn admit(&self, sock: &TcpStream, peer: SocketAddr) -> Option<u64> {
        let limits = self.settings.limits;
        let shown = format!("[{}]:{}", host(&peer), peer.port());
        let clone = match sock.try_clone() {
            Ok(c) => c,
            Err(e) => {
                log::warn!("closing {shown}: {e}");
                return None;
            }
        };
        let Ok(mut live) = self.live.lock() else {
            return None;
        };
        let from_peer = live.values().filter(|l| l.ip == peer.ip()).count();
        if from_peer >= limits.max_per_peer {
            log::warn!(
                "{from_peer} connections already open from {}; closing {shown}",
                host(&peer)
            );
            return None;
        }
        if live.len() >= limits.max_connections {
            let oldest = live
                .iter()
                .filter_map(|(id, l)| l.waiting_since.map(|since| (since, *id)))
                .min();
            let Some((_, victim)) = oldest else {
                log::warn!(
                    "{} connections already open, all mid-request; closing {shown}",
                    live.len()
                );
                return None;
            };
            if let Some(old) = live.remove(&victim) {
                log::warn!(
                    "{} connections already open; closing the longest-waiting one, from {}, \
                     to make room for {shown}",
                    limits.max_connections,
                    old.ip
                );
                let _ = old.sock.shutdown(Shutdown::Both);
            }
        }
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        live.insert(
            id,
            Live {
                sock: clone,
                ip: peer.ip(),
                waiting_since: Some(Instant::now()),
            },
        );
        Some(id)
    }

    fn forget(&self, id: u64) {
        if let Ok(mut live) = self.live.lock() {
            live.remove(&id);
        }
    }

    fn set_waiting(&self, id: u64, waiting: bool) {
        if let Ok(mut live) = self.live.lock()
            && let Some(entry) = live.get_mut(&id)
        {
            entry.waiting_since = waiting.then(Instant::now);
        }
    }

    /// A sender keeps its TLS session open after a transfer, and when this
    /// process stops the kernel closes that session with a FIN. An iPhone that
    /// has already left the AWDL link never acknowledges it, so the socket sat
    /// in FIN_WAIT_1 holding port 8771 for minutes and the next start could not
    /// bind. A reset costs nothing here: the transfer is over, and the peer is
    /// gone or about to be told. The sockets close with the process; this makes
    /// that close a reset.
    pub fn reset_sessions(&self) {
        if let Ok(mut live) = self.live.lock() {
            for (_, entry) in live.drain() {
                set_reset_on_close(&entry.sock);
            }
        }
    }

    fn connection(&self, id: u64, sock: TcpStream, peer: SocketAddr) {
        // Forgotten on the way out even if the session panics: a panic must
        // end its own connection, not hold its slot against the caps forever.
        struct Forget<'a>(&'a Receiver, u64);
        impl Drop for Forget<'_> {
            fn drop(&mut self) {
                self.0.forget(self.1);
            }
        }
        let _forget = Forget(self, id);
        let host = host(&peer);
        let idle = self.settings.limits.idle_timeout;
        let _ = sock.set_write_timeout(Some(idle));
        self.session(id, Sock::new(sock, idle), peer, &host);
    }

    fn session(&self, id: u64, mut sock: Sock, peer: SocketAddr, host: &str) {
        let head_deadline = self.settings.limits.head_deadline;
        let mut tls = match ServerConnection::new(Arc::clone(&self.tls)) {
            Ok(t) => t,
            Err(e) => {
                log::error!("TLS session setup failed: {e}");
                return;
            }
        };
        // The handshake runs here, on this connection's own thread: done in
        // accept(), one sender that dropped off the link mid-handshake stopped
        // every later connection from being accepted.
        sock.deadline = Some(Instant::now() + head_deadline);
        while tls.is_handshaking() {
            match tls.complete_io(&mut sock) {
                Ok((0, 0)) => {
                    log::info!(
                        "TLS handshake with [{host}]:{} failed: connection closed",
                        peer.port()
                    );
                    return;
                }
                Ok(_) => {}
                Err(e) => {
                    log::info!("TLS handshake with [{host}]:{} failed: {e}", peer.port());
                    return;
                }
            }
        }
        // What the handshake settled on, for interoperability evidence: the
        // protocol, the cipher suite, and whether the sender presented a
        // client certificate at all. Never the certificate itself.
        log::info!(
            "TLS with [{host}]:{}: {}, {}, client certificate: {}",
            peer.port(),
            tls.protocol_version()
                .map_or_else(|| "unknown version".to_string(), |v| format!("{v:?}")),
            tls.negotiated_cipher_suite().map_or_else(
                || "unknown suite".to_string(),
                |s| format!("{:?}", s.suite())
            ),
            match tls.peer_certificates().map_or(0, |c| c.len()) {
                0 => "none".to_string(),
                n => format!("{n}-certificate chain"),
            }
        );
        let mut io: Io = BufReader::with_capacity(IO_CHUNK_BYTES, StreamOwned::new(tls, sock));
        let mut conn = Conn {
            server: self,
            id,
            host: host.to_string(),
            asked: None,
            awaiting_upload: false,
        };
        loop {
            // Evictable until it holds an upload slot: a /Discover or /Ask
            // body is small, and its sender can simply ask again.
            self.set_waiting(id, true);
            if conn.awaiting_upload {
                // The Upload wait covers only the gap before the next request
                // starts; a head or body that stalls gets the ordinary limits.
                // fill_buf blocks for that byte and consumes nothing.
                let wait = self.settings.limits.upload_wait;
                io.get_mut().sock.set_wait(Some(wait));
                let first = io.fill_buf().map(|b| b.is_empty());
                io.get_mut().sock.set_wait(None);
                conn.awaiting_upload = false;
                match first {
                    Ok(false) => {}
                    Ok(true) => break,
                    Err(e) => {
                        if http::is_timeout(&e) {
                            log::warn!(
                                "no Upload within {} s of an accepted Ask; closing the connection",
                                wait.as_secs()
                            );
                            self.fail_asked(&mut conn, "the sender never uploaded");
                        }
                        break;
                    }
                }
            }
            io.get_mut().sock.deadline = Some(Instant::now() + head_deadline);
            let head = http::read_request(&mut io);
            io.get_mut().sock.deadline = None;
            let req = match head {
                Ok(req) => req,
                Err(HeadError::Closed) => break,
                Err(HeadError::Io(e)) => {
                    // sharingd closes the keep-alive session with a RST once a
                    // transfer is done: the normal end of a session, not a fault.
                    if http::is_timeout(&e) {
                        log::info!("{host} request timed out");
                    }
                    break;
                }
                Err(HeadError::Bad {
                    status,
                    message,
                    request_line,
                }) => {
                    let _ = conn.send_error(&mut io, &request_line, status, &message);
                    break;
                }
            };
            match conn.handle(&mut io, &req) {
                Ok(Flow::Keep) => {}
                Ok(Flow::Close) | Err(_) => break,
            }
        }
        let stream = io.get_mut();
        stream.conn.send_close_notify();
        let _ = stream.flush();
        let _ = stream.sock.inner.shutdown(Shutdown::Write);
    }

    /// An accepted Ask whose upload never completed.
    fn fail_asked(&self, conn: &mut Conn<'_>, why: &str) {
        if let Some(asked) = conn.asked.take() {
            self.handler.failed(&asked.transfer_id, why);
        }
    }
}

fn has_body(req: &Request) -> bool {
    req.headers.get("Transfer-Encoding").is_some()
        || req
            .headers
            .get("Content-Length")
            .is_some_and(|v| v.trim() != "0")
}

impl Conn<'_> {
    fn settings(&self) -> &Settings {
        &self.server.settings
    }

    fn handler(&self) -> &dyn Handler {
        &*self.server.handler
    }

    fn respond(
        &self,
        io: &mut Io,
        req: &Request,
        status: u16,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> io::Result<()> {
        log::info!("{} \"{}\" {status}", self.host, req.request_line);
        http::write_response(io.get_mut(), status, headers, body)
    }

    fn answer(&self, io: &mut Io, req: &Request, body: &[u8]) -> io::Result<Flow> {
        let length = body.len().to_string();
        self.respond(io, req, 200, &[("Content-Length", &length)], body)?;
        Ok(if req.keep_alive() {
            Flow::Keep
        } else {
            Flow::Close
        })
    }

    fn status_only(&self, io: &mut Io, req: &Request, status: u16) -> io::Result<Flow> {
        self.respond(io, req, status, &[("Content-Length", "0")], b"")?;
        Ok(if req.keep_alive() {
            Flow::Keep
        } else {
            Flow::Close
        })
    }

    fn reject(&self, io: &mut Io, req: &Request, status: u16, reason: &str) -> io::Result<Flow> {
        log::warn!("{} rejected: {reason}", req.path);
        self.respond(
            io,
            req,
            status,
            &[("Content-Length", "0"), ("Connection", "close")],
            b"",
        )?;
        Ok(Flow::Close)
    }

    /// Read what the sender still has in flight before closing, after an
    /// upload answered without its closing chunk. A Mac's sharingd sends that
    /// chunk only once it has the answer; closing with it unread, or still on
    /// the way, makes the kernel send a TCP RST, and a Mac that sees the reset
    /// reports the stored transfer as failed. An iPhone instead keeps the
    /// connection open and waits for us to close. So read until the sender
    /// closes or goes quiet for `drain_quiet`, never longer than `drain_limit`
    /// in all. What is read is discarded, never parsed or stored.
    fn drain_before_close(&self, io: &mut Io) {
        let limits = self.settings().limits;
        if io.get_mut().flush().is_err() {
            return;
        }
        let end = Instant::now() + limits.drain_limit;
        let mut buf = vec![0u8; IO_CHUNK_BYTES];
        loop {
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            io.get_mut()
                .sock
                .set_wait(Some(limits.drain_quiet.min(left)));
            match io.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
        io.get_mut().sock.set_wait(None);
    }

    fn send_error(
        &self,
        io: &mut Io,
        request_line: &str,
        status: u16,
        message: &str,
    ) -> io::Result<()> {
        log::info!("{} code {status}, message {message}", self.host);
        log::info!("{} \"{request_line}\" {status}", self.host);
        http::write_response(
            io.get_mut(),
            status,
            &[("Connection", "close"), ("Content-Length", "0")],
            b"",
        )
    }

    fn handle(&mut self, io: &mut Io, req: &Request) -> io::Result<Flow> {
        // Acknowledge `Expect: 100-continue` up front, except for an upload,
        // whose framing and disk-relative limit are validated first.
        let expect = req
            .headers
            .get("Expect")
            .is_some_and(|v| v.eq_ignore_ascii_case("100-continue"));
        if expect && req.minor >= 1 && req.path != "/Upload" {
            http::write_response(io.get_mut(), 100, &[], b"")?;
        }
        let flow = match req.method.as_str() {
            "POST" => self.post(io, req)?,
            "GET" => self.answer(io, req, b"\n")?,
            "HEAD" => {
                self.respond(io, req, 200, &[("Content-type", "text/html")], b"")?;
                if req.keep_alive() {
                    Flow::Keep
                } else {
                    Flow::Close
                }
            }
            other => {
                self.send_error(
                    io,
                    &req.request_line,
                    501,
                    &format!("Unsupported method ({other:?})"),
                )?;
                Flow::Close
            }
        };
        // A GET or HEAD body is never read; whatever follows it is not a
        // request, so the connection ends here.
        if req.method != "POST" && has_body(req) {
            return Ok(Flow::Close);
        }
        Ok(flow)
    }

    fn post(&mut self, io: &mut Io, req: &Request) -> io::Result<Flow> {
        if req.path == "/Upload" {
            return self.upload(io, req);
        }
        if req.path != "/Discover" && req.path != "/Ask" {
            // The body is not read, so nothing after it can be a request.
            let close = has_body(req);
            let headers: &[(&str, &str)] = if close {
                &[("Content-Length", "0"), ("Connection", "close")]
            } else {
                &[("Content-Length", "0")]
            };
            self.respond(io, req, 400, headers, b"")?;
            return Ok(if close || !req.keep_alive() {
                Flow::Close
            } else {
                Flow::Keep
            });
        }
        let body = match http::read_small_body(io, &req.headers, MAX_METADATA_BYTES) {
            Ok(body) => body,
            Err(BodyError::Timeout(_)) => {
                return self.reject(io, req, 408, "request body read timed out");
            }
            Err(BodyError::ConnectionLost(m)) => {
                log::info!("{} peer disconnected: {m}", req.path);
                return Ok(Flow::Close);
            }
            Err(e) => return self.reject(io, req, e.status(), &e.to_string()),
        };
        if req.path == "/Discover" {
            self.discover(io, req, &body)
        } else {
            self.ask(io, req, &body)
        }
    }

    fn answer_dictionary(&self) -> Dictionary {
        let (name, model) = self.handler().name();
        let mut answer = Dictionary::new();
        answer.insert("ReceiverComputerName".into(), Value::String(name));
        answer.insert(
            "ReceiverMediaCapabilities".into(),
            Value::Data(MEDIA_CAPABILITIES.to_vec()),
        );
        answer.insert("ReceiverModelName".into(), Value::String(model));
        answer.insert("IsAirDropable".into(), Value::Boolean(true));
        answer
    }

    /// Contacts Only should mean a stranger does not see this machine at all,
    /// as Apple's mode does: an unknown Mac that got a full answer tiled us in
    /// its share sheet and was turned away at /Ask (measured, 403 in 23 ms), so
    /// presence leaked.
    ///
    /// This hides us from an HONEST stranger and nothing more: /Discover carries
    /// SenderRecordData but no client certificate, so a replay of a contact's
    /// record is still answered. Acceptable for who sees a tile, NEVER for who
    /// may send, which is why the /Ask gate does the full certificate-bound
    /// check. Silence (401) rather than 403: a refusal would tell the stranger
    /// the machine is there. A sender that shows no record Apple signed gets the
    /// same silence: it could not pass the /Ask gate either.
    fn discover(&mut self, io: &mut Io, req: &Request, body: &[u8]) -> io::Result<Flow> {
        if self.handler().visibility() == Visibility::Contacts {
            let record = safeplist::parse_dict(body).and_then(|d| {
                d.get("SenderRecordData")
                    .and_then(Value::as_data)
                    .map(<[u8]>::to_vec)
            });
            let outcome = contacts::decide_discovery(
                record.as_deref(),
                &self.handler().contacts(),
                SystemTime::now(),
            );
            if outcome != Outcome::Accept {
                log::info!("discovery withheld (contacts only): {}", outcome.why());
                return self.status_only(io, req, 401);
            }
        }
        let mut answer = self.answer_dictionary();
        // The Apple ID validation record is what lets a Contacts Only sender
        // recognise us.
        if let Some(record) = self.handler().record() {
            answer.insert("ReceiverRecordData".into(), Value::Data(record));
        }
        let resp = binary_plist(answer);
        self.answer(io, req, &resp)
    }

    /// 2026-09-12, iPhone on iOS 26, two link transfers: /Discover 200, /Ask
    /// 200 for a 108-byte `x-com.webloc`, then NO /Upload while the phone said
    /// "Sent". The Ask had been answered with the two name keys only; a Mac's
    /// Discover answer also carries ReceiverMediaCapabilities, which is how a
    /// sender learns what the receiver takes. So the Ask is answered with the
    /// same keys.
    fn ask(&mut self, io: &mut Io, req: &Request, body: &[u8]) -> io::Result<Flow> {
        let ask = match safeplist::parse(body) {
            Ok(Value::Dictionary(d)) => d,
            Ok(_) => Dictionary::new(),
            Err(e) => {
                log::error!("ask: undecodable {}-byte body: {e}", body.len());
                Dictionary::new()
            }
        };
        let empty = Vec::new();
        let files = ask.get("Files").and_then(Value::as_array).unwrap_or(&empty);
        let items = ask.get("Items").and_then(Value::as_array).unwrap_or(&empty);
        let types = transfer_types(&ask);
        if items.len() > MAX_ARCHIVE_MEMBERS || files.len() > MAX_ARCHIVE_MEMBERS {
            return self.reject(
                io,
                req,
                413,
                &format!("Ask exceeds {MAX_ARCHIVE_MEMBERS}-item limit"),
            );
        }
        let text = |dict: &Dictionary, key: &str| {
            dict.get(key)
                .and_then(Value::as_string)
                .unwrap_or("")
                .to_owned()
        };
        let is_links = types.iter().any(|t| t == "links");
        let request = AskRequest {
            transfer_id: ask
                .get("TransferID")
                .and_then(|v| match v {
                    Value::Dictionary(d) => {
                        d.get("id").and_then(Value::as_string).map(str::to_owned)
                    }
                    Value::String(s) => Some(s.clone()),
                    _ => None,
                })
                .map(|id| transfer_label(&id))
                .unwrap_or_else(|| "upload".into()),
            sender_name: text(&ask, "SenderComputerName"),
            sender_model: text(&ask, "SenderModelName"),
            files: files
                .iter()
                .filter_map(Value::as_dictionary)
                .map(|f| AskFile {
                    name: safe_name(&text(f, "FileName"), "file"),
                    kind: text(f, "FileType"),
                    size: f
                        .get("FileSize")
                        .and_then(|v| {
                            v.as_unsigned_integer()
                                .or(v.as_signed_integer().map(|n| n.max(0) as u64))
                        })
                        .unwrap_or(0),
                })
                .collect(),
            links: if is_links {
                items
                    .iter()
                    .filter_map(Value::as_string)
                    .map(str::to_owned)
                    .collect()
            } else {
                Vec::new()
            },
            icon: ask
                .get("FileIcon")
                .and_then(Value::as_data)
                .map(<[u8]>::to_vec),
            peer: self.host.clone(),
            account: None,
            known_contact: false,
        };
        log::info!(
            "ask from {:?} ({:?}): type {}, {} item(s)",
            request.sender_name,
            request.sender_model,
            if types.is_empty() {
                "?".into()
            } else {
                types.join(",")
            },
            request.files.len().max(request.links.len()),
        );
        // Who sent it, as far as Apple vouches for them. In Everyone mode the
        // handler still learns it, so a notification can say "Alice" rather
        // than a bare computer name.
        let mut request = request;
        {
            let chain = tls::peer_chain(&io.get_ref().conn);
            let chain: Vec<Vec<u8>> = chain.iter().map(|c| c.as_ref().to_vec()).collect();
            let record = ask.get("SenderRecordData").and_then(Value::as_data);
            let book = self.handler().contacts();
            let outcome = contacts::decide(record, &chain, &book, SystemTime::now());
            let proven = !matches!(
                outcome,
                Outcome::NoRecord | Outcome::BadRecord | Outcome::NoCertificate | Outcome::Unbound
            );
            if proven && let Some(leaf) = chain.first() {
                let rest: Vec<&[u8]> = chain[1..].iter().map(Vec::as_slice).collect();
                request.account = crate::apple::certificate_account(leaf, &rest);
            }
            request.known_contact = outcome == Outcome::Accept;
            // Contacts Only is enforced here, for two reasons measured
            // 2026-09-18: a sender presents its Apple-issued certificate on
            // /Ask and never on /Discover, and /Ask is when a transfer is
            // actually proposed, so a refusal costs the sender a clear error,
            // not a disappearance.
            if self.handler().visibility() == Visibility::Contacts {
                if outcome != Outcome::Accept {
                    // No identifier is logged: the record's hashes are
                    // reversible to a phone number by brute force.
                    log::warn!("ask REFUSED (contacts only): {}", outcome.why());
                    return self.status_only(io, req, 403);
                }
                log::info!("ask accepted: {}", outcome.why());
            }
        }

        // The user decides; the sender's /Ask waits, as a Mac's does.
        if self.handler().ask(&request) == Decision::Decline {
            log::info!("ask declined by the user");
            return self.status_only(io, req, 406);
        }

        // A `links` transfer is Ask-only: with SUPPORTS_URL advertised, iOS puts
        // the URL in Items and sends no /Upload, so accepting the Ask IS the
        // transfer. Store it, or the link is lost. NEVER open it: in Everyone
        // mode any device in range could make this machine visit an arbitrary
        // URL. A file the user clicks is all we offer.
        if is_links {
            let mut stored = Vec::new();
            for url in &request.links {
                if !(url.starts_with("http://") || url.starts_with("https://")) {
                    log::warn!("ask: ignoring non-http item");
                    continue;
                }
                // A line break would end the shortcut's URL= line early and
                // start another: such a URL is malformed (a real one is
                // percent-encoded), not a link.
                if url.chars().any(|c| c.is_control() || c.is_whitespace()) {
                    log::warn!("ask: ignoring item with control characters or spaces");
                    continue;
                }
                match store_link(url, &self.settings().dest) {
                    Ok(name) => stored.push((name, url.clone())),
                    // Answering 200 would tell the sender a lost link arrived.
                    Err(e) => return self.reject(io, req, 507, &format!("storage failed: {e}")),
                }
            }
            self.handler().stored(&Stored {
                transfer_id: request.transfer_id.clone(),
                dir: self.settings().dest.clone(),
                names: stored.iter().map(|(n, _)| n.clone()).collect(),
                links: stored,
                bytes: 0,
            });
        }
        let resp = binary_plist(self.answer_dictionary());
        let flow = self.answer(io, req, &resp)?;
        // Every kind but a links Ask is followed by an Upload on this connection.
        if !is_links {
            self.awaiting_upload = true;
            self.asked = Some(Asked {
                total: request.files.iter().map(|f| f.size).sum(),
                transfer_id: request.transfer_id,
            });
        }
        Ok(flow)
    }

    fn upload(&mut self, io: &mut Io, req: &Request) -> io::Result<Flow> {
        // The Upload itself carries nothing to judge and nothing to show the user:
        // it rides on the connection whose Ask was accepted, in every mode. Taken
        // on its own it would skip the contacts check, and the user's answer.
        if self.asked.is_none() {
            return self.reject(io, req, 403, "upload has no accepted Ask");
        }
        let ctype = req.headers.get("Content-Type").unwrap_or_default();
        let ctype = ctype
            .split(';')
            .next()
            .unwrap_or_default()
            .trim()
            .to_lowercase();
        if ctype != "application/x-dvzip" && ctype != "application/x-cpio" {
            return self.reject(io, req, 415, &format!("unsupported Content-Type {ctype:?}"));
        }
        let Some(slot) = try_slot(&self.server.uploads, MAX_CONCURRENT_UPLOADS) else {
            return self.reject(io, req, 503, "too many uploads in progress");
        };
        self.server.set_waiting(self.id, false);
        let asked = self.asked.take();
        let s = self.settings();
        let header_label = transfer_label(req.headers.get("TransferID").unwrap_or_default());
        let tid = asked
            .as_ref()
            .map_or(header_label, |a| a.transfer_id.clone());
        let announced = req
            .headers
            .get("TotalBytes")
            .and_then(|v| v.trim().parse::<u64>().ok())
            .or_else(|| asked.as_ref().map(|a| a.total))
            .unwrap_or(0);
        let budget = match ReceiveBudget::of(&s.dest, s.max_receive_percent, s.min_free_bytes) {
            Ok(Ok(b)) => b,
            Ok(Err(e)) => return self.fail(io, req, &tid, 413, &e),
            Err(e) => return self.fail(io, req, &tid, 507, &format!("storage failed: {e}")),
        };
        let plan = match http::body_plan(&req.headers, budget.byte_limit) {
            Ok(plan) => plan,
            Err(e) => return self.fail(io, req, &tid, e.status(), &e.to_string()),
        };
        log::info!(
            "upload {tid}: {}% of {} free bytes allows {} bytes",
            budget.percent,
            budget.free_bytes,
            budget.byte_limit
        );
        if req
            .headers
            .get("Expect")
            .is_some_and(|v| v.eq_ignore_ascii_case("100-continue"))
        {
            http::write_response(io.get_mut(), 100, &[], b"")?;
        }
        let mut deadline = ReadDeadline::new();
        let limits = ExtractLimits {
            byte_limit: budget.byte_limit,
            max_members: MAX_ARCHIVE_MEMBERS,
            min_free_bytes: s.min_free_bytes,
        };
        let progress = ExtractProgress::new();
        let step = s.limits.upload_step;
        let wait_cell = Arc::clone(&io.get_mut().sock.wait);
        let set_upload_wait = |w: Option<Duration>| set_wait(&wait_cell, w);
        let archive_whole = || progress.whole();
        let handler = &*self.server.handler;
        let body =
            BodyReader::new(io, plan, budget.byte_limit, &mut deadline).with_patience(Patience {
                step,
                limit: s.limits.idle_timeout,
                set_wait: &set_upload_wait,
                is_complete: &archive_whole,
            });
        let mut body = Reporting {
            inner: body,
            handler,
            transfer_id: &tid,
            total: announced,
            seen: 0,
            last: Instant::now(),
        };
        handler.progress(&tid, 0, announced);
        let result = archive::extract(&mut body, &s.dest, &limits, &PARTIALS, &progress);
        // The Python receiver read the whole body before decoding it, so the
        // sender always got to read its answer. A stream decoded as it arrives
        // fails early; read the rest (still bounded) so the answer is not lost
        // to a reset.
        if matches!(
            result,
            Err(ArchiveError::Limit(_) | ArchiveError::Invalid(_))
        ) {
            let _ = io::copy(&mut body, &mut io::sink());
        }
        let wire = body.inner.total();
        let failure = match result {
            Ok(done) => {
                if done.unterminated {
                    log::warn!(
                        "upload {tid}: no closing chunk after {} s, but the archive is complete; storing it",
                        step.as_secs()
                    );
                }
                log::info!(
                    "upload {tid}: {wire} bytes on the wire, decoded to {} bytes, {} file(s)",
                    done.decoded_bytes,
                    done.names.len()
                );
                self.server.handler.stored(&Stored {
                    transfer_id: tid.clone(),
                    dir: self.settings().dest.clone(),
                    names: done.names.clone(),
                    links: Vec::new(),
                    bytes: done.decoded_bytes,
                });
                // A finished transfer ends its connection: an iPhone stays on
                // "Sending" while the connection is open, so keeping it alive
                // held the sender's UI for the 30 s idle limit. A sender
                // wanting another request opens a new one.
                let close = [("Content-Length", "0"), ("Connection", "close")];
                if !done.unterminated {
                    self.respond(io, req, 200, &close, b"")?;
                    return Ok(Flow::Close);
                }
                // The closing chunk never came, so this connection's framing is
                // unknown: answer, then drain what is still in flight before
                // closing. The upload slot is not held through the drain.
                drop(slot);
                self.respond(io, req, 200, &close, b"")?;
                self.drain_before_close(io);
                return Ok(Flow::Close);
            }
            Err(e) => e,
        };
        match failure {
            ArchiveError::Limit(m) => self.fail(io, req, &tid, 413, &m),
            ArchiveError::Invalid(m) => self.fail(
                io,
                req,
                &tid,
                422,
                &format!("upload is not a valid bounded DVZip archive: {m}"),
            ),
            ArchiveError::Io(e) => match BodyError::classify(e) {
                Ok(BodyError::Timeout(stall)) => {
                    let report = deadline.stall_report(stall, plan.expected());
                    let phase = if progress.whole() {
                        "after the archive's end: every file arrived, the request never ended"
                    } else if progress.trailer_seen() {
                        "after the archive's trailer, inside its compressed stream"
                    } else {
                        "inside the archive: file data still missing"
                    };
                    self.fail(
                        io,
                        req,
                        &tid,
                        408,
                        &format!("upload {tid}: {report}; stalled {phase}"),
                    )
                }
                // The sender left mid-upload: no answer can reach it, and it is
                // not a storage failure. The partial files and the upload slot
                // were released when extract and the slot guard returned.
                Ok(BodyError::ConnectionLost(m)) => {
                    log::info!("upload {tid}: peer disconnected: {m}");
                    self.server.handler.failed(&tid, "the sender disconnected");
                    Ok(Flow::Close)
                }
                Ok(e) => self.fail(io, req, &tid, e.status(), &e.to_string()),
                Err(e) => self.fail(io, req, &tid, 507, &format!("storage failed: {e}")),
            },
        }
    }

    /// Refuse an accepted transfer, and say so to the handler.
    fn fail(
        &self,
        io: &mut Io,
        req: &Request,
        tid: &str,
        status: u16,
        reason: &str,
    ) -> io::Result<Flow> {
        self.handler().failed(tid, reason);
        self.reject(io, req, status, reason)
    }
}

/// Counts the upload's bytes as they pass, and tells the handler now and then.
struct Reporting<'h, R> {
    inner: R,
    handler: &'h dyn Handler,
    transfer_id: &'h str,
    total: u64,
    seen: u64,
    last: Instant,
}

impl<R: Read> Read for Reporting<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.seen += n as u64;
        if self.last.elapsed() >= PROGRESS_EVERY {
            self.last = Instant::now();
            self.handler
                .progress(self.transfer_id, self.seen, self.total);
        }
        Ok(n)
    }
}

#[cfg(test)]
mod tests;
