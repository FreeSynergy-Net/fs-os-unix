//! The listen side of the Unix link (Linux and Android): one owner per name, a stale socket cleared only when nobody answers, the
//! socket mode set before the first connection, and the socket gone when the listener is dropped. Folders are made below the crate folder
//! (never `/tmp`: the rules refuse it).
//!
//! Pattern: Table of rows - one row per promise of `LinkPart::listen`; each row names (`kills:`) the step whose removal fails it.

#![cfg(any(target_os = "linux", target_os = "android"))]

use std::io::Write as _;
use std::os::unix::fs::{FileTypeExt as _, PermissionsExt as _};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

use fs_core_os::{FolderOwner, ListenPlace, Listener, PrivateFolder, Refusal};
use fs_core_value::{CheckedName as _, ProviderName};
use fs_os_unix_peer::this_node;

fn bench() -> tempfile::TempDir {
    let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).expect("bench folder");
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).expect("chmod");
    dir
}

fn folder(dir: &Path) -> PrivateFolder {
    this_node()
        .private_folder()
        .open_private(dir, &FolderOwner::ThisUser)
        .expect("a private folder (0700, ours)")
}

fn name(text: &str) -> ProviderName {
    ProviderName::parse(text).expect("a provider name")
}

fn listen(folder: &PrivateFolder, text: &str) -> Result<Listener, Refusal> {
    let name = name(text);
    this_node().link().listen(&ListenPlace::new(folder, &name))
}

fn code<T>(answer: Result<T, Refusal>) -> &'static str {
    answer.err().map_or("answered", |r| r.code())
}

fn socket(dir: &Path, text: &str) -> PathBuf {
    dir.join(text)
}

#[test]
fn a_second_listen_on_one_name_is_busy_and_the_first_keeps_working() {
    // kills: no lock at all, or a lock that does not exclude (two starts both win)
    let dir = bench();
    let folder = folder(dir.path());
    let first = listen(&folder, "svc.one").expect("the first listens");
    assert_eq!(code(listen(&folder, "svc.one")), "busy");
    let client = UnixStream::connect(socket(dir.path(), "svc.one")).expect("connect");
    let link = first
        .accept(Duration::from_secs(2))
        .expect("accept")
        .expect("a link");
    drop((client, link));
}

#[test]
fn a_socket_nobody_answers_on_is_cleared_and_a_live_one_never() {
    // kills: removal without the connect check, any connect error treated as stale
    let dir = bench();
    let folder = folder(dir.path());
    let old = UnixListener::bind(socket(dir.path(), "svc.old")).expect("bind");
    drop(old); // the file stays: nobody answers on it
    assert!(
        std::fs::symlink_metadata(socket(dir.path(), "svc.old"))
            .expect("left")
            .file_type()
            .is_socket()
    );
    let listener = listen(&folder, "svc.old").expect("a stale socket is cleared");
    drop(listener);
    // a live listener without our lock: busy, and its socket is untouched
    let live = UnixListener::bind(socket(dir.path(), "svc.live")).expect("bind live");
    assert_eq!(code(listen(&folder, "svc.live")), "busy");
    assert!(std::fs::symlink_metadata(socket(dir.path(), "svc.live")).is_ok());
    drop(live);
}

#[test]
fn a_stale_socket_is_left_alone_while_another_process_holds_the_lock() {
    // kills: the stale check before the lock (it would remove the socket of a name somebody else is about to bind)
    let dir = bench();
    let folder = folder(dir.path());
    drop(UnixListener::bind(socket(dir.path(), "svc.race")).expect("bind")); // a socket nobody answers on
    // the other process: a second open file description holds the lock, as a second start would
    let other = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(socket(dir.path(), "svc.race.lock"))
        .expect("lock file");
    other.lock().expect("the other holds the lock");
    assert_eq!(code(listen(&folder, "svc.race")), "busy");
    assert!(
        std::fs::symlink_metadata(socket(dir.path(), "svc.race"))
            .expect("still there")
            .file_type()
            .is_socket(),
        "the stale socket is untouched"
    );
    drop(other);
}

#[test]
fn something_that_is_no_socket_at_the_name_is_wrong_kind_and_untouched() {
    // kills: removal of any file at the name, a missing kind check
    let dir = bench();
    let folder = folder(dir.path());
    std::fs::write(socket(dir.path(), "svc.file"), b"mine").expect("write");
    assert_eq!(code(listen(&folder, "svc.file")), "wrong-kind");
    assert_eq!(
        std::fs::read(socket(dir.path(), "svc.file")).expect("read"),
        b"mine"
    );
}

#[test]
fn the_socket_is_the_owners_alone_before_the_first_connection() {
    // kills: the mode left as the umask made it (or set after listen)
    let dir = bench();
    let folder = folder(dir.path());
    let _listener = listen(&folder, "svc.mode").expect("listens");
    let mode = std::fs::metadata(socket(dir.path(), "svc.mode"))
        .expect("stat")
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600, "{mode:o}");
}

#[test]
fn dropping_the_listener_removes_the_socket_and_gives_the_name_back() {
    // kills: no removal in drop, removal after the lock is gone
    let dir = bench();
    let folder = folder(dir.path());
    let first = listen(&folder, "svc.drop").expect("listens");
    drop(first);
    assert!(std::fs::symlink_metadata(socket(dir.path(), "svc.drop")).is_err());
    let again = listen(&folder, "svc.drop").expect("the name is free again");
    drop(again);
}

#[test]
fn a_wait_without_a_connection_ends_empty_and_a_stopped_listener_leaves_nothing() {
    // kills: a wait that never ends (a host could never stop), a drop that leaves the socket
    let dir = bench();
    let folder = folder(dir.path());
    let listener = listen(&folder, "svc.wait").expect("listens");
    let began = std::time::Instant::now();
    assert!(
        listener
            .accept(Duration::from_millis(50))
            .expect("accept")
            .is_none()
    );
    assert!(began.elapsed() < Duration::from_secs(5));
    let mut client = UnixStream::connect(socket(dir.path(), "svc.wait")).expect("connect");
    client.write_all(b"x").expect("write");
    assert!(
        listener
            .accept(Duration::from_secs(2))
            .expect("accept")
            .is_some()
    );
    drop(listener); // the host's stop: it drops from the thread that waited
    assert!(std::fs::symlink_metadata(socket(dir.path(), "svc.wait")).is_err());
}

#[test]
fn an_address_over_the_system_limit_is_refused_with_a_closed_word() {
    // kills: no up-front length check (the system would cut the name), a socket left behind by a failed start
    let dir = bench();
    let folder = folder(dir.path());
    let long = format!("a{}", "b".repeat(110));
    assert_eq!(code(listen(&folder, &long)), "too-large");
    assert!(
        std::fs::read_dir(dir.path())
            .expect("list")
            .next()
            .is_none(),
        "nothing was left behind"
    );
}

#[test]
fn a_name_that_could_be_the_lock_file_of_another_name_is_refused() {
    // kills: a name ending in `.lock` taken as a socket name (it would collide with the lock file of the name before it)
    let dir = bench();
    let folder = folder(dir.path());
    assert_eq!(code(listen(&folder, "svc.one.lock")), "not-a-name");
    assert!(
        std::fs::read_dir(dir.path())
            .expect("list")
            .next()
            .is_none()
    );
}

#[test]
fn an_accepted_link_carries_the_peer_facts_of_the_client() {
    // kills: a link whose end is not the accepted stream (the peer facts would be those of the listener or of nobody)
    let dir = bench();
    let folder = folder(dir.path());
    let listener = listen(&folder, "svc.peer").expect("listens");
    let _client = UnixStream::connect(socket(dir.path(), "svc.peer")).expect("connect");
    let link = listener
        .accept(Duration::from_secs(2))
        .expect("accept")
        .expect("a link");
    let node = this_node();
    let facts = node.peer().peer_of(link.end()).expect("the peer facts");
    assert_eq!(facts.pid, std::process::id());
    assert_eq!(
        facts.user,
        fs_core_os::UserId::from_unix_uid(rustix::process::geteuid().as_raw())
    );
}

fn connect(folder: &PrivateFolder, text: &str) -> Result<fs_core_os::Link, Refusal> {
    let name = name(text);
    this_node().link().connect(&ListenPlace::new(folder, &name))
}

#[test]
fn a_connect_reaches_the_listener_of_this_user_and_carries_bytes_both_ways() {
    // kills: a connect that is not the other side of listen, a link that does not carry bytes
    use std::io::Read as _;
    let dir = bench();
    let folder = folder(dir.path());
    let listener = listen(&folder, "svc.conn").expect("listens");
    let mut client = connect(&folder, "svc.conn").expect("connects");
    let mut server = listener
        .accept(Duration::from_secs(2))
        .expect("accept")
        .expect("a link");
    client.write_all(b"ping").expect("write");
    let mut got = [0_u8; 4];
    server.read_exact(&mut got).expect("read");
    assert_eq!(&got, b"ping");
}

#[test]
fn nobody_at_the_name_and_something_that_is_no_socket_are_refused_with_their_own_word() {
    // kills: one word for every failure, a connect that follows a file at the name
    let dir = bench();
    let folder = folder(dir.path());
    assert_eq!(code(connect(&folder, "svc.none")), "gone");
    std::fs::write(socket(dir.path(), "svc.file2"), b"mine").expect("write");
    assert_eq!(code(connect(&folder, "svc.file2")), "wrong-kind");
    // a socket nobody listens on any more: gone
    drop(UnixListener::bind(socket(dir.path(), "svc.stale")).expect("bind"));
    assert_eq!(code(connect(&folder, "svc.stale")), "gone");
}

#[test]
fn an_entry_replaced_by_a_link_to_a_live_socket_is_refused_and_the_target_never_reached() {
    // kills: a connect that follows a link at the name (the swap A1 15112 names); an entry owned by another user is refused the same way
    // before the connect (NotTrusted), which needs a second user id and so has no unprivileged test here.
    let dir = bench();
    let folder = folder(dir.path());
    let target = dir.path().join("elsewhere.sock");
    let live = UnixListener::bind(&target).expect("bind");
    live.set_nonblocking(true).expect("nonblocking");
    std::os::unix::fs::symlink(&target, socket(dir.path(), "svc.link")).expect("link");
    assert_eq!(code(connect(&folder, "svc.link")), "wrong-kind");
    assert!(live.accept().is_err(), "nothing connected to the target");
}

#[test]
fn a_connected_link_names_this_user_as_the_owner_of_the_other_end() {
    // kills: a connect that skips the owner check (the facts of the other end are this user's, read before any byte)
    let dir = bench();
    let folder = folder(dir.path());
    let _listener = listen(&folder, "svc.owner").expect("listens");
    let link = connect(&folder, "svc.owner").expect("connects");
    let node = this_node();
    let facts = node.peer().peer_of(link.end()).expect("the peer facts");
    assert_eq!(
        facts.user,
        fs_core_os::UserId::from_unix_uid(rustix::process::geteuid().as_raw())
    );
}
