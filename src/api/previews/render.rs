//! A separate trusted service owns the renderer sandbox. Only one bounded
//! document crosses its private Unix socket, with EOF in each direction.
//! The controller never launches a browser or receives a container socket.
use super::*;
use base64::{Engine, engine::general_purpose::STANDARD};

const MAX_HTML: usize = 32 * 1024;
const MAX_PNG: usize = 256 * 1024;
const SOCKET: &str = "app-preview.sock";

#[cfg(unix)]
pub(super) fn ready(state: &Path) -> bool {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let Ok(root) = fs::symlink_metadata(state) else {
        return false;
    };
    root.is_dir()
        && root.mode() & 0o022 == 0
        && fs::symlink_metadata(state.join(SOCKET)).is_ok_and(|s| {
            s.file_type().is_socket() && s.uid() == root.uid() && s.mode() & 0o777 == 0o600
        })
}

fn decode(html: &str) -> Option<Vec<u8>> {
    if html.is_empty() || html.len() > 4 * MAX_HTML.div_ceil(3) {
        return None;
    }
    let bytes = STANDARD.decode(html).ok()?;
    (bytes.len() <= MAX_HTML
        && !bytes.contains(&0)
        && std::str::from_utf8(&bytes).is_ok()
        && STANDARD.encode(&bytes) == html)
        .then_some(bytes)
}

fn encode(bytes: &[u8]) -> Option<String> {
    // RGB8, 960x540, non-interlaced. The portal also checks each chunk,
    // rejects metadata and verifies CRCs before constructing a data URL.
    const HEAD: &[u8] = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR\0\0\x03\xc0\0\0\x02\x1c\x08\x02\0\0\0";
    const END: &[u8] = b"\0\0\0\0IEND\xaeB\x60\x82";
    ((58..=MAX_PNG).contains(&bytes.len()) && bytes.starts_with(HEAD) && bytes.ends_with(END))
        .then(|| STANDARD.encode(bytes))
}

#[cfg(unix)]
pub(super) fn snapshot(state: &Path, html: &str, until: Instant) -> Option<String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    if !ready(state) {
        return None;
    }
    let bytes = decode(html)?;
    let budget = until
        .checked_duration_since(Instant::now())?
        .min(Duration::from_secs(7));
    // The absolute budget covers connection setup and both directions,
    // including a full listen queue or a renderer trickling output.
    tokio::runtime::Handle::try_current().ok()?.block_on(async {
        timeout(budget, async {
            let mut peer = tokio::net::UnixStream::connect(state.join(SOCKET))
                .await
                .ok()?;
            peer.write_all(&bytes).await.ok()?;
            peer.shutdown().await.ok()?;
            let mut png = Vec::new();
            peer.take((MAX_PNG + 1) as u64)
                .read_to_end(&mut png)
                .await
                .ok()?;
            encode(&png)
        })
        .await
        .ok()?
    })
}

#[cfg(not(unix))]
pub(super) fn ready(_: &Path) -> bool {
    false
}
#[cfg(not(unix))]
pub(super) fn snapshot(_: &Path, _: &str, _: Instant) -> Option<String> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reject_non_documents_before_any_external_call() {
        assert_eq!(decode("T0s="), Some(b"OK".to_vec()));
        for invalid in ["", "T0s", "T0t=", "AA==", "/w==", "err!"] {
            assert_eq!(decode(invalid), None);
        }
        assert!(decode(&STANDARD.encode(vec![b'a'; MAX_HTML])).is_some());
        assert!(decode(&STANDARD.encode(vec![b'a'; MAX_HTML + 1])).is_none());
        assert!(encode(b"<!DOCTYPE html>").is_none());
    }
    #[cfg(unix)]
    #[test]
    fn renderer_requires_a_private_socket_without_links() {
        use std::os::unix::{
            fs::{PermissionsExt, symlink},
            net::UnixListener,
        };
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join(SOCKET);
        assert!(!ready(tmp.path()));
        let _listener = UnixListener::bind(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(ready(tmp.path()));
        fs::set_permissions(&path, fs::Permissions::from_mode(0o660)).unwrap();
        assert!(!ready(tmp.path()));
        fs::rename(&path, tmp.path().join("b")).unwrap();
        symlink("b", &path).unwrap();
        assert!(!ready(tmp.path()));
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stalled_renderer_times_out_and_the_next_read_is_independent() {
        use std::os::unix::fs::PermissionsExt;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join(SOCKET);
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let capture = |millis| {
            let state = tmp.path().to_owned();
            tokio::task::spawn_blocking(move || {
                snapshot(
                    &state,
                    "T0s=",
                    Instant::now() + Duration::from_millis(millis),
                )
            })
        };
        let first = capture(250);
        let mut peer = timeout(Duration::from_secs(1), listener.accept())
            .await
            .unwrap()
            .unwrap()
            .0;
        let mut doc = Vec::new();
        peer.read_to_end(&mut doc).await.unwrap();
        assert_eq!(doc, b"OK");
        assert!(
            timeout(Duration::from_secs(1), first)
                .await
                .unwrap()
                .unwrap()
                .is_none()
        );
        drop(peer);

        for size in [64, MAX_PNG, MAX_PNG + 1] {
            let next = capture(2000);
            let mut peer = timeout(Duration::from_secs(1), listener.accept())
                .await
                .unwrap()
                .unwrap()
                .0;
            doc.clear();
            peer.read_to_end(&mut doc).await.unwrap();
            assert_eq!(doc, b"OK");
            // Exercise the transport's byte cap. Portal tests cover PNG structure.
            let mut bytes =
                b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR\0\0\x03\xc0\0\0\x02\x1c\x08\x02\0\0\0".to_vec();
            bytes.resize(size - 12, 0);
            bytes.extend_from_slice(b"\0\0\0\0IEND\xaeB\x60\x82");
            peer.write_all(&bytes).await.unwrap();
            drop(peer);
            let result = next.await.unwrap();
            assert_eq!(result, (size <= MAX_PNG).then(|| STANDARD.encode(&bytes)));
        }
    }
}
