//! `lab/run.sh --valgrind` selects this module by name.

use std::time::Duration;

use niffler::nfs::NfsVersion::{V3, V4};
use niffler::nfs::{AuthCreds, NfsAttrs, NfsError};
use niffler::testkit::lab;

use crate::{client, support};

#[tokio::test]
#[ignore = "lab"]
async fn the_server_shows_exactly_the_seeded_tree() {
    client::seeded_tree(V4).await;
}

#[tokio::test]
#[ignore = "lab"]
async fn a_large_file_reads_back_exactly() {
    client::large_file(V4).await;
}

#[tokio::test]
#[ignore = "lab"]
async fn a_written_file_is_durable_until_another_session_removes_it() {
    client::written_file(V4).await;
}

#[tokio::test]
#[ignore = "lab"]
async fn attribute_changes_reach_only_the_object_named() {
    client::attribute_changes(V4).await;
}

#[tokio::test]
#[ignore = "lab"]
async fn the_server_answers_to_the_identity_of_each_call() {
    client::identity(V4).await;
}

/// Discovery relies on this to walk a named export over the version of the host's `/`.
#[tokio::test]
#[ignore = "lab"]
async fn an_export_root_has_the_same_attributes_over_both_versions() {
    for export in [lab::FIXTURES, lab::NESTED, lab::ENGINE, lab::HOME] {
        let mut roots = Vec::new();
        for version in [V3, V4] {
            let mut ops = support::mount(version, export, &AuthCreds::new(1000, 1000)).await;
            let root = ops.root_handle().clone();
            let attrs = ops.getattr(&root).await.unwrap();
            let page = ops.readdir_page(&root, None).await.unwrap();
            let owners = page.entries.iter().map(|e| (e.attrs.uid, e.attrs.gid));
            for (uid, gid) in owners {
                assert!(uid != u32::MAX && gid != u32::MAX, "{export} {version:?}");
            }
            roots.push(NfsAttrs {
                fsid: None,
                ..attrs
            });
        }
        assert!(roots[0].is_dir() && roots[0].fileid != 0, "{export}");
        assert_eq!(roots[0], roots[1], "{export}");
    }
}

/// The lab's leases last 10 s, and an idle session counts as usable for 15 s.
#[tokio::test]
#[ignore = "lab"]
async fn an_open_file_whose_lease_lapsed_is_read_right_or_ends_the_session() {
    let mut ops = support::mount(V4, lab::FIXTURES, &AuthCreds::root()).await;
    let root = ops.root_handle().clone();
    let (fh, _) = ops.lookup(&root, lab::BIG_BIN.as_bytes()).await.unwrap();
    ops.read(&fh, 0, 4096).await.unwrap();
    tokio::time::sleep(Duration::from_secs(13)).await;
    match ops.read(&fh, 4096, 4096).await {
        Ok(chunk) => assert_eq!(chunk.data, lab::big_bin_bytes()[4096..8192]),
        Err(e) => {
            assert!(matches!(e, NfsError::ConnectionLost(_)), "{e:?}");
            assert!(!ops.is_usable());
        }
    }
    ops.into_closer().await;
    let mut fresh = support::mount(V4, lab::FIXTURES, &AuthCreds::root()).await;
    assert_eq!(
        support::read_all(fresh.as_mut(), &[lab::FILE.as_bytes()]).await,
        lab::LAB_FILE_CONTENT
    );
}
