use niffler::nfs::NfsVersion::V3;

use crate::client;

#[tokio::test]
#[ignore = "lab"]
async fn the_server_shows_exactly_the_seeded_tree() {
    client::seeded_tree(V3).await;
}

#[tokio::test]
#[ignore = "lab"]
async fn a_large_file_reads_back_exactly() {
    client::large_file(V3).await;
}

#[tokio::test]
#[ignore = "lab"]
async fn a_written_file_is_durable_until_another_session_removes_it() {
    client::written_file(V3).await;
}

#[tokio::test]
#[ignore = "lab"]
async fn attribute_changes_reach_only_the_object_named() {
    client::attribute_changes(V3).await;
}

#[tokio::test]
#[ignore = "lab"]
async fn the_server_answers_to_the_identity_of_each_call() {
    client::identity(V3).await;
}
