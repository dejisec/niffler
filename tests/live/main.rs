//! Tests against the Docker NFS lab (`lab/run.sh`): only what a real server, a real network
//! peer or a root process can prove.

#[allow(dead_code, reason = "the lab test needs only the corpus root")]
#[path = "../detection_corpus/corpus.rs"]
mod detection_corpus;

mod client;
mod corpus;
mod discovery;
mod engine;
mod network;
mod nfs_v3;
#[cfg(feature = "nfs4")]
mod nfs_v4;
mod scan;
mod shell;
mod support;
