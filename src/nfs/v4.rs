//! NFSv4 through libnfs, behind a C shim compiled against the installed libnfs header, and
//! through a loopback relay that dials the server with the same network layer as NFSv3.

mod connector;
mod ops;
mod relay;
mod session;
mod status;
mod sys;
#[cfg(test)]
mod tests;
mod worker;

pub(crate) use connector::Nfs4Connector;

/// The libnfs build this binary was compiled against and what it supports.
pub(crate) fn describe() -> String {
    let caps = sys::caps();
    let mut features = vec!["v4.0"];
    for (bit, name) in [(sys::CAP_NFS4_1, "v4.1"), (sys::CAP_NFS4_2, "v4.2")] {
        if caps & bit != 0 {
            features.push(name);
        }
    }
    format!(
        "nfs3: native; nfs4: libnfs API v2 ({})",
        features.join(", ")
    )
}
