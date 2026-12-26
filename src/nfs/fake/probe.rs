use super::fault::{Call, FaultOp};
use super::model::{HostModel, MOUNT_PORT, Model, PORTMAP_PORT};
use super::ops::{pre, refused, unreachable_host};
use super::{ConnectRecord, FakeServer, OpRecord};
use crate::nfs::auth::AuthCreds;
use crate::nfs::connector::ServiceProbe;
use crate::nfs::error::{NfsError, NfsResult};
use crate::nfs::portmap::RpcRegistry;
use crate::nfs::types::{NfsExport, RawExport, RpcServices, escape_bytes};

pub(super) struct FakeProbe {
    server: FakeServer,
}

fn reach<'a>(m: &'a Model, host: &str, port: u16) -> NfsResult<&'a HostModel> {
    m.hosts
        .get(host)
        .filter(|h| !h.unreachable)
        .ok_or_else(|| unreachable_host(host, port, m.hosts.contains_key(host)))
}

impl FakeProbe {
    pub(super) const fn new(server: FakeServer) -> Self {
        Self { server }
    }

    fn record<T>(&self, op: FaultOp, host: &str, r: &NfsResult<T>) {
        self.server.lock().record(OpRecord {
            host: host.to_owned(),
            export: String::new(),
            op,
            path: Vec::new(),
            uid: AuthCreds::nobody().uid,
            error: r.as_ref().err().cloned(),
        });
    }

    async fn call<T>(
        &self,
        op: FaultOp,
        host: &str,
        f: impl FnOnce(&mut Model) -> NfsResult<T>,
    ) -> NfsResult<T> {
        let action = self.server.lock().begin(&Call {
            op,
            host,
            export: None,
            path: b"",
            uid: None,
        });
        let r = match pre(action, op).await {
            Ok(_) => f(&mut self.server.lock()),
            Err(e) => Err(e),
        };
        self.record(op, host, &r);
        r
    }

    /// Export-list calls are recorded with the connect records, with an empty export.
    fn note_list(m: &mut Model, host: &str) {
        m.connects.push(ConnectRecord {
            host: host.to_owned(),
            export: String::new(),
            version: None,
        });
    }
}

#[async_trait::async_trait]
impl ServiceProbe for FakeProbe {
    async fn port_open(&self, host: &str, port: u16) -> NfsResult<bool> {
        self.call(FaultOp::PortOpen, host, |m| {
            Ok(reach(m, host, port).is_ok_and(|h| h.port_open(port)))
        })
        .await
    }

    async fn rpc_services(&self, host: &str) -> NfsResult<RpcServices> {
        self.call(FaultOp::Portmap, host, |m| {
            reach(m, host, PORTMAP_PORT).map(HostModel::services)
        })
        .await
    }

    async fn rpc_registry(&self, host: &str) -> NfsResult<RpcRegistry> {
        self.call(FaultOp::Portmap, host, |m| {
            reach(m, host, PORTMAP_PORT).map(HostModel::registry)
        })
        .await
    }

    async fn list_exports(&self, host: &str) -> NfsResult<Vec<NfsExport>> {
        self.call(FaultOp::ExportList, host, |m| {
            Self::note_list(m, host);
            let h = reach(m, host, MOUNT_PORT)?;
            if h.services().mount_port.is_none() {
                return Err(NfsError::ProgramUnavailable {
                    prog: 100_005,
                    vers: 3,
                });
            }
            Ok(h.exports
                .iter()
                .filter(|e| !e.opts.unlisted)
                .map(|e| NfsExport {
                    path: escape_bytes(&e.key).into_owned(),
                    allowed_hosts: e
                        .opts
                        .allowed_hosts
                        .iter()
                        .map(|g| escape_bytes(g).into_owned())
                        .collect(),
                })
                .collect())
        })
        .await
    }

    async fn export_list(&self, host: &str, mount_port: u16) -> NfsResult<Vec<RawExport>> {
        self.call(FaultOp::ExportList, host, |m| {
            Self::note_list(m, host);
            let h = reach(m, host, mount_port)?;
            if h.services().mount_port != Some(mount_port) {
                return Err(refused(host, mount_port));
            }
            Ok(h.exports
                .iter()
                .filter(|e| !e.opts.unlisted)
                .map(|e| RawExport {
                    dir: e.key.clone(),
                    groups: e.opts.allowed_hosts.clone(),
                })
                .collect())
        })
        .await
    }
}
