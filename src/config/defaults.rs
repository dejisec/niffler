//! Every user-tunable default. A leaf module: any module may use it.

use std::net::{IpAddr, Ipv4Addr};

pub const DB_FILE: &str = "niffler.db";
pub const LINGER: bool = true;

pub const UID: u32 = 65534;
pub const GID: u32 = 65534;
pub const UID_CYCLE: bool = true;
pub const MAX_UID_ATTEMPTS: usize = 5;

pub const CONNECT_TIMEOUT_SECS: u64 = 10;
pub const RPC_TIMEOUT_SECS: u64 = 30;
pub const DIR_TIMEOUT_SECS: u64 = 300;
pub const MAX_DIR_ENTRIES: usize = 1_000_000;
pub const MAX_REPLY_BYTES: u32 = 4 * 1024 * 1024;
pub const CLIENT_NAME: &str = "localhost";
pub const MAX_CONNECTIONS_PER_HOST: usize = 8;

pub const DISCOVERY_TASKS: usize = 30;
pub const DISCOVERY_TIMEOUT_SECS: u64 = 5;
pub const PROBE_CONCURRENCY: usize = 128;
pub const PROBE_TIMEOUT_MS: u64 = 3000;
pub const CHECK_SUBTREE_ESCAPE: bool = false;
pub const ROOT_SQUASH_PROBE: bool = true;
pub const MAX_TARGETS: u64 = 1 << 20;
pub const UNCHECKED_PROXY_NAMES: bool = false;

pub const WALKER_TASKS: usize = 20;
pub const MAX_DEPTH: usize = 50;
pub const PARALLEL_DIRS: usize = 8;
pub const WALK_RETRIES: usize = 2;
pub const WALK_RETRY_DELAY_MS: u64 = 500;
pub const MAX_DIRS_PER_EXPORT: u64 = 1_000_000;
pub const MAX_FILES_PER_EXPORT: u64 = 10_000_000;
pub const MAX_QUEUED_DIRS: usize = 100_000;
pub const MAX_EXPORT_SECS: u64 = 86_400;

pub const SCANNER_TASKS: usize = 50;
pub const MAX_SCAN_SIZE: u64 = 1_048_576;
pub const READ_CHUNK_SIZE: u32 = 1_048_576;
pub const TASK_TIMEOUT_SECS: u64 = 300;
pub const SCAN_RETRIES: usize = 2;
pub const SCAN_RETRY_DELAY_MS: u64 = 200;

pub const HEALTH_MIN_SAMPLES: u32 = 10;
pub const COOLDOWN_SECS: u64 = 60;
pub const MAX_DOWN_SECS: u64 = 1800;

pub const SHELL_HISTORY: bool = true;
pub const HISTORY_FILE: &str = ".niffler_history";
pub const OP_TIMEOUT_SECS: u64 = 120;
pub const CAT_MAX_BYTES: u64 = 1 << 20;
pub const SHELL_AUTO_CYCLE: bool = false;
pub const COMPLETE_REMOTE: bool = true;
pub const COMPLETION_TIMEOUT_MS: u64 = 1500;

pub const SERVE_PORT: u16 = 8080;
pub const SERVE_BIND: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
