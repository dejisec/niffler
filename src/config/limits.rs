//! Inclusive bounds for every numeric setting, shared by the CLI parsers and
//! `NifflerConfig::validate`. Upper bounds stay far below `Semaphore::MAX_PERMITS`
//! and keep `max_connections_per_host * 2` from overflowing.

use std::ops::RangeInclusive;

pub const CONNECT_TIMEOUT_SECS: RangeInclusive<u64> = 1..=600;
pub const RPC_TIMEOUT_SECS: RangeInclusive<u64> = 1..=3600;
pub const DIR_TIMEOUT_SECS: RangeInclusive<u64> = 1..=86_400;
pub const MAX_DIR_ENTRIES: RangeInclusive<u64> = 1..=100_000_000;
pub const MAX_REPLY_BYTES: RangeInclusive<u64> = 65_536..=67_108_864;
pub const MAX_CONNECTIONS_PER_HOST: RangeInclusive<u64> = 1..=256;
pub const MAX_UID_ATTEMPTS: RangeInclusive<u64> = 1..=1000;
pub const DISCOVERY_TASKS: RangeInclusive<u64> = 1..=1024;
pub const DISCOVERY_TIMEOUT_SECS: RangeInclusive<u64> = 1..=300;
pub const MAX_TARGETS: RangeInclusive<u64> = 1..=1 << 32;
pub const PROBE_CONCURRENCY: RangeInclusive<u64> = 1..=4096;
pub const PROBE_TIMEOUT_MS: RangeInclusive<u64> = 100..=60_000;
pub const WALKER_TASKS: RangeInclusive<u64> = 1..=1024;
pub const MAX_DEPTH: RangeInclusive<u64> = 1..=10_000;
pub const PARALLEL_DIRS: RangeInclusive<u64> = 1..=256;
pub const MAX_DIRS_PER_EXPORT: RangeInclusive<u64> = 1..=100_000_000;
pub const MAX_FILES_PER_EXPORT: RangeInclusive<u64> = 1..=1_000_000_000;
pub const MAX_QUEUED_DIRS: RangeInclusive<u64> = 1_000..=10_000_000;
pub const MAX_EXPORT_SECS: RangeInclusive<u64> = 60..=2_592_000;
pub const RETRIES: RangeInclusive<u64> = 0..=10;
pub const RETRY_DELAY_MS: RangeInclusive<u64> = 0..=60_000;
pub const SCANNER_TASKS: RangeInclusive<u64> = 1..=4096;
pub const MAX_SCAN_SIZE: RangeInclusive<u64> = 1..=268_435_456;
pub const READ_CHUNK_SIZE: RangeInclusive<u64> = 4096..=16_777_216;
pub const TASK_TIMEOUT_SECS: RangeInclusive<u64> = 1..=86_400;
pub const HEALTH_MIN_SAMPLES: RangeInclusive<u64> = 1..=100_000;
pub const COOLDOWN_SECS: RangeInclusive<u64> = 1..=86_400;
pub const MAX_DOWN_SECS: RangeInclusive<u64> = 60..=604_800;
pub const OP_TIMEOUT_SECS: RangeInclusive<u64> = 1..=86_400;
pub const CAT_MAX_BYTES: RangeInclusive<u64> = 0..=1 << 30;
pub const COMPLETION_TIMEOUT_MS: RangeInclusive<u64> = 100..=10_000;
