//! `test-support` faults for the terminal tests (`NIFFLER_TEST_FAILPOINT`). The local walker skips
//! FIFOs, so a test cannot hold a scan open with its data; these hold it instead.

use std::time::Duration;

use niffler::shutdown::Shutdown;
use niffler::testkit::failpoint::{hit, write_pidfile};

use crate::exit::{Fail, runtime};

const WORKER_PANIC_AFTER: Duration = Duration::from_millis(200);

/// Right after the display started: `panic_worker`, `panic_main` and `error_main`.
pub fn after_start() -> Result<(), Fail> {
    write_pidfile();
    if hit("panic_worker") {
        tokio::spawn(async {
            tokio::time::sleep(WORKER_PANIC_AFTER).await;
            panic!("failpoint panic_worker");
        });
    }
    if hit("panic_main") {
        panic!("failpoint panic_main");
    }
    if hit("error_main") {
        return Err(runtime(anyhow::anyhow!("failpoint error_main")));
    }
    Ok(())
}

/// Before the run: `stall` waits for a stop request, so the run that follows is interrupted;
/// `stall_ten` waits for ten, long enough for a forced exit to win; `stall_hard` never returns.
pub async fn hold(shutdown: &Shutdown) {
    if hit("stall_hard") {
        std::future::pending::<()>().await;
    }
    if hit("stall_ten") {
        for _ in 0..10 {
            shutdown.next_request().await;
        }
    }
    if hit("stall") {
        shutdown.token().cancelled().await;
    }
}
