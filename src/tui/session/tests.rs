use std::io::Write;
use std::pin::pin;
use std::sync::mpsc::channel;

use ratatui::crossterm::event::KeyCode::{Char, Esc};

use super::*;
use crate::core::Triage;
use crate::tui::tests::{finding, view};

const DONE: DoneBanner = DoneBanner {
    kind: SummaryOutcomeKind::Completed,
    abandoned_hosts: 0,
    linger: true,
};

/// A session whose render thread is `render`; no terminal is involved.
fn session(
    render: impl FnOnce(Arc<SessionShared>, oneshot::Sender<RenderExit>) + Send + 'static,
) -> TuiSession {
    let shared = Arc::new(SessionShared {
        done: Mutex::new(None),
        close: AtomicBool::new(false),
        on_crash: Mutex::new(Some(Box::new(|| {}))),
    });
    let (exit, exited) = oneshot::channel();
    let logs = LogRouter::new();
    logs.set_capture(true);
    let for_thread = Arc::clone(&shared);
    TuiSession {
        shared,
        exited,
        join: Some(thread::spawn(move || render(for_thread, exit))),
        logs,
        feed_alive: Arc::new(AtomicBool::new(true)),
    }
}

#[tokio::test(start_paused = true)]
async fn a_dashboard_that_does_not_close_is_left_behind_after_a_limit_or_a_new_stop_request() {
    let closing = session(|shared, exit| {
        while shared.done() != Some(DONE) {
            thread::yield_now();
        }
        let live_digest = vec![view(&finding("h", "a", Triage::Red))];
        let _ = exit.send(RenderExit { live_digest });
    });
    let exit = closing.finish(DONE, &Shutdown::new()).await;
    assert_eq!(exit.expect("it closed").live_digest.len(), 1);

    let (release, stuck) = channel::<()>();
    let hanging = session(move |_, _exit| {
        let _ = stuck.recv();
    });
    let shared = Arc::clone(&hanging.shared);
    let feed_alive = Arc::clone(&hanging.feed_alive);
    let logs = hanging.logs.clone();
    let shutdown = Shutdown::new();
    shutdown.request();
    let mut end = pin!(hanging.finish(DONE, &shutdown));
    let day = Duration::from_secs(86_400);
    let waited = tokio::time::timeout(day, &mut end).await;
    assert!(waited.is_err(), "an open dashboard has no time limit");
    assert!(!shared.close.load(Ordering::Acquire));

    shutdown.request();
    let asked = tokio::time::Instant::now();
    let end = tokio::time::timeout(day, end).await;
    assert!(end.expect("never given up").is_none());
    assert_eq!(asked.elapsed().as_secs(), CLOSE_WAIT.as_secs());
    assert!(shared.close.load(Ordering::Acquire));
    assert!(!logs.capturing(), "warnings reach the console again");
    assert!(!feed_alive.load(Ordering::Acquire));
    assert!(lock(&shared.on_crash).is_none(), "no late line fallback");
    drop(release);

    let (release, stuck) = channel::<()>();
    let hanging = session(move |_, _exit| {
        let _ = stuck.recv();
    });
    let shared = Arc::clone(&hanging.shared);
    let banner = DoneBanner {
        linger: false,
        ..DONE
    };
    let shutdown = Shutdown::new();
    let asked = tokio::time::Instant::now();
    let end = tokio::time::timeout(day, hanging.finish(banner, &shutdown)).await;
    assert!(end.expect("never given up").is_none());
    assert_eq!(asked.elapsed().as_secs(), 5);
    assert!(shared.close.load(Ordering::Acquire));
    drop(release);
}

#[test]
fn reading_keys_never_blocks_or_spins_and_notices_a_dead_terminal() {
    const LIMIT: Duration = Duration::from_millis(100);
    const LONG: Duration = Duration::from_secs(60);
    let (reader, mut writer) = io::pipe().unwrap();
    let mut keys = KeyReader::new(reader.as_raw_fd());
    let next = |keys: &mut KeyReader, limit| {
        let started = Instant::now();
        let typed = match keys.next(limit) {
            Input::Keys(typed) => Ok(typed.into_iter().map(|k| k.code).collect::<Vec<_>>()),
            Input::Gone => Err("gone"),
            Input::Failed => Err("failed"),
        };
        (typed, started.elapsed())
    };
    let pending = |keys: &KeyReader| keys.parser.patience().is_some();
    let nothing = || Ok(Vec::new());

    let (typed, took) = next(&mut keys, LIMIT);
    assert_eq!(typed, nothing());
    assert!(took >= LIMIT, "quiet: {took:?}");
    writer.write_all(b"q").unwrap();
    let (typed, took) = next(&mut keys, LONG);
    assert_eq!(typed, Ok(vec![Char('q')]));
    assert!(took < LONG, "a key waits for nothing");

    for (half, ends_as) in [("\x1b[", nothing()), ("\x1b", Ok(vec![Esc]))] {
        let sent = Instant::now();
        writer.write_all(half.as_bytes()).unwrap();
        assert_eq!(next(&mut keys, LONG).0, nothing(), "{half:?}");
        assert!(pending(&keys), "{half:?}");
        let (typed, took) = next(&mut keys, LONG);
        assert_eq!(typed, ends_as, "{half:?} and quiet");
        assert!(took < LONG, "{half:?} waits only briefly");
        let quiet = sent.elapsed();
        assert!(quiet >= Duration::from_millis(50), "{half:?}: {quiet:?}");
        assert!(!pending(&keys), "{half:?} and quiet");
    }

    // A paste may pause for longer than a turn of the render loop.
    writer.write_all(b"\x1b[200~qq").unwrap();
    assert_eq!(next(&mut keys, LONG).0, nothing());
    keys.last_read = Instant::now();
    assert_eq!(next(&mut keys, LIMIT).0, nothing());
    assert!(pending(&keys), "the paste goes on");
    keys.last_read -= Duration::from_secs(1);
    assert_eq!(next(&mut keys, LIMIT).0, nothing());
    assert!(!pending(&keys), "the end marker never came");

    writer.write_all(&[b'x'; 5000]).unwrap();
    writer.write_all(b"q").unwrap();
    let mut typed = Vec::new();
    while typed.last() != Some(&Char('q')) {
        typed.extend(next(&mut keys, LONG).0.unwrap());
    }
    assert_eq!(typed.len(), 5001);

    writer.write_all(b"\x1b[").unwrap();
    assert_eq!(next(&mut keys, LONG).0, nothing());
    drop(writer);
    assert_eq!(
        next(&mut keys, LONG).0,
        Err("gone"),
        "halfway through a key"
    );

    let beyond = RawFd::try_from(libc::FD_SETSIZE).unwrap();
    let (typed, took) = next(&mut KeyReader::new(beyond), LIMIT);
    assert_eq!(typed, Err("failed"));
    assert!(took >= LIMIT, "a failure: {took:?}");
}
