//! The manager's locked state: slot counts, idle lists and FIFO waiter queues. Nothing here
//! does I/O or awaits; every method returns the connections the caller must close once the
//! lock is released.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::oneshot;
use tokio::time::Instant;

use crate::core::ServerPath;
use crate::nfs::{AuthCreds, NfsOps, NfsVersion};

/// How long a host keeps its connections while another host waits for its share of the total.
const TURN: Duration = Duration::from_secs(5);

pub(crate) type HostId = u64;
pub(crate) type ConnId = u64;
pub(crate) type PoolKey = (ServerPath, NfsVersion);

pub(crate) struct IdleConn {
    pub(crate) id: ConnId,
    pub(crate) ops: Box<dyn NfsOps>,
    pub(crate) since: Instant,
    pub(crate) creds: Arc<AuthCreds>,
}

pub(crate) enum Grant {
    Idle(IdleConn),
    /// Capacity reserved for the waiter, which connects.
    Slot,
}

pub(crate) struct Waiter {
    pub(crate) id: u64,
    pub(crate) key: PoolKey,
    tx: oneshot::Sender<Grant>,
}

#[derive(Default)]
pub(crate) struct HostEntry {
    /// Connecting, leased, idle and closing connections of this host.
    pub(crate) open: usize,
    pub(crate) closing: usize,
    /// Closing connections whose closer may wait on a hung call (`zombie_grace`).
    zombies: usize,
    /// When the host last went from no connection to one.
    turn: Option<Instant>,
    idle: HashMap<PoolKey, Vec<IdleConn>>,
    waiters: VecDeque<Waiter>,
}

impl HostEntry {
    pub(crate) fn idle_len(&self) -> usize {
        self.idle.values().map(Vec::len).sum()
    }

    pub(crate) fn waiters(&self) -> usize {
        self.waiters.len()
    }

    fn freeing(&self) -> usize {
        self.closing - self.zombies
    }

    /// The host's share of the total. A hung close counts: its slot may stay taken for long.
    fn live(&self) -> usize {
        self.open - self.freeing()
    }

    fn open_one(&mut self) {
        if self.live() == 0 {
            self.turn = Some(Instant::now());
        }
        self.open += 1;
    }
}

pub(crate) struct Caps {
    pub(crate) per_host: usize,
    pub(crate) total: usize,
    pub(crate) idle_total: usize,
}

/// A connection to close, then free its slot on `host`.
pub(crate) type Close = (HostId, IdleConn);

pub(crate) enum Take {
    Got(Grant),
    Queued(u64, oneshot::Receiver<Grant>),
}

#[derive(Default)]
pub(crate) struct State {
    pub(crate) total: usize,
    pub(crate) closing: usize,
    zombies: usize,
    idle_count: usize,
    pub(crate) hosts: HashMap<HostId, HostEntry>,
    waiting: BTreeSet<HostId>,
    cursor: HostId,
    lru: BTreeMap<(Instant, ConnId), (HostId, PoolKey)>,
    next_id: u64,
    pub(crate) closed: bool,
}

impl State {
    pub(crate) fn next_id(&mut self) -> u64 {
        self.next_id += 1;
        self.next_id
    }

    fn host(&mut self, h: HostId) -> &mut HostEntry {
        self.hosts.entry(h).or_default()
    }

    /// A newcomer never overtakes a queued waiter.
    pub(crate) fn take(
        &mut self,
        h: HostId,
        key: &PoolKey,
        caps: &Caps,
        out: &mut Vec<Close>,
    ) -> Take {
        let id = self.next_id();
        let has_waiters = !self.host(h).waiters.is_empty();
        if !has_waiters {
            if let Some(conn) = self.pop_idle(h, key) {
                return Take::Got(Grant::Idle(conn));
            }
            if self.host(h).open < caps.per_host && self.total < caps.total {
                self.reserve(h);
                return Take::Got(Grant::Slot);
            }
        }
        let (tx, rx) = oneshot::channel();
        self.host(h).waiters.push_back(Waiter {
            id,
            key: key.clone(),
            tx,
        });
        self.waiting.insert(h);
        self.rebalance(caps, out);
        Take::Queued(id, rx)
    }

    /// A grant that already reached the waiter must be handed back by the caller with
    /// [`give_back`](Self::give_back) or [`free_slot`](Self::free_slot).
    pub(crate) fn withdraw(&mut self, h: HostId, id: u64, caps: &Caps, out: &mut Vec<Close>) {
        let entry = self.host(h);
        entry.waiters.retain(|w| w.id != id);
        if entry.waiters.is_empty() {
            self.waiting.remove(&h);
        }
        self.rebalance(caps, out);
    }

    /// Drops every waiter of `h`; their receivers see the sender gone and re-check health.
    pub(crate) fn fail_waiters(&mut self, h: HostId) {
        self.host(h).waiters.clear();
        self.waiting.remove(&h);
    }

    pub(crate) fn fail_all_waiters(&mut self) {
        for entry in self.hosts.values_mut() {
            entry.waiters.clear();
        }
        self.waiting.clear();
    }

    fn reserve(&mut self, h: HostId) {
        self.host(h).open_one();
        self.total += 1;
        self.cursor = h;
    }

    /// [`take`](Self::take) ahead of every queued waiter (the health probe).
    pub(crate) fn take_first(
        &mut self,
        h: HostId,
        key: &PoolKey,
        caps: &Caps,
        out: &mut Vec<Close>,
    ) -> Take {
        if let Some(conn) = self.pop_idle(h, key) {
            return Take::Got(Grant::Idle(conn));
        }
        if self.host(h).open < caps.per_host && self.total < caps.total {
            self.reserve(h);
            return Take::Got(Grant::Slot);
        }
        let id = self.next_id();
        let (tx, rx) = oneshot::channel();
        self.host(h).waiters.push_front(Waiter {
            id,
            key: key.clone(),
            tx,
        });
        self.waiting.insert(h);
        self.rebalance(caps, out);
        Take::Queued(id, rx)
    }

    /// A connect failed, a closer resolved, or a reserved slot was never used.
    pub(crate) fn free_slot(&mut self, h: HostId, caps: &Caps, out: &mut Vec<Close>) {
        let entry = self.host(h);
        entry.open = entry.open.saturating_sub(1);
        self.total = self.total.saturating_sub(1);
        self.rebalance(caps, out);
    }

    pub(crate) fn close_done(
        &mut self,
        h: HostId,
        zombie: bool,
        caps: &Caps,
        out: &mut Vec<Close>,
    ) {
        let entry = self.host(h);
        entry.closing = entry.closing.saturating_sub(1);
        self.closing = self.closing.saturating_sub(1);
        if zombie {
            let entry = self.host(h);
            entry.zombies = entry.zombies.saturating_sub(1);
            self.zombies = self.zombies.saturating_sub(1);
        }
        self.free_slot(h, caps, out);
    }

    /// Marks a connection the caller closes itself (a zombie or an unusable idle one).
    pub(crate) fn closing_one(&mut self, h: HostId) {
        self.host(h).closing += 1;
        self.closing += 1;
    }

    /// A connection closed after a failure; it may hold its slot for up to `zombie_grace`, so
    /// it does not count as a slot about to free up for a waiter.
    pub(crate) fn zombie_one(&mut self, h: HostId) {
        self.closing_one(h);
        self.host(h).zombies += 1;
        self.zombies += 1;
    }

    /// A healthy connection returned by its lease: handed to the head waiter when it wants
    /// this key, closed when any waiter needs the slot or the host must yield it, parked idle
    /// otherwise.
    pub(crate) fn give_back(
        &mut self,
        h: HostId,
        key: PoolKey,
        conn: IdleConn,
        caps: &Caps,
        out: &mut Vec<Close>,
    ) {
        if self.closed {
            self.closing_one(h);
            out.push((h, conn));
            return;
        }
        let must_yield = self.must_yield(h, caps);
        let entry = self.host(h);
        if let Some(head) = entry.waiters.front() {
            if head.key == key && !must_yield {
                if let Some(w) = entry.waiters.pop_front()
                    && let Err(Grant::Idle(conn)) = w.tx.send(Grant::Idle(conn))
                {
                    self.closing_one(h);
                    out.push((h, conn));
                }
                if self.host(h).waiters.is_empty() {
                    self.waiting.remove(&h);
                }
            } else {
                self.closing_one(h);
                out.push((h, conn));
            }
        } else if self.global_blocked(caps) {
            self.closing_one(h);
            out.push((h, conn));
        } else {
            self.park(h, key, conn);
            if self.idle_count > caps.idle_total
                && let Some(old) = self.pop_lru()
            {
                self.closing_one(old.0);
                out.push(old);
            }
        }
        self.rebalance(caps, out);
    }

    fn park(&mut self, h: HostId, key: PoolKey, conn: IdleConn) {
        self.lru.insert((conn.since, conn.id), (h, key.clone()));
        self.idle_count += 1;
        self.host(h).idle.entry(key).or_default().push(conn);
    }

    fn pop_idle(&mut self, h: HostId, key: &PoolKey) -> Option<IdleConn> {
        let entry = self.hosts.get_mut(&h)?;
        let list = entry.idle.get_mut(key)?;
        let conn = list.pop()?;
        if list.is_empty() {
            entry.idle.remove(key);
        }
        self.lru.remove(&(conn.since, conn.id));
        self.idle_count -= 1;
        Some(conn)
    }

    fn remove_idle(&mut self, h: HostId, key: &PoolKey, id: ConnId) -> Option<IdleConn> {
        let entry = self.hosts.get_mut(&h)?;
        let list = entry.idle.get_mut(key)?;
        let at = list.iter().position(|c| c.id == id)?;
        let conn = list.remove(at);
        if list.is_empty() {
            entry.idle.remove(key);
        }
        self.lru.remove(&(conn.since, conn.id));
        self.idle_count -= 1;
        Some(conn)
    }

    fn pop_lru(&mut self) -> Option<Close> {
        let (&(_, id), (h, key)) = self.lru.iter().next()?;
        let (h, key) = (*h, key.clone());
        self.remove_idle(h, &key, id).map(|c| (h, c))
    }

    fn pop_host_lru(&mut self, h: HostId) -> Option<IdleConn> {
        let (id, key) = self
            .lru
            .iter()
            .find(|(_, (owner, _))| *owner == h)
            .map(|(&(_, id), (_, key))| (id, key.clone()))?;
        self.remove_idle(h, &key, id)
    }

    /// Idle connections of `h` (all of them with `older_than: None`).
    pub(crate) fn drain_idle(
        &mut self,
        h: Option<HostId>,
        older_than: Option<Instant>,
        out: &mut Vec<Close>,
    ) {
        let picked: Vec<(ConnId, HostId, PoolKey)> = self
            .lru
            .iter()
            .filter(|((since, _), (owner, _))| {
                h.is_none_or(|h| *owner == h) && older_than.is_none_or(|t| *since < t)
            })
            .map(|(&(_, id), (owner, key))| (id, *owner, key.clone()))
            .collect();
        for (id, owner, key) in picked {
            if let Some(conn) = self.remove_idle(owner, &key, id) {
                self.closing_one(owner);
                out.push((owner, conn));
            }
        }
    }

    /// Some host waits only because the global cap is reached.
    fn global_blocked(&self, caps: &Caps) -> bool {
        self.waiting.iter().any(|h| {
            self.hosts
                .get(h)
                .is_some_and(|e| !e.waiters.is_empty() && e.open < caps.per_host)
        })
    }

    /// A waiting host is owed a connection when it has none, or at least two fewer than `h`: with
    /// one fewer the two would only swap places.
    pub(crate) fn must_yield(&self, h: HostId, caps: &Caps) -> bool {
        if self.total < caps.total {
            return false;
        }
        let Some(own) = self.hosts.get(&h) else {
            return false;
        };
        if own.turn.is_none_or(|t| t.elapsed() < TURN) {
            return false;
        }
        let owed = self
            .waiting
            .iter()
            .filter_map(|o| self.hosts.get(o))
            .filter(|e| !e.waiters.is_empty() && e.open < caps.per_host)
            .filter(|e| e.live() == 0 || e.live() + 1 < own.live())
            .count();
        self.closing - self.zombies < owed
    }

    /// Serves queued waiters from idle connections and free capacity, then starts closing
    /// idle connections that stand in a waiter's way.
    fn rebalance(&mut self, caps: &Caps, out: &mut Vec<Close>) {
        let hosts: Vec<HostId> = self.waiting.iter().copied().collect();
        for &h in &hosts {
            self.serve_idle(h);
        }
        loop {
            let mut order: Vec<HostId> = self
                .waiting
                .range(self.cursor.saturating_add(1)..)
                .chain(self.waiting.range(..=self.cursor))
                .copied()
                .collect();
            order.sort_by_key(|h| self.hosts.get(h).map_or(0, HostEntry::live));
            let mut progressed = false;
            for h in order {
                if self.serve_slot(h, caps) {
                    self.cursor = h;
                    progressed = true;
                }
            }
            if !progressed {
                break;
            }
        }
        // Each routine close frees a slot soon: on a host at its own cap its waiters take it,
        // anywhere else it may go to a waiter held only by the global cap.
        let mut global_waiters = 0;
        let mut kept_by_hosts = 0;
        let hosts: Vec<HostId> = self.waiting.iter().copied().collect();
        for h in hosts {
            let Some(entry) = self.hosts.get(&h) else {
                continue;
            };
            let waiters = entry.waiters.len();
            if waiters == 0 {
                continue;
            }
            if entry.open < caps.per_host {
                global_waiters += waiters;
                continue;
            }
            while self.hosts.get(&h).is_some_and(|e| e.freeing() < waiters)
                && let Some(conn) = self.pop_host_lru(h)
            {
                self.closing_one(h);
                out.push((h, conn));
            }
            kept_by_hosts += self.hosts.get(&h).map_or(0, |e| e.freeing().min(waiters));
        }
        while (self.closing - self.zombies).saturating_sub(kept_by_hosts) < global_waiters
            && let Some(old) = self.pop_lru()
        {
            self.closing_one(old.0);
            out.push(old);
        }
    }

    fn serve_idle(&mut self, h: HostId) {
        while let Some(key) = self
            .hosts
            .get(&h)
            .and_then(|e| e.waiters.front())
            .map(|w| w.key.clone())
        {
            let Some(conn) = self.pop_idle(h, &key) else {
                break;
            };
            let entry = self.host(h);
            let Some(w) = entry.waiters.pop_front() else {
                self.park(h, key, conn);
                break;
            };
            if let Err(Grant::Idle(conn)) = w.tx.send(Grant::Idle(conn)) {
                self.park(h, key, conn);
            }
        }
        if self.hosts.get(&h).is_none_or(|e| e.waiters.is_empty()) {
            self.waiting.remove(&h);
        }
    }

    fn serve_slot(&mut self, h: HostId, caps: &Caps) -> bool {
        if self.total >= caps.total {
            return false;
        }
        let entry = self.hosts.entry(h).or_default();
        if entry.open >= caps.per_host {
            return false;
        }
        let mut served = false;
        while let Some(w) = entry.waiters.pop_front() {
            if w.tx.send(Grant::Slot).is_ok() {
                entry.open_one();
                served = true;
                break;
            }
        }
        if entry.waiters.is_empty() {
            self.waiting.remove(&h);
        }
        if served {
            self.total += 1;
        }
        served
    }
}
