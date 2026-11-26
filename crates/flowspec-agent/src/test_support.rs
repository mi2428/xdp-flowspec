use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};
use flowspec_common::fib::{FsRuleEntry, StatsKind};
use flowspec_common::proto::{ActionJson, ComponentJson, Op, PairJson, RuleJson};

use crate::store::{Clock, FibBackend};

pub(crate) fn prefix(typ: &str, addr: &str, prefix_len: u8) -> ComponentJson {
    ComponentJson {
        r#type: typ.to_owned(),
        addr: Some(addr.to_owned()),
        prefix_len: Some(prefix_len),
        offset: None,
        op: None,
        value: None,
        mask: None,
        pairs: None,
    }
}

pub(crate) fn numeric(typ: &str, op: Op, value: u64) -> ComponentJson {
    ComponentJson {
        r#type: typ.to_owned(),
        addr: None,
        prefix_len: None,
        offset: None,
        op: Some(op),
        value: Some(value),
        mask: None,
        pairs: None,
    }
}

pub(crate) fn bitmask(typ: &str, op: Op, mask: u64) -> ComponentJson {
    ComponentJson {
        r#type: typ.to_owned(),
        addr: None,
        prefix_len: None,
        offset: None,
        op: Some(op),
        value: None,
        mask: Some(mask),
        pairs: None,
    }
}

pub(crate) fn pairs(typ: &str, values: &[u64]) -> ComponentJson {
    ComponentJson {
        r#type: typ.to_owned(),
        addr: None,
        prefix_len: None,
        offset: None,
        op: None,
        value: None,
        mask: None,
        pairs: Some(
            values
                .iter()
                .map(|value| PairJson {
                    op: Op::Eq,
                    value: Some(*value),
                    mask: 0,
                    and: false,
                    any: false,
                })
                .collect(),
        ),
    }
}

pub(crate) fn discard() -> ActionJson {
    ActionJson {
        kind: "discard".to_owned(),
        bytes_per_sec: None,
        pps: None,
        terminal: None,
        sample: None,
        redirect_id: None,
        ifindex: None,
        dscp: None,
    }
}

pub(crate) fn redirect(redirect_id: u32, ifindex: u32) -> ActionJson {
    ActionJson {
        kind: "redirect".to_owned(),
        redirect_id: Some(redirect_id),
        ifindex: Some(ifindex),
        ..discard()
    }
}

pub(crate) fn redirect_unresolved(redirect_id: u32) -> ActionJson {
    ActionJson {
        kind: "redirect".to_owned(),
        redirect_id: Some(redirect_id),
        ifindex: None,
        ..discard()
    }
}

pub(crate) fn rule(components: Vec<ComponentJson>) -> RuleJson {
    RuleJson {
        components,
        actions: vec![discard()],
        nlri_hex: None,
        family: None,
    }
}

pub(crate) fn prefix_rule(addr: &str, prefix_len: u8, dst_port: u64) -> RuleJson {
    rule(vec![
        prefix("dst-prefix", addr, prefix_len),
        numeric("dst-port", Op::Eq, dst_port),
    ])
}

/// Faults a test injects into [`FakeFib`]. The store owns the backend, so
/// tests keep a clone of the flags to fail a call from the outside.
#[derive(Default)]
pub(crate) struct Faults {
    pub(crate) remove_redirects: std::sync::atomic::AtomicBool,
    pub(crate) zero_rule_state: std::sync::atomic::AtomicBool,
    pub(crate) flip_active: std::sync::atomic::AtomicBool,
}

impl Faults {
    fn set(&self, fault: &std::sync::atomic::AtomicBool) {
        fault.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    pub(crate) fn fail_remove_redirects(&self) {
        self.set(&self.remove_redirects);
    }

    pub(crate) fn fail_zero_rule_state(&self) {
        self.set(&self.zero_rule_state);
    }

    pub(crate) fn fail_flip_active(&self) {
        self.set(&self.flip_active);
    }

    pub(crate) fn clear(&self) {
        for fault in [
            &self.remove_redirects,
            &self.zero_rule_state,
            &self.flip_active,
        ] {
            fault.store(false, std::sync::atomic::Ordering::SeqCst);
        }
    }
}

fn injected(flag: &std::sync::atomic::AtomicBool) -> Result<()> {
    if flag.load(std::sync::atomic::Ordering::SeqCst) {
        Err(anyhow!("injected backend failure"))
    } else {
        Ok(())
    }
}

#[derive(Default)]
pub(crate) struct FakeFib {
    pub(crate) faults: std::sync::Arc<Faults>,
    pub(crate) active: u32,
    pub(crate) buffers: [Vec<FsRuleEntry>; 2],
    pub(crate) flips: Vec<u32>,
    pub(crate) redirects: Vec<(u32, u32)>,
    pub(crate) removed_redirects: Vec<u32>,
    pub(crate) stats: Vec<[u64; StatsKind::COUNT]>,
    pub(crate) global_stats: [u64; StatsKind::COUNT],
    /// Slots whose STATS/TOKENS the store asked to reset, in call order.
    pub(crate) zeroed_slots: Vec<usize>,
    /// Backend calls in order, for tests that pin the commit sequence.
    pub(crate) calls: Vec<&'static str>,
}

impl FakeFib {
    pub(crate) fn with_faults(faults: std::sync::Arc<Faults>) -> Self {
        Self {
            faults,
            ..Self::default()
        }
    }
}

impl FibBackend for FakeFib {
    fn active_index(&mut self) -> Result<u32> {
        Ok(self.active)
    }

    fn write_rules(&mut self, buffer: u32, entries: &[FsRuleEntry]) -> Result<()> {
        self.calls.push("write_rules");
        let target = match buffer {
            0 => &mut self.buffers[0],
            1 => &mut self.buffers[1],
            other => return Err(anyhow!("no rule buffer {other}")),
        };
        target.clear();
        target.extend_from_slice(entries);
        Ok(())
    }

    fn flip_active(&mut self, buffer: u32) -> Result<()> {
        self.calls.push("flip_active");
        injected(&self.faults.flip_active)?;
        self.active = buffer;
        self.flips.push(buffer);
        Ok(())
    }

    fn write_redirects(&mut self, entries: &[(u32, u32)]) -> Result<()> {
        self.calls.push("write_redirects");
        for (id, ifindex) in entries {
            match self.redirects.iter_mut().find(|(seen, _)| seen == id) {
                Some(slot) => slot.1 = *ifindex,
                None => self.redirects.push((*id, *ifindex)),
            }
        }
        Ok(())
    }

    fn remove_redirects(&mut self, ids: &[u32]) -> Result<()> {
        self.calls.push("remove_redirects");
        injected(&self.faults.remove_redirects)?;
        for id in ids {
            self.redirects.retain(|(seen, _)| seen != id);
            self.removed_redirects.push(*id);
        }
        Ok(())
    }

    fn zero_rule_state(&mut self, slots: &[usize]) -> Result<()> {
        self.calls.push("zero_rule_state");
        injected(&self.faults.zero_rule_state)?;
        for slot in slots {
            if self.stats.len() <= *slot {
                self.stats.resize(*slot + 1, [0; StatsKind::COUNT]);
            }
            self.stats[*slot] = [0; StatsKind::COUNT];
            self.zeroed_slots.push(*slot);
        }
        Ok(())
    }

    fn read_stats(&mut self, slot: usize) -> Result<[u64; StatsKind::COUNT]> {
        Ok(self.stats.get(slot).copied().unwrap_or_default())
    }

    fn read_global_stats(&mut self) -> Result<[u64; StatsKind::COUNT]> {
        Ok(self.global_stats)
    }
}

pub(crate) struct ManualClock {
    now: Mutex<Instant>,
    sleeps: Mutex<Vec<Duration>>,
}

impl ManualClock {
    pub(crate) fn new() -> Self {
        Self {
            now: Mutex::new(Instant::now()),
            sleeps: Mutex::new(Vec::new()),
        }
    }

    pub(crate) fn advance(&self, by: Duration) {
        *self.now.lock().unwrap() += by;
    }

    pub(crate) fn sleeps(&self) -> Vec<Duration> {
        self.sleeps.lock().unwrap().clone()
    }
}

impl Clock for ManualClock {
    fn now(&self) -> Instant {
        *self.now.lock().unwrap()
    }

    fn sleep(&self, duration: Duration) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async move {
            self.sleeps.lock().unwrap().push(duration);
            self.advance(duration);
        })
    }
}
