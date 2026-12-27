//! Congestion control: BBR by default, switched to Hysteria's "Brutal"
//! fixed-rate sender once both sides agreed on a bandwidth.

use quinn::congestion::{BbrConfig, Controller, ControllerFactory};
use std::any::Any;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const SLOTS: usize = 5;
const MIN_SAMPLES: u64 = 50;
const MIN_ACK_RATE: f64 = 0.8;
/// Quinn paces at about 1.25 x window / RTT, so a window of one BDP gives
/// the target rate.
const WINDOW_MULTIPLIER: f64 = 1.0;

/// Shared per-connection switch. A rate of 0 means "use BBR".
#[derive(Clone, Default, Debug)]
pub struct CongestionHandle(Arc<AtomicU64>);

impl CongestionHandle {
    pub fn set_brutal(&self, bytes_per_sec: u64) {
        self.0.store(bytes_per_sec, Ordering::Relaxed)
    }
    pub fn brutal_rate(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

pub struct Factory {
    pub handle: CongestionHandle,
    bbr: Arc<BbrConfig>,
}

impl Factory {
    pub fn new(handle: CongestionHandle) -> Arc<Self> {
        Arc::new(Factory { handle, bbr: Arc::new(BbrConfig::default()) })
    }
}

impl ControllerFactory for Factory {
    fn build(self: Arc<Self>, now: Instant, mtu: u16) -> Box<dyn Controller> {
        Box::new(Switch {
            handle: self.handle.clone(),
            bbr: self.bbr.clone().build(now, mtu),
            mtu: mtu as u64,
            rtt: Duration::ZERO,
            slots: [Slot::default(); SLOTS],
            ack_rate: 1.0,
            epoch: now,
        })
    }
}

#[derive(Clone, Copy, Default)]
struct Slot {
    ts: u64,
    acks: u64,
    losses: u64,
}

struct Switch {
    handle: CongestionHandle,
    bbr: Box<dyn Controller>,
    mtu: u64,
    rtt: Duration,
    slots: [Slot; SLOTS],
    ack_rate: f64,
    epoch: Instant,
}

impl Switch {
    fn record(&mut self, now: Instant, acks: u64, losses: u64) {
        let ts = now.duration_since(self.epoch).as_secs();
        let s = &mut self.slots[(ts % SLOTS as u64) as usize];
        if s.ts == ts {
            s.acks += acks;
            s.losses += losses;
        } else {
            *s = Slot { ts, acks, losses };
        }
        let min = ts.saturating_sub(SLOTS as u64 - 1);
        let (a, l) = self.slots.iter().filter(|s| s.ts >= min).fold((0, 0), |(a, l), s| (a + s.acks, l + s.losses));
        self.ack_rate = if a + l < MIN_SAMPLES { 1.0 } else { (a as f64 / (a + l) as f64).max(MIN_ACK_RATE) };
    }
}

impl Controller for Switch {
    fn on_sent(&mut self, now: Instant, bytes: u64, pn: u64) {
        self.bbr.on_sent(now, bytes, pn)
    }
    fn on_ack(&mut self, now: Instant, sent: Instant, bytes: u64, app_limited: bool, rtt: &quinn_proto::RttEstimator) {
        if self.handle.brutal_rate() != 0 {
            self.rtt = rtt.get();
            self.record(now, 1, 0);
        }
        self.bbr.on_ack(now, sent, bytes, app_limited, rtt)
    }
    fn on_end_acks(&mut self, now: Instant, in_flight: u64, app_limited: bool, largest: Option<u64>) {
        self.bbr.on_end_acks(now, in_flight, app_limited, largest)
    }
    fn on_congestion_event(&mut self, now: Instant, sent: Instant, persistent: bool, lost: u64) {
        if self.handle.brutal_rate() != 0 && lost != 0 {
            self.record(now, 0, lost.div_ceil(self.mtu.max(1)));
        }
        self.bbr.on_congestion_event(now, sent, persistent, lost)
    }
    fn on_mtu_update(&mut self, mtu: u16) {
        self.mtu = mtu as u64;
        self.bbr.on_mtu_update(mtu)
    }
    fn window(&self) -> u64 {
        let bps = self.handle.brutal_rate();
        if bps == 0 {
            return self.bbr.window();
        }
        if self.rtt.is_zero() {
            return 10240;
        }
        ((bps as f64 * self.rtt.as_secs_f64() * WINDOW_MULTIPLIER / self.ack_rate) as u64).max(self.mtu)
    }
    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(Switch { handle: self.handle.clone(), bbr: self.bbr.clone_box(), mtu: self.mtu, rtt: self.rtt, slots: self.slots, ack_rate: self.ack_rate, epoch: self.epoch })
    }
    fn initial_window(&self) -> u64 {
        self.bbr.initial_window()
    }
    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_negotiated_brutal_tracks_packet_loss() {
        let now = Instant::now();
        let handle = CongestionHandle::default();
        let mut cc = Factory::new(handle.clone()).build(now, 1200).into_any().downcast::<Switch>().unwrap();
        cc.on_congestion_event(now, now, false, 12000);
        assert_eq!(cc.slots[0].losses, 0);
        handle.set_brutal(1_000_000);
        cc.on_congestion_event(now, now, false, 0); // ECN, not packet loss
        cc.on_congestion_event(now, now, false, 12000);
        assert_eq!(cc.slots[0].losses, 10);
        cc.record(now, 90, 0);
        assert_eq!(cc.ack_rate, 0.9);
        cc.record(now + Duration::from_secs(5), 50, 0);
        assert_eq!(cc.ack_rate, 1.0);
    }
}
