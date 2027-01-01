//! BBR for Hysteria's standard profile. Quinn's public controller API gives
//! us ACK batches, not per-packet delivery snapshots or a separate pacer.
//! Sample delivered bytes over whole packet-timed rounds (not adjacent ACKs
//! in the same batch), and express pacing as a limit on Quinn's window.
use std::time::{Duration, Instant};

const GAINS: [f64; 8] = [1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0];
// In recovery, spread one smaller upward probe over a full flight of ACKs.
const RECOVERY_PROBE_DIVISOR: u64 = 8;
const FILTER: usize = GAINS.len() + 2;
const HIGH_GAIN: f64 = 2.885;
const EXPIRY: Duration = Duration::from_secs(10);
const PROBE_TIME: Duration = Duration::from_millis(200);
const RECHECK_AFTER: Duration = Duration::from_secs(2);

#[derive(Clone, Copy, PartialEq, Debug)]
enum Mode {
    Startup,
    Drain,
    ProbeBw(usize),
    ProbeRtt {
        drained: Option<Instant>,
        startup: bool,
        // Early delay rechecks may refill after draining. Periodic
        // probes keep their four-packet limit throughout the hold.
        refill: u64,
    },
}

// Whole-round sampling can alternate a window-limited flight with a large
// rebound. Only consecutive, unqueued high-loss rounds can qualify.
#[derive(Clone, Copy, PartialEq)]
enum LossProbe {
    None,
    Partial,
    Rebound,
    Confirm,
    SecondRebound,
    LastConfirm,
    Spent,
    Rising,
}

#[derive(Clone)]
struct Recovery {
    started: Instant,
    last_loss: Instant,
    window: u64,
    loss_per_delivered: [f64; 2],
    delayed_rounds: u8,
}

#[derive(Clone)]
pub(crate) struct Bbr {
    mtu: u64,
    mode: Mode,
    cwnd: u64,
    min_rtt: Duration,
    min_at: Instant,
    drained_at: Option<Instant>,
    srtt: Duration,
    sent: u64,
    round_end: u64,
    round_start: Instant,
    delivered: u64,
    acked: u64,
    rates: [u64; FILTER],
    ack_epoch: Instant,
    epoch_bytes: u64,
    extra_acked: [u64; FILTER],
    index: usize,
    rate: u64,
    last_growth: u64,
    startup_rtt: Duration,
    measured_growth: bool,
    loss_before_delay: bool,
    loss_probe: LossProbe,
    had_plateau: bool,
    flat_rounds: u8,
    loss_events: u32,
    lost_bytes: u64,
    recovery: Option<Recovery>,
    in_flight: u64,
}

impl Bbr {
    pub fn new(now: Instant, mtu: u64) -> Self {
        Self {
            mtu,
            mode: Mode::Startup,
            cwnd: 32 * mtu,
            min_rtt: Duration::MAX,
            min_at: now,
            drained_at: None,
            srtt: Duration::ZERO,
            sent: 0,
            round_end: 0,
            round_start: now,
            delivered: 0,
            acked: 0,
            rates: [0; FILTER],
            ack_epoch: now,
            epoch_bytes: 0,
            extra_acked: [0; FILTER],
            index: 0,
            rate: 0,
            last_growth: 0,
            startup_rtt: Duration::ZERO,
            measured_growth: false,
            loss_before_delay: false,
            loss_probe: LossProbe::None,
            had_plateau: false,
            flat_rounds: 0,
            loss_events: 0,
            lost_bytes: 0,
            recovery: None,
            in_flight: 0,
        }
    }

    pub fn initial_window(&self) -> u64 {
        32 * self.mtu
    }

    pub(crate) fn phase(&self) -> &'static str {
        match self.mode {
            Mode::Startup => "startup",
            Mode::Drain => "drain",
            Mode::ProbeBw(0) => "probe_up",
            Mode::ProbeBw(1) => "probe_down",
            Mode::ProbeBw(_) => "cruise",
            Mode::ProbeRtt { .. } => "probe_rtt",
        }
    }

    pub(crate) fn bandwidth(&self) -> u64 {
        self.rate
    }

    pub(crate) fn model_window(&self) -> u64 {
        self.cwnd
    }

    pub(crate) fn rtt_floor(&self) -> Option<Duration> {
        (self.min_rtt != Duration::MAX).then_some(self.min_rtt)
    }

    pub(crate) fn delayed_rounds(&self) -> u8 {
        self.recovery.as_ref().map_or(0, |r| r.delayed_rounds)
    }

    pub(crate) fn recovery_limit(&self) -> Option<u64> {
        self.recovery.as_ref().map(|r| r.window)
    }

    pub fn on_mtu_update(&mut self, mtu: u16) {
        self.cwnd = self.cwnd * u64::from(mtu) / self.mtu;
        self.mtu = mtu.into();
    }

    pub fn on_sent(&mut self, pn: u64) {
        self.sent = pn;
    }

    pub fn on_ack(&mut self, now: Instant, sent: Instant, bytes: u64, srtt: Duration) {
        if bytes == 0 {
            return;
        }
        self.srtt = srtt;
        self.acked += bytes;
        let bdp = self.bdp();
        let (replacements, divisor) = self.recovery_budget(bdp);
        if let Some(r) = &mut self.recovery {
            if sent > r.last_loss {
                self.recovery = None;
            } else if sent > r.started {
                // Conserve for the first flight only. Once replacement data
                // arrives, grow on actual delivery even if losses continue.
                // Refill a depleted pipe promptly, but don't double the
                // budget again once the delivery and replacement flights fit.
                let credit = if bdp != 0 && matches!(self.mode, Mode::ProbeBw(_)) {
                    let pipe = bdp.saturating_add(replacements);
                    let refill = pipe.saturating_sub(r.window).min(bytes);
                    refill + (bytes - refill) / divisor
                } else {
                    bytes
                };
                r.window = r.window.saturating_add(credit).min(self.cwnd);
            }
        }
        let rtt = now.saturating_duration_since(sent);
        if rtt.is_zero() {
            return;
        }
        // In particular, *absence* of a measurement is not an expired RTT.
        let expired = self.min_rtt != Duration::MAX && now.duration_since(self.min_at) >= EXPIRY;
        // A large delay step may be propagation, not our queue. Only a
        // packet sent after draining can establish a higher floor early.
        let recheck = matches!(self.mode, Mode::ProbeRtt { drained: Some(at), .. }
            if sent >= at && self.min_at < at && self.delay_step());
        if rtt < self.min_rtt || expired || recheck {
            // A single late ACK must not raise the floor above smoothed RTT.
            self.min_rtt = if recheck { rtt.min(srtt) } else { rtt };
            self.min_at = now;
            // A fresh sample after an idle, drained flight already measures
            // the path without our queue. A delayed ACK alone isn't idle.
            let resumed = self
                .drained_at
                .is_some_and(|at| sent.saturating_duration_since(at) >= srtt);
            if expired && !resumed && !matches!(self.mode, Mode::ProbeRtt { .. }) {
                self.mode = Mode::ProbeRtt {
                    drained: None,
                    startup: self.mode == Mode::Startup,
                    refill: 0,
                };
            }
        } else if self
            .drained_at
            .is_some_and(|at| sent >= at && now.duration_since(at) >= PROBE_TIME)
            && rtt - self.min_rtt <= (self.min_rtt / 32).min(Duration::from_millis(4))
        {
            // A fresh packet after a naturally empty flight confirmed the
            // minimum before expiry. Don't drain the next stream again.
            self.min_at = now;
        }
    }

    pub fn on_loss(&mut self, now: Instant, sent: Instant, persistent: bool, lost: u64) {
        if persistent {
            *self = Self::new(now, self.mtu);
            self.cwnd = 4 * self.mtu;
            return;
        }
        self.lost_bytes = self.lost_bytes.saturating_add(lost);
        // As in the official standard profile, isolated losses during Startup
        // shouldn't freeze growth for an entire RTT. Quinn reports loss events
        // in batches, so also stop on a single severely depleted flight.
        if self.mode == Mode::Startup && lost != 0 && self.recovery.is_none() {
            self.loss_events = self.loss_events.saturating_add(1);
            let flight = self.in_flight.max(self.initial_window());
            let queued = self.queue_building();
            // A small, stable offset from the handshake RTT need not be a
            // growing queue. Allow moderate loss only if the last flight
            // itself delivered more, not just the filtered bandwidth peak.
            let growing = self.last_growth != 0 && self.flat_rounds == 0;
            let sparse = self.lost_bytes <= flight / 50;
            let excess = self.srtt.saturating_sub(self.min_rtt);
            // Only bridge a small step if the preceding unqueued round
            // already had loss. A second rise cannot use this exception.
            let small_step = self.loss_before_delay && excess <= self.min_rtt / 16;
            let probing = growing
                && (sparse || (self.measured_growth && self.lost_bytes <= flight / 16))
                && excess <= self.min_rtt / 8
                && (small_step || !self.delay_above(self.startup_rtt));
            let drain_early = self.loss_events >= 2
                && self.bdp() >= 2 * self.initial_window()
                && queued
                && !probing;
            // Don't reset flat_rounds or grant extra gain while waiting for
            // one more measurement after partial growth or a rebound.
            let confirm = self.flat_rounds == 1
                && self.last_growth != 0
                && (self.rate.saturating_sub(self.last_growth) > self.last_growth / 8
                    || matches!(
                        self.loss_probe,
                        LossProbe::Partial | LossProbe::Confirm | LossProbe::LastConfirm
                    ));
            // Always stop on a severely depleted flight. Without a queue,
            // event count alone shouldn't stop a growing sender.
            if !drain_early
                && self.lost_bytes < flight / 4
                && (self.loss_events < 8 || sparse || probing || ((growing || confirm) && !queued))
            {
                return;
            }
            self.mode = Mode::Drain;
        }
        if let Some(r) = &mut self.recovery {
            if lost != 0 {
                // Extend recovery, not conservation. Restarting from the
                // reduced ProbeBw down-flight every RTT ratchets the rate down.
                r.last_loss = now;
                r.window = r.window.saturating_sub(lost);
                return;
            }
            if sent <= r.started {
                return; // Already reacted to congestion in this flight.
            }
        }
        // Also honor ECN (a congestion event with zero lost bytes).
        let cut = if lost == 0 { self.cwnd / 8 } else { lost };
        self.recovery = Some(Recovery {
            started: now,
            last_loss: now,
            window: self.cwnd.min(self.in_flight).saturating_sub(cut),
            loss_per_delivered: [0.0; 2],
            delayed_rounds: 0,
        });
    }

    fn bdp(&self) -> u64 {
        (self.rate as f64 * self.min_rtt.as_secs_f64()) as u64
    }

    fn delay_above(&self, baseline: Duration) -> bool {
        self.srtt.saturating_sub(baseline) > (self.min_rtt / 32).max(Duration::from_millis(4))
    }

    fn queue_building(&self) -> bool {
        self.delay_above(self.min_rtt)
    }

    fn delay_step(&self) -> bool {
        self.srtt.saturating_sub(self.min_rtt) > (self.min_rtt / 4).max(Duration::from_millis(16))
    }

    // Both ACK credit and pacing use the same replacement bytes and probe
    // divisor. A burst of loss or a growing queue must not widen the pipe.
    fn recovery_budget(&self, bdp: u64) -> (u64, u64) {
        let Some(r) = &self.recovery else {
            return (0, RECOVERY_PROBE_DIVISOR);
        };
        if self.queue_building() {
            return (0, RECOVERY_PROBE_DIVISOR);
        }
        let ratio = r.loss_per_delivered[0].min(r.loss_per_delivered[1]);
        let divisor = if ratio >= 1.0 / 16.0 {
            4
        } else {
            RECOVERY_PROBE_DIVISOR
        };
        ((bdp as f64 * ratio) as u64, divisor)
    }

    // Allow one millisecond for ACK aggregation and scheduler granularity on
    // sub-millisecond paths. Bound this allowance even on very fast links.
    fn headroom(&self) -> u64 {
        (self.rate / 1000).min(128 * self.mtu)
    }

    // ACKs can arrive in compressed trains after a gap. Keep enough room for
    // the measured excess, without treating the burst as a higher link rate.
    fn track_ack_burst(&mut self, now: Instant, acked: u64, limited: bool) {
        if limited || self.rate == 0 || !matches!(self.mode, Mode::ProbeBw(_)) {
            self.epoch_bytes = 0;
            return;
        }
        let elapsed = now.duration_since(self.ack_epoch);
        let mut expected = (self.rate as f64 * elapsed.as_secs_f64()) as u64;
        if self.epoch_bytes <= expected || elapsed >= self.min_rtt {
            self.ack_epoch = now;
            self.epoch_bytes = 0;
            expected = 0;
        }
        self.epoch_bytes += acked;
        let excess = (self.epoch_bytes - expected).min(self.cwnd);
        self.extra_acked[self.index] = self.extra_acked[self.index].max(excess);
    }

    fn startup_loss_probe(&self, sample: u64, unqueued: bool) -> LossProbe {
        if matches!(self.loss_probe, LossProbe::LastConfirm | LossProbe::Spent) {
            return LossProbe::Spent;
        }
        if self.mode != Mode::Startup
            || !unqueued
            || self.recovery.is_some()
            || self.last_growth == 0
            || self.lost_bytes < (self.delivered / 16).max(2 * self.mtu)
        {
            return LossProbe::None;
        }
        // A rebound covering two 25% growth steps can leave the next
        // measurement almost flat. Require raw delivery near that peak;
        // the max filter alone can hide a real drop in delivery.
        let target = self.rate.saturating_add(self.rate / 4);
        let strong_growth = sample >= target.saturating_add(target / 4);
        let rebound = self.flat_rounds == 1 && strong_growth;
        let sent = self.delivered.saturating_add(self.lost_bytes);
        match self.loss_probe {
            LossProbe::Partial if rebound => LossProbe::Rebound,
            LossProbe::Rebound if sample >= self.rate - self.rate / 8 && sample < target => {
                LossProbe::Confirm
            }
            LossProbe::Confirm if rebound && self.loss_events >= 8 => LossProbe::SecondRebound,
            // A second alternating flight gets at most one more measurement.
            // Require growth beyond the RTT noise margin and enough flight
            // for another 25% step even after accounting for replacements.
            LossProbe::SecondRebound
                if sample.saturating_sub(self.rate) > self.rate / 32
                    && sample <= self.rate.saturating_add(self.rate / 8) =>
            {
                if self.in_flight >= sent.saturating_add(sent / 4) {
                    LossProbe::LastConfirm
                } else {
                    LossProbe::None
                }
            }
            _ if self.flat_rounds == 0
                && !self.measured_growth
                && sample.saturating_sub(self.last_growth) > self.last_growth / 8 =>
            {
                LossProbe::Partial
            }
            // Only the first plateau may fall short of the usual 1/8 rise.
            // Require two lossy flights, a strong lead-in and enough pending
            // data for another half-flight. Don't reset the growth reference.
            LossProbe::Rising
                if !self.measured_growth
                    && self.loss_events >= 8
                    && sample.saturating_sub(self.rate) > self.rate / 32
                    && self.in_flight >= sent.saturating_add(sent / 2) =>
            {
                LossProbe::Partial
            }
            _ if !self.had_plateau && strong_growth && self.loss_events >= 8 => LossProbe::Rising,
            _ => LossProbe::None,
        }
    }

    fn sample_round(&mut self, now: Instant, limited: bool) {
        let span = now.duration_since(self.round_start).max(self.min_rtt);
        let sample = (self.delivered as f64 / span.as_secs_f64()) as u64;
        self.measured_growth = self.mode == Mode::Startup
            && !limited
            && self.last_growth != 0
            && sample >= self.last_growth + self.last_growth / 4;
        let unqueued = !limited && !self.queue_building();
        self.loss_probe = self.startup_loss_probe(sample, unqueued);
        self.loss_before_delay = self.measured_growth
            && unqueued
            && self.lost_bytes >= 2 * self.mtu
            && self.lost_bytes <= self.delivered / 8;
        let delayed = !limited && matches!(self.mode, Mode::ProbeBw(_)) && self.delay_step();
        let refill = self.bdp().min(self.in_flight);
        if let Some(r) = &mut self.recovery {
            // Losing one in eight costs one replacement per seven delivered.
            // Never reserve more than the ordinary upward probe.
            let ratio = if unqueued && self.delivered != 0 && self.lost_bytes >= 2 * self.mtu {
                self.lost_bytes as f64 / self.delivered as f64
            } else {
                0.0
            };
            r.loss_per_delivered = [r.loss_per_delivered[1], ratio.min(0.25)];
            // A stale minimum limits each new flight to less than one
            // current RTT of delivery. Recheck before the peak ages out,
            // rather than increasing the window on congested feedback.
            if delayed
                && self.delivered != 0
                && self.lost_bytes >= (self.delivered / 16).max(2 * self.mtu)
                && sample < self.rate
            {
                r.delayed_rounds = r.delayed_rounds.saturating_add(1);
                if r.delayed_rounds >= 3 && now.duration_since(self.min_at) >= RECHECK_AFTER {
                    self.mode = Mode::ProbeRtt {
                        drained: None,
                        startup: false,
                        refill,
                    };
                    r.delayed_rounds = 0;
                }
            } else {
                r.delayed_rounds = 0;
            }
        }
        self.delivered = 0;
        self.round_start = now;
        self.round_end = self.sent;
        self.loss_events = 0;
        self.lost_bytes = 0;
        if limited && sample <= self.rate {
            return;
        }
        self.rates[self.index] = sample;
        self.index = (self.index + 1) % FILTER;
        self.extra_acked[self.index] = 0;
        self.rate = self.rates.iter().copied().max().unwrap();
        match self.mode {
            Mode::Startup if !limited => {
                self.startup_rtt = self.srtt;
                if self.rate >= self.last_growth + self.last_growth / 4 {
                    self.last_growth = self.rate;
                    self.flat_rounds = 0;
                } else {
                    self.had_plateau = true;
                    self.flat_rounds += 1;
                    if self.flat_rounds >= 3 {
                        self.mode = Mode::Drain;
                    }
                }
            }
            Mode::ProbeBw(i) => self.mode = Mode::ProbeBw((i + 1) % GAINS.len()),
            _ => {}
        }
    }

    pub fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        limited: bool,
        largest: Option<u64>,
    ) {
        let acked = std::mem::take(&mut self.acked);
        // Quinn reports the post-ACK flight, then detects losses. Account
        // for the bytes just delivered so a large ACK batch can't consume
        // the recovery window. The normal cwnd and pacer still cap sends.
        self.in_flight = in_flight.saturating_add(acked);
        if let Some(r) = &mut self.recovery {
            r.window = r.window.max(self.in_flight);
        }
        if acked == 0 {
            return;
        }
        self.drained_at = (in_flight == 0).then_some(now);
        self.delivered += acked;
        let round = largest.is_some_and(|pn| pn > self.round_end);
        if round {
            // Four-packet probes are deliberately limited, not a measurement
            // of the path's delivery capacity.
            self.sample_round(now, limited || matches!(self.mode, Mode::ProbeRtt { .. }));
        }
        self.track_ack_burst(now, acked, limited);
        let bdp = self.bdp();
        match self.mode {
            Mode::ProbeRtt {
                drained: None,
                startup,
                refill,
            } if in_flight <= 4 * self.mtu => {
                if refill != 0 {
                    // A delayed ACK from the old flight must not finish the
                    // recheck before we hear from the refilled flight.
                    self.round_end = self.sent;
                }
                self.mode = Mode::ProbeRtt {
                    drained: Some(now),
                    startup,
                    refill,
                };
                return;
            }
            Mode::ProbeRtt {
                drained: Some(at),
                startup,
                refill,
            } if now.duration_since(at) >= PROBE_TIME && round => {
                self.min_at = now;
                // A quiet connection can reach its first probe before ever
                // filling the pipe. Don't lock it to the handshake rate.
                self.mode = if startup {
                    Mode::Startup
                } else if refill != 0 {
                    // The new RTT can already increase the delivery flight.
                    // Don't stack a gain cycle and pre-drain ACK bursts on it.
                    self.extra_acked.fill(0);
                    Mode::ProbeBw(2)
                } else {
                    Mode::ProbeBw(0)
                };
            }
            Mode::ProbeRtt { .. } => return,
            Mode::Drain if in_flight <= bdp.max(4 * self.mtu) => {
                self.mode = Mode::ProbeBw(rand::random::<usize>() % GAINS.len());
            }
            _ => {}
        }
        let max = 20000 * self.mtu;
        let target = (self.window_budget(bdp.min(max)) + self.headroom()).clamp(4 * self.mtu, max);
        if self.mode == Mode::Startup {
            if self.rate == 0 || self.cwnd < target || self.cwnd < 2 * self.initial_window() {
                self.cwnd = (self.cwnd + acked).min(max);
            }
        } else {
            self.cwnd = (self.cwnd + acked).min(target);
        }
    }

    // Whole-round samples lag a growing flight by one RTT. While Startup is
    // still measuring growth, let ACKs open space up to the startup gain.
    // Don't inflate the measured rate, or give this credit during recovery,
    // a flat round, or once the smoothed RTT shows a queue (> 1/8 RTT).
    fn window_budget(&self, bdp: u64) -> u64 {
        if self.mode == Mode::Startup
            && self.last_growth != 0
            && self.flat_rounds == 0
            && self.recovery.is_none()
            && self.srtt.saturating_sub(self.min_rtt) <= self.min_rtt / 8
        {
            (bdp as f64 * HIGH_GAIN) as u64
        } else {
            2 * bdp
        }
    }

    pub fn window(&self) -> u64 {
        let floor = 4 * self.mtu;
        let recovering = self.recovery.is_some() && matches!(self.mode, Mode::ProbeBw(_));
        let bdp = self.bdp();
        let (replacements, divisor) = self.recovery_budget(bdp);
        let gain = match self.mode {
            Mode::Startup => HIGH_GAIN,
            Mode::Drain => 1.0 / HIGH_GAIN,
            Mode::ProbeBw(0) if recovering => 1.0 + 1.0 / divisor as f64,
            // Drain the extra probe flight, not the pipe. Quinn uses the
            // same window to pace and to cap outstanding bytes for the RTT.
            Mode::ProbeBw(1) if recovering => 1.0,
            Mode::ProbeBw(i) => GAINS[i],
            // Once the path is empty the first new packets can measure it.
            // Don't keep the whole pipe idle waiting for their ACKs, or a
            // single lost probe can restart recovery from just four MTUs.
            Mode::ProbeRtt {
                drained: Some(_),
                refill,
                ..
            } => {
                return refill
                    .min(self.cwnd)
                    .min(self.recovery_limit().unwrap_or(u64::MAX))
                    .max(floor);
            }
            Mode::ProbeRtt { .. } => return floor,
        };
        // Quinn's pacer refills at 1.25 * window / srtt.
        let mut window = self.cwnd;
        if self.rate != 0 && (self.mode != Mode::Startup || self.last_growth != 0) {
            let rate = (self.rate as f64 * gain).max(65536.0);
            let paced = (rate * self.srtt.as_secs_f64() / 1.25) as u64;
            let required = if self.mode == Mode::Drain {
                0
            } else {
                (bdp as f64 * gain.min(1.25)) as u64
            };
            // Keep the low-gain phase free to drain. Never allow more than
            // 100 ms of burst credit in ProbeBw.
            let mut room = self.headroom();
            if matches!(self.mode, Mode::ProbeBw(i) if i != 1) {
                let burst = self.extra_acked.iter().copied().max().unwrap();
                room = room.max(burst.min(self.rate / 10));
            }
            let mut limit = paced.max(required).saturating_add(room);
            if recovering {
                // BDP counts delivered bytes, whereas Quinn's flight includes
                // replacements. Keep room for those even during probe-down.
                limit = limit.saturating_add(replacements);
                // Probe gain, queue-inflated srtt and ACK bursts must share
                // the same spare capacity. Retain scheduler headroom on LAN.
                let spare = (bdp / divisor).max(self.headroom());
                limit = limit.min(bdp.saturating_add(spare));
            }
            // During startup do not reduce the initial flight on the basis
            // of a partial round (e.g. the small authentication response).
            window = window.min(if self.mode == Mode::Startup {
                limit
                    .max(self.window_budget(bdp))
                    .max(2 * self.initial_window())
            } else {
                limit
            });
        }
        if let Some(limit) = self.recovery_limit() {
            window = window.min(limit);
        }
        window.max(floor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_bulk_ack_is_not_an_expired_rtt_sample() {
        let start = Instant::now();
        let mut cc = Bbr::new(start, 1200);
        let rtt = Duration::from_millis(80);
        let now = start + rtt;
        cc.on_sent(40);
        cc.on_ack(now, start, 30 * 1200, rtt);
        cc.on_end_acks(now, 10 * 1200, false, Some(30));
        assert_eq!(cc.mode, Mode::Startup);
        assert!(cc.window() > 32 * 1200);
        let expired = now + EXPIRY;
        cc.on_ack(expired, expired - rtt, 1200, rtt);
        cc.on_end_acks(expired, 0, false, Some(41));
        assert_eq!(cc.window(), 4 * 1200);
        let end = expired + PROBE_TIME;
        cc.on_sent(44);
        cc.on_ack(end, end - rtt, 1200, rtt);
        cc.on_end_acks(end, 0, false, Some(43));
        assert_eq!(cc.mode, Mode::Startup);
        assert!(cc.window() >= cc.initial_window());
    }

    #[test]
    fn resume_after_idle_refreshes_rtt_without_a_second_drain() {
        let start = Instant::now();
        let rtt = Duration::from_millis(230);
        let mut cc = Bbr::new(start, 1200);
        cc.on_sent(1);
        cc.on_ack(start + rtt, start, 1200, rtt);
        cc.on_end_acks(start + rtt, 0, true, Some(1));
        let now = start + rtt + EXPIRY;
        let mut delayed = cc.clone();
        delayed.on_ack(now, start + rtt, 1200, rtt);
        assert_eq!(delayed.window(), 4 * 1200);
        cc.on_sent(2);
        cc.on_ack(now, now - rtt, 1200, rtt);
        cc.on_end_acks(now, 0, true, Some(2));
        assert_eq!(cc.min_at, now);
        assert_eq!(cc.mode, Mode::Startup);
        assert!(cc.window() >= cc.initial_window());
    }

    #[test]
    fn empty_flight_can_confirm_the_minimum_before_expiry() {
        let start = Instant::now();
        let rtt = Duration::from_millis(240);
        let mut cc = Bbr::new(start, 1200);
        cc.mode = Mode::ProbeBw(2);
        cc.min_rtt = rtt;
        let drained = start + EXPIRY - 2 * rtt;
        cc.on_ack(drained, drained - rtt, 1200, rtt);
        cc.on_end_acks(drained, 0, true, Some(1));
        let mut stale = cc.clone();
        let mut queued = cc.clone();
        let now = drained + rtt + Duration::from_millis(1);
        cc.on_ack(now, drained, 1200, rtt);
        assert_eq!(cc.min_at, now);
        assert_eq!(cc.min_rtt, rtt);
        stale.on_ack(now, drained - Duration::from_millis(1), 1200, rtt);
        queued.on_ack(now + rtt / 8, drained, 1200, rtt);
        for sender in [&mut cc, &mut stale, &mut queued] {
            let end = start + EXPIRY;
            sender.on_end_acks(end - rtt / 2, 100_000, false, None);
            sender.on_ack(end, end - rtt, 1200, rtt);
        }
        assert!(matches!(cc.mode, Mode::ProbeBw(_)));
        assert!(matches!(stale.mode, Mode::ProbeRtt { .. }));
        assert!(matches!(queued.mode, Mode::ProbeRtt { .. }));
    }

    #[test]
    fn steady_state_probe_does_not_restart_startup() {
        let start = Instant::now();
        let mut cc = Bbr::new(start, 1200);
        cc.mode = Mode::ProbeBw(3);
        let rtt = Duration::from_millis(230);
        cc.min_rtt = rtt;
        cc.rate = 1_000_000;
        let now = start + EXPIRY;
        cc.on_sent(50);
        cc.on_ack(now, now - rtt, 1200, rtt);
        cc.on_end_acks(now, 0, false, Some(48));
        assert_eq!(cc.window(), 4 * 1200);
        cc.on_sent(52);
        cc.on_ack(now + rtt, now, 1200, rtt);
        cc.on_end_acks(now + rtt, 0, false, Some(51));
        assert_eq!(cc.mode, Mode::ProbeBw(0));
        assert_eq!(cc.rate, 1_000_000);
    }

    #[test]
    fn bound_the_window_and_recover_after_congestion() {
        let start = Instant::now();
        let mut cc = Bbr::new(start, 1200);
        cc.on_mtu_update(1452);
        assert_eq!(cc.initial_window(), 32 * 1452);
        cc.in_flight = cc.cwnd;
        cc.on_loss(start, start, false, 0);
        assert!(cc.window() < cc.initial_window());
        let later = start + Duration::from_millis(10);
        cc.on_ack(
            later,
            later - Duration::from_millis(1),
            1452,
            Duration::from_millis(1),
        );
        assert_eq!(cc.window(), cc.initial_window());
        cc.on_loss(later, later, true, 1452);
        assert_eq!(cc.window(), 4 * 1452);
    }

    #[test]
    fn startup_credit_requires_growth_without_a_queue_or_recovery() {
        let start = Instant::now();
        let mut cc = Bbr::new(start, 1200);
        let rtt = Duration::from_millis(200);
        cc.srtt = rtt;
        cc.min_rtt = rtt;
        cc.delivered = 100_000;
        cc.sample_round(start + rtt, false);
        cc.cwnd = 200_000;
        let now = start + rtt + rtt / 4;
        cc.on_ack(now, now - rtt, 40_000, rtt);
        cc.on_end_acks(now, 160_000, false, None);
        assert_eq!(cc.rate, 500_000);
        assert_eq!(cc.window(), 240_000);
        cc.cwnd = 400_000;
        assert_eq!(cc.window(), (100_000.0 * HIGH_GAIN) as u64);
        cc.srtt = rtt + rtt / 4;
        assert_eq!(cc.window_budget(cc.bdp()), 200_000);
        cc.srtt = rtt;
        cc.on_loss(now, start, false, 0);
        assert_eq!(cc.window_budget(cc.bdp()), 200_000);
        cc.recovery = None;
        cc.sample_round(start + rtt * 2, false);
        assert_eq!(cc.flat_rounds, 1);
        assert_eq!(cc.window_budget(cc.bdp()), 200_000);
    }

    #[test]
    fn startup_distinguishes_sparse_losses_from_sustained_congestion() {
        let now = Instant::now();
        let mut cc = Bbr::new(now, 1200);
        cc.in_flight = 100 * cc.mtu;
        for _ in 0..7 {
            cc.on_loss(now, now, false, cc.mtu);
        }
        assert_eq!(cc.mode, Mode::Startup);
        assert!(cc.recovery.is_none());
        cc.sample_round(now + Duration::from_millis(230), true);
        cc.on_loss(now, now, false, cc.mtu);
        assert_eq!(cc.mode, Mode::Startup);
        for _ in 0..7 {
            cc.on_loss(now, now, false, cc.mtu);
        }
        assert_eq!(cc.mode, Mode::Drain);
        assert!(cc.recovery.is_some());
        let mut cc = Bbr::new(now, 1200);
        cc.on_loss(now, now, false, cc.initial_window() / 4);
        assert_eq!(cc.mode, Mode::Drain);
    }

    #[test]
    fn startup_drains_on_repeated_loss_with_queue_growth() {
        let now = Instant::now();
        let mut cc = Bbr::new(now, 1200);
        cc.rate = 2_000_000;
        cc.min_rtt = Duration::from_millis(240);
        cc.srtt = Duration::from_millis(244);
        cc.in_flight = 800_000;
        cc.on_loss(now, now, false, cc.mtu);
        cc.on_loss(now, now, false, cc.mtu);
        assert_eq!(cc.mode, Mode::Startup);
        cc.srtt = Duration::from_millis(255);
        cc.on_loss(now, now, false, cc.mtu);
        assert_eq!(cc.mode, Mode::Drain);
        assert!(cc.recovery.is_some());
    }

    #[test]
    fn startup_keeps_growing_through_sparse_loss_and_a_small_rtt_offset() {
        let now = Instant::now();
        let mut cc = Bbr::new(now, 1200);
        cc.min_rtt = Duration::from_millis(240);
        cc.srtt = Duration::from_millis(256);
        cc.delivered = 120_000;
        cc.sample_round(now + cc.srtt, false);
        cc.in_flight = 180_000;
        let t = now + cc.srtt;
        cc.on_loss(t, now, false, cc.mtu);
        cc.on_loss(t, now, false, cc.mtu);
        assert_eq!(cc.mode, Mode::Startup);
        let mut flat = cc.clone();
        flat.flat_rounds = 1;
        flat.on_loss(t, now, false, cc.mtu);
        assert_eq!(flat.mode, Mode::Drain);
        let mut queued = cc.clone();
        queued.srtt = Duration::from_millis(266);
        queued.on_loss(t, now, false, cc.mtu);
        assert_eq!(queued.mode, Mode::Drain);
        let mut elevated = cc.clone();
        elevated.srtt = Duration::from_millis(280);
        elevated.startup_rtt = elevated.srtt;
        elevated.on_loss(t, now, false, cc.mtu);
        assert_eq!(elevated.mode, Mode::Drain);
        cc.on_loss(t, now, false, 2 * cc.mtu);
        assert_eq!(cc.mode, Mode::Drain);
    }

    #[test]
    fn startup_probes_through_moderate_loss_only_on_measured_growth() {
        let start = Instant::now();
        let mut cc = Bbr::new(start, 1200);
        let rtt = Duration::from_millis(252);
        cc.min_rtt = Duration::from_millis(240);
        cc.srtt = rtt;
        cc.in_flight = 216_000;
        let losses = |sender: &mut Bbr, now: Instant| {
            for _ in 0..8 {
                sender.on_loss(now, now - rtt, false, sender.mtu);
            }
        };
        cc.delivered = 80_000;
        cc.sample_round(start + rtt, false);
        cc.delivered = 126_000;
        let now = start + 2 * rtt;
        cc.sample_round(now, false);
        let mut queued = cc.clone();
        queued.srtt += Duration::from_millis(12);
        losses(&mut queued, now);
        assert_eq!(queued.mode, Mode::Drain);
        for limited in [false, true] {
            let mut stale = cc.clone();
            stale.delivered = 100_000;
            stale.sample_round(now + rtt, limited);
            losses(&mut stale, now + rtt);
            assert_eq!(stale.mode, Mode::Drain);
        }
        losses(&mut cc, now);
        assert_eq!(cc.mode, Mode::Startup);
        assert_eq!(cc.rate, 500_000);
        assert!(cc.recovery.is_none());
        cc.on_loss(now, now - rtt, false, 4 * cc.mtu);
        assert_eq!(cc.mode, Mode::Drain);
        assert!(cc.recovery.is_some());
    }

    #[test]
    fn startup_allows_one_small_delay_step_only_if_loss_predates_it() {
        let start = Instant::now();
        let rtt = Duration::from_millis(290);
        let mut cc = Bbr::new(start, 1200);
        cc.min_rtt = rtt;
        cc.srtt = rtt + Duration::from_millis(2);
        cc.in_flight = 240_000;
        cc.delivered = 80_000;
        cc.sample_round(start + rtt, false);
        cc.delivered = 120_000;
        let now = start + rtt * 2;
        let lose = |sender: &mut Bbr, at: Instant| {
            for _ in 0..8 {
                sender.on_loss(at, at - rtt, false, sender.mtu);
            }
        };
        // Loss that begins with the delay increase may be queue overflow.
        let mut clean = cc.clone();
        clean.sample_round(now, false);
        clean.srtt += Duration::from_millis(12);
        lose(&mut clean, now);
        assert_eq!(clean.mode, Mode::Drain);

        cc.on_loss(now, start, false, 4 * cc.mtu);
        cc.sample_round(now, false);
        let mut steep = cc.clone();
        steep.srtt += Duration::from_millis(20);
        lose(&mut steep, now);
        assert_eq!(steep.mode, Mode::Drain);

        cc.srtt += Duration::from_millis(12);
        lose(&mut cc, now);
        assert_eq!(cc.mode, Mode::Startup);
        cc.delivered = 185_000;
        cc.sample_round(now + rtt, false);
        cc.srtt += Duration::from_millis(12);
        lose(&mut cc, now + rtt);
        assert_eq!(cc.mode, Mode::Drain);
    }

    #[test]
    fn growing_startup_tolerates_loss_only_while_the_path_is_not_queued() {
        let start = Instant::now();
        let rtt = Duration::from_millis(240);
        let mut cc = Bbr::new(start, 1200);
        cc.min_rtt = rtt;
        cc.srtt = rtt;
        cc.delivered = 120_000;
        cc.sample_round(start + rtt, false);
        cc.in_flight = 120_000;
        for _ in 0..12 {
            cc.on_loss(start + rtt, start, false, cc.mtu);
        }
        assert_eq!(cc.mode, Mode::Startup);
        let mut flat = cc.clone();
        flat.flat_rounds = 1;
        flat.on_loss(start + rtt, start, false, cc.mtu);
        assert_eq!(flat.mode, Mode::Drain);
        let mut depleted = cc.clone();
        depleted.on_loss(start + rtt, start, false, 13 * cc.mtu);
        assert_eq!(depleted.mode, Mode::Drain);
        cc.srtt = rtt + Duration::from_millis(12);
        cc.on_loss(start + rtt, start, false, cc.mtu);
        assert_eq!(cc.mode, Mode::Drain);
    }

    #[test]
    fn startup_tolerates_one_partial_growth_round_without_queueing() {
        let start = Instant::now();
        let rtt = Duration::from_millis(240);
        let mut cc = Bbr::new(start, 1200);
        cc.min_rtt = rtt;
        cc.srtt = rtt;
        cc.in_flight = 180_000;
        cc.delivered = 80_000;
        cc.sample_round(start + rtt, false);
        cc.delivered = 96_000; // 20% growth, short of the 25% startup threshold.
        let now = start + 2 * rtt;
        cc.sample_round(now, false);
        assert_eq!(cc.flat_rounds, 1);
        let mut queued = cc.clone();
        queued.srtt += Duration::from_millis(10);
        let mut depleted = cc.clone();
        depleted.on_loss(now, start, false, cc.in_flight / 4);
        assert_eq!(depleted.mode, Mode::Drain);
        for _ in 0..8 {
            cc.on_loss(now, start, false, cc.mtu);
            queued.on_loss(now, start, false, queued.mtu);
        }
        assert_eq!(queued.mode, Mode::Drain);
        assert_eq!(cc.mode, Mode::Startup);
        // Do not reset the full-bandwidth test or grant a second reprieve.
        cc.delivered = 96_000;
        cc.sample_round(now + rtt, false);
        assert_eq!(cc.flat_rounds, 2);
        for _ in 0..8 {
            cc.on_loss(now + rtt, now, false, cc.mtu);
        }
        assert_eq!(cc.mode, Mode::Drain);
    }

    fn lossy_round(cc: &mut Bbr, delivered: u64) {
        cc.delivered = delivered;
        cc.lost_bytes = delivered / 5; // one loss per five deliveries
        cc.sample_round(cc.round_start + cc.min_rtt, false);
    }

    fn eight_losses(cc: &mut Bbr) {
        for _ in 0..8 {
            cc.on_loss(cc.round_start, cc.round_start - cc.min_rtt, false, cc.mtu);
        }
    }

    fn startup_trace(samples: [u64; 3]) -> Bbr {
        let mut cc = Bbr::new(Instant::now(), 1452);
        cc.min_rtt = Duration::from_millis(240);
        cc.srtt = Duration::from_millis(242);
        cc.in_flight = 378_000;
        for delivered in samples {
            lossy_round(&mut cc, delivered);
        }
        cc
    }

    fn first_rise_sender(reference: u64, events: u32) -> Bbr {
        let mut cc = Bbr::new(Instant::now(), 1452);
        cc.min_rtt = Duration::from_millis(240);
        cc.srtt = Duration::from_millis(242);
        lossy_round(&mut cc, 40_000);
        cc.loss_events = events;
        lossy_round(&mut cc, reference * 24 / 100);
        cc
    }

    #[test]
    fn startup_first_rise_replays_three_early_exits() {
        // Pulse B3, Guard A3 and Control B3. Normalize rates to 240 ms;
        // keep the two flights and the cumulative loss at callback eight.
        let cases = [
            (319513, 358934, 18, 29008, 210540, 201828, 11616),
            (325475, 336554, 17, 27524, 203255, 188699, 11616),
            (323387, 344511, 17, 27492, 204476, 192968, 11566),
        ];
        let modes = cases.map(|(base, rate, count, lost, flight, gate, total)| {
            let mut cc = first_rise_sender(base, 11);
            cc.in_flight = flight;
            cc.loss_events = count;
            cc.lost_bytes = lost;
            cc.delivered = rate * 24 / 100;
            cc.sample_round(cc.round_start + cc.min_rtt, false);
            assert_eq!(cc.flat_rounds, 1);
            assert!(cc.rate - cc.last_growth <= cc.last_growth / 8);
            assert_eq!(cc.window_budget(cc.bdp()), 2 * cc.bdp());
            cc.in_flight = gate;
            let now = cc.round_start;
            cc.on_loss(now, now - cc.min_rtt, false, total - 7 * cc.mtu);
            for _ in 0..7 {
                cc.on_loss(now, now - cc.min_rtt, false, cc.mtu);
            }
            cc.mode
        });
        assert_eq!(modes, [Mode::Startup; 3]);
    }

    fn first_rise_plateau() -> Bbr {
        let mut cc = first_rise_sender(320_000, 11);
        cc.in_flight = 200_000;
        cc.loss_events = 18;
        lossy_round(&mut cc, 84_000); // +9.375%, below the usual partial growth test.
        eight_losses(&mut cc);
        assert_eq!(cc.mode, Mode::Startup);
        assert!(cc.recovery.is_none());
        cc
    }

    #[test]
    fn startup_first_rise_requires_two_lossy_rounds_and_pending_data() {
        let mut cc = first_rise_sender(320_000, 11);
        cc.in_flight = 200_000;
        cc.loss_events = 18;
        let mut sparse = cc.clone();
        sparse.loss_events = 7;
        let mut small = cc.clone();
        small.in_flight = 130_000;
        let mut queued = cc.clone();
        queued.srtt += Duration::from_millis(9);
        let mut quiet = cc.clone();
        quiet.loss_events = 0;
        quiet.delivered = 84_000;
        quiet.sample_round(quiet.round_start + quiet.min_rtt, false);
        eight_losses(&mut quiet);
        assert_eq!(quiet.mode, Mode::Drain);
        let mut limited = cc.clone();
        limited.delivered = 84_000;
        limited.lost_bytes = 16_800;
        limited.sample_round(limited.round_start + limited.min_rtt, true);
        assert!(limited.loss_probe == LossProbe::None);
        let mut weak = first_rise_sender(240_000, 11); // preceding rise below 1.5625x
        weak.in_flight = 200_000;
        weak.loss_events = 18;
        let mut isolated = first_rise_sender(320_000, 7);
        isolated.in_flight = 200_000;
        isolated.loss_events = 18;
        for (mut sender, delivered) in [
            (cc.clone(), 79_200), // exactly 1/32
            (cc, 75_000),         // falling delivery despite a retained peak
            (sparse, 84_000),
            (small, 84_000),
            (queued, 84_000),
            (weak, 63_000),
            (isolated, 84_000),
        ] {
            lossy_round(&mut sender, delivered);
            sender.srtt = Duration::from_millis(242);
            eight_losses(&mut sender);
            assert_eq!(sender.mode, Mode::Drain);
        }
    }

    #[test]
    fn startup_first_rise_expires_and_cannot_rearm() {
        let mut cc = first_rise_plateau();
        let mut flat = cc.clone();
        lossy_round(&mut flat, 84_000);
        assert_eq!(flat.flat_rounds, 2);
        eight_losses(&mut flat);
        assert_eq!(flat.mode, Mode::Drain);

        // A real rebound can still use the existing rebound confirmation.
        let mut rebound = cc.clone();
        lossy_round(&mut rebound, 150_000);
        lossy_round(&mut rebound, 150_000);
        eight_losses(&mut rebound);
        assert_eq!(rebound.mode, Mode::Startup);
        assert!(rebound.loss_probe == LossProbe::Confirm);

        // Genuine growth resets the flat counter, not the first-rise allowance.
        cc.in_flight = 500_000;
        for delivered in [120_000, 216_000, 226_800] {
            cc.loss_events = 18;
            lossy_round(&mut cc, delivered);
        }
        assert_eq!(cc.flat_rounds, 1);
        eight_losses(&mut cc);
        assert_eq!(cc.mode, Mode::Drain);
    }

    #[test]
    fn startup_first_rise_honors_congestion_and_guard_trace() {
        let mut cc = first_rise_plateau();
        let now = cc.round_start;
        let mut ecn = cc.clone();
        ecn.on_loss(now, now - cc.min_rtt, false, 0);
        assert!(ecn.recovery.is_some());
        let mut persistent = cc.clone();
        persistent.on_loss(now, now - cc.min_rtt, true, cc.mtu);
        assert_eq!(persistent.cwnd, 4 * cc.mtu);
        let mut depleted = cc.clone();
        depleted.on_loss(
            now,
            now - cc.min_rtt,
            false,
            cc.in_flight / 4 - cc.lost_bytes,
        );
        assert_eq!(depleted.mode, Mode::Drain);
        cc.srtt = cc.min_rtt + Duration::from_micros(8984);
        cc.on_loss(now, now - cc.min_rtt, false, cc.mtu);
        assert_eq!(cc.mode, Mode::Drain);

        // Guard A1: replay the two observed decisions, not intermediate ACKs.
        let mut guard = second_rebound([309792, 352327, 707116, 681818, 1223711]);
        guard.in_flight = 635_858;
        lossy_round(&mut guard, 1_334_845 * 24 / 100);
        assert!(guard.loss_probe == LossProbe::LastConfirm);
        guard.srtt = guard.min_rtt + Duration::from_micros(2031);
        guard.in_flight = 680_892;
        ten_losses(&mut guard, 14_520);
        assert_eq!(guard.mode, Mode::Startup);
        guard.srtt = guard.min_rtt + Duration::from_micros(8984);
        guard.in_flight = 696_924;
        guard.loss_events = 28;
        guard.lost_bytes = 42_097 - guard.mtu;
        let at = guard.round_start + Duration::from_micros(87_480);
        guard.on_loss(at, at - guard.min_rtt, false, guard.mtu);
        assert_eq!(guard.mode, Mode::Drain);
        assert!(guard.recovery.is_some());
    }

    #[test]
    fn startup_high_loss_rebound_checks_one_more_delivery_round() {
        // Approximate the two slow traces with 240 ms delivery rounds.
        // These are raw samples for the test, not reconstructed ACKs.
        for (samples, level) in [
            ([77_000, 92_300, 182_100], 182_100),
            ([76_800, 95_750, 179_500], 181_650),
        ] {
            let mut cc = startup_trace(samples);
            assert_eq!(cc.flat_rounds, 0);
            lossy_round(&mut cc, level);
            let peak = cc.rate;
            eight_losses(&mut cc);
            assert_eq!(cc.mode, Mode::Startup);
            assert!(cc.recovery.is_none());
            assert_eq!(cc.rate, peak);
            assert_eq!(cc.flat_rounds, 1);
            assert_eq!(cc.window_budget(cc.bdp()), 2 * cc.bdp());

            let mut next = cc.clone();
            lossy_round(&mut next, 311_200);
            assert_eq!(next.mode, Mode::Startup);
            assert_eq!(next.flat_rounds, 0);
            assert!(next.rate > peak);
            lossy_round(&mut cc, level);
            eight_losses(&mut cc);
            assert_eq!(cc.mode, Mode::Drain);
        }
    }

    #[test]
    fn startup_high_loss_rebound_preserves_congestion_signals() {
        let cc = startup_trace([77_000, 92_300, 182_100]);
        let mut decline = cc.clone();
        lossy_round(&mut decline, 150_000);
        assert_eq!(decline.rate, cc.rate); // filtered peak masks the fall
        let mut limited = cc.clone();
        limited.sample_round(limited.round_start + limited.min_rtt, true);
        lossy_round(&mut limited, 182_100);
        let mut quiet = cc.clone();
        quiet.delivered = 182_100;
        quiet.sample_round(quiet.round_start + quiet.min_rtt, false);
        let mut smaller = startup_trace([77_000, 92_300, 128_000]);
        lossy_round(&mut smaller, 128_000);
        let mut queued = cc.clone();
        lossy_round(&mut queued, 182_100);
        let mut depleted = queued.clone();
        queued.srtt += Duration::from_millis(12);
        for mut sender in [decline, limited, quiet, smaller, queued] {
            eight_losses(&mut sender);
            assert_eq!(sender.mode, Mode::Drain);
            assert!(sender.recovery.is_some());
        }
        let now = depleted.round_start;
        let mut ecn = depleted.clone();
        ecn.on_loss(now, now - ecn.srtt, false, 0);
        assert!(ecn.recovery.is_some());
        depleted.on_loss(now, now - depleted.srtt, false, depleted.in_flight / 4);
        assert_eq!(depleted.mode, Mode::Drain);
    }

    fn second_rebound(rates: [u64; 5]) -> Bbr {
        // Normalize the observed raw bytes/s to 240 ms delivery rounds.
        let [a, b, c, level, rebound] = rates.map(|rate| rate * 24 / 100);
        let mut cc = startup_trace([a, b, c]);
        lossy_round(&mut cc, level);
        eight_losses(&mut cc);
        lossy_round(&mut cc, rebound);
        cc
    }

    fn ten_losses(cc: &mut Bbr, total: u64) {
        for _ in 0..9 {
            cc.on_loss(cc.round_start, cc.round_start - cc.min_rtt, false, cc.mtu);
        }
        let last = total - cc.lost_bytes;
        cc.on_loss(cc.round_start, cc.round_start - cc.min_rtt, false, last);
    }

    #[test]
    fn startup_second_plateau_replays_four_tenth_losses() {
        // Fixed A1/B1 and pulse A1/B2: throughput samples, pre-ACK flight
        // at the second plateau, flight and cumulative loss at callback ten.
        let cases = [
            (
                [314667, 388848, 730213, 729343, 1291289],
                1351534,
                657738,
                708558,
                14520,
            ),
            (
                [314212, 385867, 720827, 732562, 1278699],
                1336892,
                647526,
                693990,
                14520,
            ),
            (
                [309696, 374132, 734820, 720348, 1261957],
                1332139,
                661968,
                704112,
                14508,
            ),
            (
                [310723, 358440, 692523, 690093, 1182969],
                1249850,
                612726,
                664998,
                14520,
            ),
        ];
        let modes = cases.map(|(rates, level, flight, at_loss, lost)| {
            let mut cc = second_rebound(rates);
            cc.in_flight = flight;
            lossy_round(&mut cc, level * 24 / 100);
            let peak = cc.rate;
            assert_eq!(cc.flat_rounds, 1);
            assert_eq!(cc.window_budget(cc.bdp()), 2 * cc.bdp());
            cc.in_flight = at_loss;
            assert!(9 * cc.mtu <= at_loss / 50 && lost > at_loss / 50);
            ten_losses(&mut cc, lost);
            assert_eq!(cc.rate, peak);
            cc.mode
        });
        assert_eq!(modes, [Mode::Startup; 4]);
    }

    #[test]
    fn startup_second_plateau_requires_growth_and_pending_data() {
        let rates = [320_000, 380_000, 720_000, 720_000, 1_250_000];
        let mut cc = second_rebound(rates);
        cc.in_flight = 700_000;
        let mut small_flight = cc.clone();
        small_flight.in_flight = 405_000;
        let mut limited = cc.clone();
        limited.sample_round(limited.round_start + limited.min_rtt, true);
        let mut queued = cc.clone();
        queued.srtt += Duration::from_millis(12);
        let mut weak = second_rebound([320_000, 380_000, 720_000, 720_000, 1_000_000]);
        weak.in_flight = 700_000;
        for (mut sender, delivered) in [
            (cc.clone(), 290_000), // falling raw delivery, unchanged filtered peak
            (cc, 303_000),         // 1% is within the noise margin
            (small_flight, 315_000),
            (limited, 315_000),
            (queued, 315_000),
            (weak, 252_000),
        ] {
            lossy_round(&mut sender, delivered);
            sender.srtt = Duration::from_millis(242);
            sender.in_flight = 700_000;
            ten_losses(&mut sender, 14_520);
            assert_eq!(sender.mode, Mode::Drain);
            assert!(sender.recovery.is_some());
        }
    }

    #[test]
    fn startup_second_plateau_is_bounded_and_honors_congestion() {
        let mut cc = second_rebound([320_000, 380_000, 720_000, 720_000, 1_250_000]);
        cc.in_flight = 700_000;
        lossy_round(&mut cc, 315_000);
        ten_losses(&mut cc, 14_520);
        assert_eq!(cc.mode, Mode::Startup);
        assert!(cc.recovery.is_none());
        assert_eq!(cc.flat_rounds, 1);
        let now = cc.round_start;
        let mut queued = cc.clone();
        queued.srtt += Duration::from_millis(12);
        queued.on_loss(now, now - queued.min_rtt, false, queued.mtu);
        assert_eq!(queued.mode, Mode::Drain);
        let mut depleted = cc.clone();
        depleted.on_loss(
            now,
            now - depleted.min_rtt,
            false,
            cc.in_flight / 4 - cc.lost_bytes,
        );
        assert_eq!(depleted.mode, Mode::Drain);
        let mut ecn = cc.clone();
        ecn.on_loss(now, now - ecn.min_rtt, false, 0);
        assert!(ecn.recovery.is_some());
        let mut persistent = cc.clone();
        persistent.on_loss(now, now - cc.min_rtt, true, cc.mtu);
        assert_eq!(persistent.cwnd, 4 * cc.mtu);

        let mut flat = cc.clone();
        lossy_round(&mut flat, 315_000);
        ten_losses(&mut flat, 14_520);
        assert_eq!(flat.mode, Mode::Drain);

        // Real growth resumes Startup, but another partial / rebound / flat
        // sequence cannot rearm this connection's confirmation allowance.
        lossy_round(&mut cc, 500_000);
        assert_eq!(cc.flat_rounds, 0);
        assert_eq!(cc.mode, Mode::Startup);
        for delivered in [600_000, 1_000_000, 1_000_000] {
            lossy_round(&mut cc, delivered);
        }
        ten_losses(&mut cc, 14_520);
        assert_eq!(cc.mode, Mode::Drain);
    }

    #[test]
    fn sustained_delay_and_loss_recheck_only_after_draining() {
        let start = Instant::now();
        let mut cc = Bbr::new(start, 1200);
        let rtt = Duration::from_millis(352);
        cc.srtt = rtt;
        cc.min_rtt = Duration::from_millis(240);
        cc.mode = Mode::ProbeBw(2);
        cc.rate = 2_000_000;
        cc.rates[0] = cc.rate;
        cc.index = 1;
        cc.in_flight = 360_000;
        cc.cwnd = 960_000;
        let mut now = start + Duration::from_secs(4);
        let sample = |sender: &mut Bbr, t: Instant, limited: bool| {
            sender.on_loss(t, t - rtt, false, 60_000);
            sender.delivered = 300_000;
            sender.sample_round(t, limited);
        };
        for _ in 0..2 {
            now += rtt;
            sample(&mut cc, now, false);
            assert!(matches!(cc.mode, Mode::ProbeBw(_)));
        }
        let mut idle = cc.clone();
        sample(&mut idle, now + rtt, true);
        sample(&mut idle, now + 2 * rtt, false);
        assert!(matches!(idle.mode, Mode::ProbeBw(_)));
        let mut recent = cc.clone();
        recent.min_at = now;
        sample(&mut recent, now + rtt, false);
        assert!(matches!(recent.mode, Mode::ProbeBw(_)));
        let mut transient = cc.clone();
        transient.srtt = Duration::from_millis(252);
        sample(&mut transient, now + rtt, false);
        assert!(matches!(transient.mode, Mode::ProbeBw(_)));
        now += rtt;
        sample(&mut cc, now, false);
        assert_eq!(cc.window(), 4 * cc.mtu);
        cc.extra_acked[0] = 72_000;
        cc.on_sent(50);
        cc.on_ack(now, now - rtt, cc.mtu, rtt);
        cc.on_end_acks(now, 3 * cc.mtu, false, None);
        assert_eq!(cc.window(), cc.recovery_limit().unwrap());
        let mut recovered = cc.clone();
        recovered.recovery = None;
        assert_eq!(recovered.window(), 360_000); // pre-drain flight, not the larger BDP

        // Packet 50 was sent before draining but its ACK outlasts the hold.
        cc.on_sent(51);
        cc.on_ack(now + PROBE_TIME, now + PROBE_TIME - rtt, cc.mtu, rtt);
        cc.on_end_acks(now + PROBE_TIME, 2 * cc.mtu, false, Some(50));
        assert!(matches!(cc.mode, Mode::ProbeRtt { .. }));
        assert_eq!(cc.min_rtt, Duration::from_millis(240));
        let mut delayed = cc.clone();
        delayed.on_ack(now + 2 * rtt, now, cc.mtu, rtt);
        assert_eq!(delayed.min_rtt, rtt);
        let mut drained = cc.clone();
        drained.on_ack(now + cc.min_rtt, now, cc.mtu, rtt);
        assert_eq!(drained.min_rtt, cc.min_rtt);
        cc.on_ack(now + rtt, now, cc.mtu, rtt);
        cc.on_end_acks(now + rtt, cc.mtu, false, Some(51));
        assert_eq!(cc.min_rtt, rtt);
        assert_eq!(cc.mode, Mode::ProbeBw(2));
        assert_eq!(cc.extra_acked, [0; FILTER]);
        assert_eq!(cc.rate, 2_000_000);
    }

    #[test]
    fn delay_recheck_refills_only_after_drain_and_respects_loss() {
        let start = Instant::now();
        let mut cc = Bbr::new(start, 1200);
        let rtt = Duration::from_millis(352);
        cc.min_rtt = Duration::from_millis(240);
        cc.srtt = rtt;
        cc.rate = 2_000_000;
        cc.rates[0] = cc.rate;
        cc.index = 1;
        cc.cwnd = 2 * cc.bdp();
        cc.in_flight = 650_000;
        cc.mode = Mode::ProbeBw(2);
        let mut now = start + Duration::from_secs(3);
        for _ in 0..3 {
            now += rtt;
            cc.on_loss(now, now - rtt, false, 50_000);
            cc.delivered = 400_000;
            cc.sample_round(now, false);
        }
        cc.on_ack(now, now - rtt, cc.mtu, rtt);
        cc.on_end_acks(now, 5 * cc.mtu, false, None);
        assert_eq!(cc.window(), 4 * cc.mtu);
        let drained = now + rtt;
        cc.on_ack(drained, now, cc.mtu, rtt);
        cc.on_end_acks(drained, 3 * cc.mtu, false, None);
        assert_eq!(cc.window(), cc.bdp());
        assert_eq!(cc.min_rtt, Duration::from_millis(240));
        // A lost probe still counts against the recovery limit, without
        // restarting the sender from the tiny post-drain flight.
        cc.on_loss(drained, now, false, 60_000);
        assert_eq!(Some(cc.window()), cc.recovery_limit());
        assert!(cc.window() > cc.initial_window());
        let mut marked = cc.clone();
        marked.on_loss(drained, now, false, 0);
        assert_eq!(marked.window(), 4 * cc.mtu);
        cc.on_loss(drained, now, true, cc.mtu);
        assert_eq!(cc.window(), 4 * cc.mtu);
        assert_eq!(cc.mode, Mode::Startup);
    }

    #[test]
    fn recovery_shares_probe_budget_with_ack_bursts() {
        let start = Instant::now();
        let mut cc = Bbr::new(start, 1200);
        let rtt = Duration::from_millis(240);
        cc.min_rtt = rtt;
        cc.srtt = rtt;
        cc.rate = 3_000_000;
        cc.mode = Mode::ProbeBw(0);
        cc.cwnd = 2 * cc.bdp();
        cc.in_flight = cc.bdp();
        cc.extra_acked[0] = 180_000;
        let normal = cc.window();
        cc.on_loss(start, start, false, cc.mtu);
        let sent = start + rtt / 2;
        cc.on_loss(start + rtt, sent, false, cc.mtu);
        cc.on_ack(sent + rtt, sent, 2 * cc.mtu + 80_000, rtt);
        assert_eq!(cc.recovery_limit(), Some(730_000));
        cc.on_ack(sent + rtt, sent, 800_000, rtt);
        assert_eq!(cc.window(), 810_000);
        cc.mode = Mode::ProbeBw(1);
        assert_eq!(cc.window(), cc.bdp() + cc.headroom());
        cc.mode = Mode::ProbeBw(2);
        assert_eq!(cc.window(), 810_000);
        cc.mode = Mode::ProbeBw(0);
        cc.on_ack(start + rtt * 3, start + rtt * 2, cc.mtu, rtt);
        assert_eq!(cc.window(), normal);
        assert!(normal > 900_000);
    }

    #[test]
    fn repeated_loss_without_queue_growth_allows_a_bounded_probe() {
        let start = Instant::now();
        let rtt = Duration::from_millis(240);
        let mut cc = Bbr::new(start, 1200);
        cc.min_rtt = rtt;
        cc.srtt = rtt;
        cc.mode = Mode::ProbeBw(6);
        cc.rate = 3_000_000;
        cc.cwnd = 2 * cc.bdp();
        cc.in_flight = cc.bdp();
        for i in 1..=2 {
            let now = start + rtt * i;
            cc.on_loss(now, now - rtt, false, 96_000);
            cc.delivered = 720_000;
            cc.sample_round(now, false);
            if i == 1 {
                assert_eq!(cc.recovery_budget(cc.bdp()), (0, RECOVERY_PROBE_DIVISOR));
            }
        }
        let sent = start + rtt + rtt / 2;
        let now = sent + rtt;
        cc.on_ack(now, sent, 192_000 + 400_000, rtt);
        // Refill 720 kB of delivery and 96 kB of replacements. Only the
        // remaining 304 kB of ACKs earn probe credit at a quarter rate.
        assert_eq!(cc.recovery_limit(), Some(892_000));
        cc.on_ack(now, sent, 400_000, rtt);
        assert_eq!(cc.window(), 900_000);
        cc.srtt = rtt + Duration::from_millis(10);
        assert_eq!(cc.window(), 810_000);
        cc.srtt = rtt;
        let mut finished = cc.clone();
        finished.on_ack(start + rtt * 4, start + rtt * 3, 1200, rtt);
        assert!(finished.recovery.is_none());
        let no_credit = (0, RECOVERY_PROBE_DIVISOR);
        assert_eq!(finished.recovery_budget(cc.bdp()), no_credit);
        let mut ecn = cc.clone();
        ecn.on_loss(now, sent, false, 0);
        assert_eq!(ecn.recovery_budget(cc.bdp()), no_credit);
        cc.sample_round(start + rtt * 3, true);
        assert_eq!(cc.recovery_budget(cc.bdp()), no_credit);
    }

    #[test]
    fn probe_down_reserves_only_repeated_replacements() {
        let start = Instant::now();
        let rtt = Duration::from_millis(240);
        let mut cc = Bbr::new(start, 1200);
        cc.min_rtt = rtt;
        cc.srtt = rtt;
        cc.mode = Mode::ProbeBw(7);
        cc.cwnd = 1_440_000;
        cc.in_flight = 1_200_000;
        cc.on_loss(start + rtt, start, false, 90_000);
        cc.delivered = 720_000;
        cc.sample_round(start + rtt, false);
        assert_eq!(cc.recovery_budget(cc.bdp()), (0, RECOVERY_PROBE_DIVISOR));
        cc.on_loss(start + 2 * rtt, start + rtt, false, 120_000);
        cc.delivered = 720_000;
        cc.sample_round(start + 2 * rtt, false);
        assert_eq!(cc.mode, Mode::ProbeBw(1));
        assert_eq!(cc.rate, 3_000_000);
        assert_eq!(cc.window(), cc.bdp() + 90_000 + cc.headroom());
        cc.srtt += rtt / 8;
        assert!(cc.window() <= cc.bdp() + cc.bdp() / RECOVERY_PROBE_DIVISOR);
        cc.srtt = rtt;
        cc.delivered = 720_000;
        cc.sample_round(start + 3 * rtt, false);
        assert_eq!(cc.recovery_budget(cc.bdp()), (0, RECOVERY_PROBE_DIVISOR));
    }

    #[test]
    fn recovery_can_replace_data_delivered_in_the_same_ack_batch() {
        let start = Instant::now();
        let mtu = 1200;
        let mut cc = Bbr::new(start, mtu);
        let rtt = Duration::from_millis(230);
        let now = start + rtt;
        cc.on_sent(32);
        cc.on_ack(now, start, 28 * mtu, rtt);
        cc.on_end_acks(now, 4 * mtu, false, Some(28));
        cc.mode = Mode::ProbeBw(2);
        cc.rate = 200_000;
        cc.on_loss(now, start, false, mtu);
        assert_eq!(cc.window(), 31 * mtu);
        cc.on_loss(now, start, false, 2 * mtu);
        assert_eq!(cc.window(), 29 * mtu);
        cc.on_ack(now, start, 2 * mtu, rtt);
        cc.on_end_acks(now, 28 * mtu, false, Some(30));
        assert_eq!(cc.window(), 30 * mtu);
    }

    #[test]
    fn continuing_loss_does_not_lock_in_the_probe_down_window() {
        let start = Instant::now();
        let rtt = Duration::from_millis(240);
        let mtu = 1200;
        let mut cc = Bbr::new(start, mtu);
        cc.mode = Mode::ProbeBw(1);
        cc.rate = 3_000_000;
        cc.srtt = rtt;
        cc.min_rtt = rtt;
        cc.cwnd = 2 * cc.bdp();
        let low = cc.window();
        cc.in_flight = low;
        let loss = start + rtt;
        cc.on_loss(loss, start, false, mtu);
        cc.on_loss(loss + rtt / 2, start + rtt / 2, false, mtu);
        cc.mode = Mode::ProbeBw(2);
        // A late ACK from the original flight cannot grow the limit.
        cc.on_ack(loss + rtt, loss, 10 * mtu, rtt);
        cc.on_end_acks(loss + rtt, low - 12 * mtu, false, None);
        assert_eq!(cc.window(), low - 2 * mtu);
        // Replacements sent after recovery began are now being delivered.
        let sent = loss + rtt / 4;
        let now = sent + rtt;
        cc.on_ack(now, sent, 20 * mtu, rtt);
        cc.on_end_acks(now, low - 22 * mtu, false, None);
        cc.on_loss(now, sent, false, mtu);
        assert_eq!(cc.window(), low + 17 * mtu);
        cc.on_ack(now + rtt / 2, now - rtt / 2, 600 * mtu, rtt);
        assert!(cc.recovery_limit().is_some());
        let mut unconstrained = cc.clone();
        unconstrained.recovery = None;
        assert_eq!(cc.window(), unconstrained.window());
        cc.on_ack(now + rtt * 2, now + rtt, mtu, rtt);
        assert!(cc.recovery_limit().is_none());
    }

    #[test]
    fn ack_bursts_have_a_bounded_budget_that_expires() {
        let mut now = Instant::now();
        let mut cc = Bbr::new(now, 1200);
        cc.mode = Mode::ProbeBw(2);
        cc.min_rtt = Duration::from_millis(240);
        cc.srtt = cc.min_rtt;
        cc.rate = 100_000;
        cc.cwnd = 48_000;
        let baseline = cc.window();
        cc.track_ack_burst(now, 18_000, true);
        assert_eq!(cc.window(), baseline);
        cc.track_ack_burst(now, 4800, false);
        now += Duration::from_millis(12);
        cc.track_ack_burst(now, 4800, false);
        assert_eq!(cc.window(), 24_000 + 8400);
        cc.track_ack_burst(now, 24_000, false);
        assert_eq!(cc.window(), 24_000 + 10_000);
        cc.mode = Mode::ProbeBw(1);
        assert!(cc.window() < 24_000);
        for _ in 0..FILTER {
            now += cc.min_rtt;
            cc.delivered = 24_000;
            cc.sample_round(now, false);
        }
        assert_eq!(cc.rate, 100_000);
        assert_eq!(cc.window(), baseline);
    }

    #[test]
    fn filter_expires_old_rates_and_ignores_idle_rounds() {
        let mut now = Instant::now();
        let mut cc = Bbr::new(now, 1200);
        cc.min_rtt = Duration::from_millis(100);
        cc.delivered = 1_000_000;
        now += cc.min_rtt;
        cc.sample_round(now, false);
        for _ in 0..FILTER {
            now += cc.min_rtt;
            cc.sample_round(now, true);
        }
        assert_eq!(cc.rate, 10_000_000);
        for _ in 0..FILTER {
            now += cc.min_rtt;
            cc.delivered = 100_000;
            cc.sample_round(now, false);
        }
        assert_eq!(cc.rate, 1_000_000);
        assert_eq!(cc.mode, Mode::Drain);
    }
}
