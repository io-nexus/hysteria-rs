//! BBR for Hysteria's standard profile. Quinn's public controller API gives
//! us ACK batches, not per-packet delivery snapshots or a separate pacer.
//! Sample delivered bytes over whole packet-timed rounds (not adjacent ACKs
//! in the same batch), and express pacing as a limit on Quinn's window.
use std::time::{Duration, Instant};

const GAINS: [f64; 8] = [1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0];
const FILTER: usize = GAINS.len() + 2;
const HIGH_GAIN: f64 = 2.885;
const EXPIRY: Duration = Duration::from_secs(10);
const PROBE_TIME: Duration = Duration::from_millis(200);

#[derive(Clone, Copy, PartialEq, Debug)]
enum Mode {
    Startup,
    Drain,
    ProbeBw(usize),
    ProbeRtt(Option<Instant>),
}

#[derive(Clone)]
pub(crate) struct Bbr {
    mtu: u64,
    mode: Mode,
    cwnd: u64,
    min_rtt: Duration,
    min_at: Instant,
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
    flat_rounds: u8,
    recovery_until: Option<Instant>,
    recovery_window: u64,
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
            flat_rounds: 0,
            recovery_until: None,
            recovery_window: u64::MAX,
            in_flight: 0,
        }
    }

    pub fn initial_window(&self) -> u64 {
        32 * self.mtu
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
        if self.recovery_until.is_some_and(|end| sent > end) {
            self.recovery_until = None;
        }
        let rtt = now.saturating_duration_since(sent);
        if rtt.is_zero() {
            return;
        }
        // In particular, *absence* of a measurement is not an expired RTT.
        let expired = self.min_rtt != Duration::MAX && now.duration_since(self.min_at) >= EXPIRY;
        if rtt < self.min_rtt || expired {
            self.min_rtt = rtt;
            self.min_at = now;
            if expired && !matches!(self.mode, Mode::ProbeRtt(_)) {
                self.mode = Mode::ProbeRtt(None);
            }
        }
    }

    pub fn on_loss(&mut self, now: Instant, sent: Instant, persistent: bool, lost: u64) {
        if persistent {
            *self = Self::new(now, self.mtu);
            self.cwnd = 4 * self.mtu;
        } else if self.recovery_until.is_some_and(|end| sent <= end) {
            self.recovery_window = self.recovery_window.saturating_sub(lost);
        } else {
            // Also honor ECN (a congestion event with zero lost bytes).
            let cut = if lost == 0 { self.cwnd / 8 } else { lost };
            self.recovery_window = self.cwnd.min(self.in_flight).saturating_sub(cut);
            self.recovery_until = Some(now);
        }
    }

    fn bdp(&self) -> u64 {
        (self.rate as f64 * self.min_rtt.as_secs_f64()) as u64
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

    fn sample_round(&mut self, now: Instant, limited: bool) {
        let span = now.duration_since(self.round_start).max(self.min_rtt);
        let sample = (self.delivered as f64 / span.as_secs_f64()) as u64;
        self.delivered = 0;
        self.round_start = now;
        self.round_end = self.sent;
        if limited && sample <= self.rate {
            return;
        }
        self.rates[self.index] = sample;
        self.index = (self.index + 1) % FILTER;
        self.extra_acked[self.index] = 0;
        self.rate = self.rates.iter().copied().max().unwrap();
        match self.mode {
            Mode::Startup if !limited => {
                if self.rate >= self.last_growth + self.last_growth / 4 {
                    self.last_growth = self.rate;
                    self.flat_rounds = 0;
                } else {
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
        if self.recovery_until.is_some() {
            self.recovery_window = self.recovery_window.max(self.in_flight);
        }
        if acked == 0 {
            return;
        }
        self.delivered += acked;
        let round = largest.is_some_and(|pn| pn > self.round_end);
        if round {
            self.sample_round(now, limited);
        }
        self.track_ack_burst(now, acked, limited);
        let bdp = self.bdp();
        match self.mode {
            Mode::ProbeRtt(None) if in_flight <= 4 * self.mtu => {
                self.mode = Mode::ProbeRtt(Some(now + PROBE_TIME));
                return;
            }
            Mode::ProbeRtt(Some(until)) if now >= until && round => {
                self.min_at = now;
                self.mode = Mode::ProbeBw(0);
            }
            Mode::ProbeRtt(_) => return,
            Mode::Drain if in_flight <= bdp.max(4 * self.mtu) => {
                self.mode = Mode::ProbeBw(rand::random::<usize>() % GAINS.len());
            }
            _ => {}
        }
        let max = 20000 * self.mtu;
        let target = (2 * bdp.min(max) + self.headroom()).clamp(4 * self.mtu, max);
        if self.mode == Mode::Startup {
            if self.rate == 0 || self.cwnd < target || self.cwnd < 2 * self.initial_window() {
                self.cwnd = (self.cwnd + acked).min(max);
            }
        } else {
            self.cwnd = (self.cwnd + acked).min(target);
        }
    }

    pub fn window(&self) -> u64 {
        let floor = 4 * self.mtu;
        let gain = match self.mode {
            Mode::Startup => HIGH_GAIN,
            Mode::Drain => 1.0 / HIGH_GAIN,
            Mode::ProbeBw(i) => GAINS[i],
            Mode::ProbeRtt(_) => return floor,
        };
        // Quinn's pacer refills at 1.25 * window / srtt. A window below one
        // BDP stalls delivery, so only drain below that in the drain phase.
        let mut window = self.cwnd;
        if self.rate != 0 && (self.mode != Mode::Startup || self.last_growth != 0) {
            let rate = (self.rate as f64 * gain).max(65536.0);
            let paced = (rate * self.srtt.as_secs_f64() / 1.25) as u64;
            let required = if self.mode == Mode::Drain {
                0
            } else {
                (self.bdp() as f64 * gain.min(1.25)) as u64
            };
            // Keep the low-gain phase free to drain. Never allow more than
            // 100 ms of burst credit or exceed the normal two-BDP cwnd.
            let mut room = self.headroom();
            if matches!(self.mode, Mode::ProbeBw(_)) && gain >= 1.0 {
                let burst = self.extra_acked.iter().copied().max().unwrap();
                room = room.max(burst.min(self.rate / 10));
            }
            let limit = paced.max(required).saturating_add(room);
            // During startup do not reduce the initial flight on the basis
            // of a partial round (e.g. the small authentication response).
            window = window.min(if self.mode == Mode::Startup {
                limit.max(2 * self.initial_window())
            } else {
                limit
            });
        }
        if self.recovery_until.is_some() {
            window = window.min(self.recovery_window);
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
        cc.on_end_acks(now, 0, false, Some(30));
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
        assert!(matches!(cc.mode, Mode::ProbeBw(_)));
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
    fn recovery_can_replace_data_delivered_in_the_same_ack_batch() {
        let start = Instant::now();
        let mtu = 1200;
        let mut cc = Bbr::new(start, mtu);
        let rtt = Duration::from_millis(230);
        let now = start + rtt;
        cc.on_sent(32);
        cc.on_ack(now, start, 28 * mtu, rtt);
        cc.on_end_acks(now, 4 * mtu, false, Some(28));
        cc.on_loss(now, start, false, mtu);
        assert_eq!(cc.window(), 31 * mtu);
        cc.on_loss(now, start, false, 2 * mtu);
        assert_eq!(cc.window(), 29 * mtu);
        cc.on_ack(now, start, 2 * mtu, rtt);
        cc.on_end_acks(now, 28 * mtu, false, Some(30));
        assert_eq!(cc.window(), 30 * mtu);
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
