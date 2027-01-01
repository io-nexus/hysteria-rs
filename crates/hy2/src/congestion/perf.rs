//! Opt-in, sender-side transport diagnostics. Never format a connection,
//! endpoint, identity, stream, payload or authentication result here.
use super::Switch;
use quinn::Connection;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

const TARGET: &str = "hy2::perf";
const INTERVAL: Duration = Duration::from_millis(250);
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

fn bytes_per_second(bytes: u64, elapsed: Duration) -> u64 {
    if elapsed.is_zero() {
        return 0;
    }
    (bytes as f64 / elapsed.as_secs_f64()).round() as u64
}

pub(crate) fn watch(conn: &Connection, side: &'static str) {
    if !tracing::enabled!(target: TARGET, tracing::Level::DEBUG) {
        return;
    }
    let session = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let conn = conn.clone();
    let start = Instant::now();
    let mut previous = conn.stats();
    tokio::spawn(async move {
        let mut last = start;
        loop {
            let closed = tokio::select! {
                _ = conn.closed() => true,
                _ = tokio::time::sleep(INTERVAL) => false,
            };
            let stats = conn.stats();
            let Ok(cc) = conn.congestion_state().into_any().downcast::<Switch>() else {
                return;
            };
            let now = Instant::now();
            let elapsed = now.duration_since(last);
            let tx = stats.udp_tx.bytes.saturating_sub(previous.udp_tx.bytes);
            let brutal = cc.handle.brutal_rate();
            let recovery = cc.bbr.recovery_limit();
            tracing::debug!(target: TARGET,
                session, side, closed,
                time_ms = now.duration_since(start).as_millis() as u64,
                interval_us = elapsed.as_micros() as u64,
                phase = if brutal == 0 { cc.bbr.phase() } else { "brutal" },
                brutal_Bps = brutal, bbr_Bps = cc.bbr.bandwidth(),
                model_cwnd = cc.bbr.model_window(), cwnd = stats.path.cwnd,
                recovery = recovery.is_some(), recovery_limit = recovery.unwrap_or(0),
                post_ack_flight = cc.last_ack.map(|(_, bytes, _)| bytes),
                ack_age_ms = cc.last_ack.map(|(at, _, _)| now.duration_since(at).as_millis() as u64),
                app_limited = cc.last_ack.map(|(_, _, limited)| limited),
                rtt_us = stats.path.rtt.as_micros() as u64,
                min_rtt_us = stats.path.min_rtt.as_micros() as u64,
                // Quinn's lifetime minimum can predate BBR's last probe.
                bbr_min_rtt_us = cc.bbr.rtt_floor().map(|rtt| rtt.as_micros() as u64),
                delayed_rounds = cc.bbr.delayed_rounds(),
                sent_packets = stats.path.sent_packets.saturating_sub(previous.path.sent_packets),
                lost_packets = stats.path.lost_packets.saturating_sub(previous.path.lost_packets),
                lost_bytes = stats.path.lost_bytes.saturating_sub(previous.path.lost_bytes),
                tx_bytes = tx, tx_Bps = bytes_per_second(tx, elapsed),
                "QUIC sender"
            );
            if closed {
                return;
            }
            last = now;
            previous = stats;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rate_uses_actual_elapsed_time_including_partial_intervals() {
        assert_eq!(bytes_per_second(100, Duration::ZERO), 0);
        assert_eq!(bytes_per_second(0, INTERVAL), 0);
        assert_eq!(bytes_per_second(600, Duration::from_millis(300)), 2000);
        assert_eq!(bytes_per_second(600, Duration::from_millis(25)), 24000);
    }
}
