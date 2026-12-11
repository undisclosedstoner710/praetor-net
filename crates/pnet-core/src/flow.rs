//! Per-session congestion control and pacing for the server send path.
//!
//! Snapshots are unreliable: a newer snapshot replaces a lost one. The flow
//! controller therefore controls the snapshot rate, not retransmission. It
//! reads the peer's ACK bitmap, estimates loss and RTT, and keeps a token
//! bucket plus a small congestion window for each session.

use std::collections::VecDeque;

/// Keep enough sent records to cover the 32-packet ACK bitmap and a few
/// feedback intervals. At 20 Hz this is about five seconds.
const HISTORY: usize = 96;
const ACK_WINDOW: u32 = 32;
/// A packet that is not covered by the bitmap and is older than the larger of
/// this floor and four measured RTTs is treated as lost. A slow WAN link must
/// not be mistaken for congestion while its ACK is still in flight.
const LOSS_TIMEOUT_MS: u64 = 500;
const TOKEN_CAPACITY: f64 = 2.0;
const INITIAL_CWND_BYTES: f64 = 32.0 * 1200.0;
const MIN_CWND_BYTES: f64 = 2.0 * 1200.0;
const MAX_CWND_BYTES: f64 = 256.0 * 1200.0;
const MIN_RATE_FRACTION: f64 = 0.25;

struct SentPacket {
    seq: u32,
    sent_ms: u64,
    bytes: u32,
    state: SentState,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SentState {
    Pending,
    Acked,
    Lost,
}

pub struct FlowControl {
    base_hz: f64,
    target_hz: f64,
    tokens: f64,
    last_refill_ms: u64,
    loss_ewma: f64,
    rtt_ms: f64,
    cwnd_bytes: f64,
    inflight_bytes: f64,
    history: VecDeque<SentPacket>,
    resolved: u64,
    paced: u64,
}

impl FlowControl {
    pub fn new(base_hz: u32, now_ms: u64) -> Self {
        let base_hz = (base_hz.max(1) as f64).min(240.0);
        Self {
            base_hz,
            target_hz: base_hz,
            // Two snapshots let a session recover after one dropped snapshot
            // without allowing a large burst after an idle period.
            tokens: TOKEN_CAPACITY,
            last_refill_ms: now_ms,
            loss_ewma: 0.0,
            rtt_ms: 50.0,
            cwnd_bytes: INITIAL_CWND_BYTES,
            inflight_bytes: 0.0,
            history: VecDeque::with_capacity(HISTORY),
            resolved: 0,
            paced: 0,
        }
    }

    /// True when one snapshot fits the token bucket and congestion window.
    /// A false result is a pace or congestion skip, not a send error.
    pub fn try_snapshot(&mut self, now_ms: u64) -> bool {
        let elapsed = now_ms.saturating_sub(self.last_refill_ms);
        if elapsed > 0 {
            self.tokens =
                (self.tokens + elapsed as f64 / 1000.0 * self.target_hz).min(TOKEN_CAPACITY);
            self.last_refill_ms = now_ms;
        }
        if self.tokens < 1.0 || self.inflight_bytes + 1200.0 > self.cwnd_bytes {
            self.paced += 1;
            return false;
        }
        self.tokens -= 1.0;
        true
    }

    /// Record one encrypted datagram that was put on the wire.
    pub fn on_sent(&mut self, seq: u32, bytes: usize, now_ms: u64) {
        while self.history.len() >= HISTORY {
            if let Some(old) = self.history.pop_front() {
                self.resolve(old);
            }
        }
        self.history.push_back(SentPacket {
            seq,
            sent_ms: now_ms,
            bytes: bytes as u32,
            state: SentState::Pending,
        });
        self.inflight_bytes += bytes as f64;
    }

    /// Read the peer's ACK bitmap. `ack == u32::MAX` means the peer has not
    /// received any server packet yet.
    pub fn on_feedback(&mut self, ack: u32, ack_bits: u32, now_ms: u64) {
        if ack == u32::MAX {
            return;
        }
        let mut lost_now = 0u64;
        let mut acked_now = 0u64;
        let mut rtt_sample = None;
        let loss_timeout = LOSS_TIMEOUT_MS.max((self.rtt_ms * 4.0) as u64);
        for packet in self.history.iter_mut() {
            if packet.state != SentState::Pending {
                continue;
            }
            let age = ack.wrapping_sub(packet.seq);
            if age > 1_000_000 {
                continue;
            }
            if age == 0 {
                packet.state = SentState::Acked;
                acked_now += 1;
                rtt_sample = Some(now_ms.saturating_sub(packet.sent_ms) as f64);
            } else if age < ACK_WINDOW {
                let bit = age - 1;
                if ack_bits & (1u32 << bit) != 0 {
                    packet.state = SentState::Acked;
                    acked_now += 1;
                } else if now_ms.saturating_sub(packet.sent_ms) >= loss_timeout {
                    packet.state = SentState::Lost;
                    lost_now += 1;
                }
            } else {
                packet.state = SentState::Lost;
                lost_now += 1;
            }
            if packet.state != SentState::Pending {
                self.inflight_bytes -= packet.bytes as f64;
            }
        }
        if let Some(sample) = rtt_sample {
            self.rtt_ms = if self.resolved == 0 {
                sample
            } else {
                self.rtt_ms * 0.8 + sample * 0.2
            };
        }
        let total = acked_now + lost_now;
        if total == 0 {
            return;
        }
        self.resolved += total;
        let sample = lost_now as f64 / total as f64;
        self.loss_ewma = self.loss_ewma * 0.8 + sample * 0.2;
        if self.loss_ewma > 0.005 {
            let factor = (1.0 - 2.0 * self.loss_ewma).clamp(MIN_RATE_FRACTION, 1.0);
            self.target_hz = self.base_hz * factor;
            self.cwnd_bytes = (self.cwnd_bytes * 0.85).max(MIN_CWND_BYTES);
        } else {
            self.target_hz = (self.target_hz + 0.2).min(self.base_hz);
            self.cwnd_bytes = (self.cwnd_bytes + 600.0).min(MAX_CWND_BYTES);
        }
        while self
            .history
            .front()
            .is_some_and(|packet| packet.state != SentState::Pending)
        {
            self.history.pop_front();
        }
    }

    fn resolve(&mut self, packet: SentPacket) {
        if packet.state != SentState::Pending {
            return;
        }
        self.inflight_bytes -= packet.bytes as f64;
        self.resolved += 1;
        self.loss_ewma = self.loss_ewma * 0.8 + 0.2;
    }

    pub fn target_hz(&self) -> f64 {
        self.target_hz
    }

    pub fn loss_pct(&self) -> f64 {
        self.loss_ewma * 100.0
    }

    pub fn rtt_ms(&self) -> f64 {
        self.rtt_ms
    }

    pub fn cwnd_bytes(&self) -> f64 {
        self.cwnd_bytes
    }

    pub fn paced(&self) -> u64 {
        self.paced
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base_rate_allows_one_snapshot_per_interval() {
        let mut flow = FlowControl::new(20, 0);
        assert!(flow.try_snapshot(0));
        assert!(flow.try_snapshot(50));
        assert!(flow.try_snapshot(100));
        assert_eq!(flow.target_hz(), 20.0);
    }

    #[test]
    fn loss_reduces_rate_and_clean_feedback_recovers() {
        let mut flow = FlowControl::new(20, 0);
        for seq in 0..40 {
            flow.on_sent(seq, 400, seq as u64 * 50);
        }
        // The highest packet is acked, but none of the previous 32 are.
        // The older packets are outside the bitmap and must count as lost.
        flow.on_feedback(39, 0, 2500);
        assert!(flow.loss_pct() > 0.0);
        assert!(flow.target_hz() < 20.0);
        let reduced = flow.target_hz();

        // 40 rounds of new, fully acknowledged packets must recover the rate.
        for round in 0..40u32 {
            let base = 3000 + round as u64 * 100;
            for offset in 0..4u32 {
                flow.on_sent(100 + round * 4 + offset, 400, base + offset as u64 * 10);
            }
            flow.on_feedback(103 + round * 4, u32::MAX, base + 100);
        }
        assert!(flow.target_hz() > reduced);
        assert!(flow.loss_pct() < 1.0);
    }

    #[test]
    fn initial_max_ack_is_ignored() {
        let mut flow = FlowControl::new(20, 0);
        flow.on_sent(0, 400, 0);
        flow.on_feedback(u32::MAX, 0, 50);
        assert_eq!(flow.target_hz(), 20.0);
        assert_eq!(flow.loss_pct(), 0.0);
    }

    #[test]
    fn congestion_window_blocks_a_large_send() {
        let mut flow = FlowControl::new(20, 0);
        flow.on_sent(0, 50_000, 0);
        assert!(!flow.try_snapshot(0));
        assert_eq!(flow.paced(), 1);
    }

    #[test]
    fn pacer_skips_when_the_bucket_is_empty() {
        let mut flow = FlowControl::new(20, 0);
        assert!(flow.try_snapshot(0));
        assert!(flow.try_snapshot(1));
        assert!(!flow.try_snapshot(2));
        assert_eq!(flow.paced(), 1);
    }
}
