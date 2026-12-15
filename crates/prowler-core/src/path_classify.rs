//! Bottom-up path classification engine (Control-Plane vs. Data-Plane).
//!
//! Pure, stateless, side-effect-free analysis pass that evaluates per-hop
//! Paris-style traceroute/MTR telemetry bottom-up (destination-first) using the
//! destination transport/application probe as ground truth. Separates
//! control-plane ICMP artifacts (`Filtered`, `CoppLimited`, `SlowPathIcmp`,
//! `DuplicateHop`) from real data-plane impairments (`DataLossOrigin`,
//! `RttStep`, `CongestionOrigin`, `RoutingLoop`, or attributed `OpaqueSegment`).

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::report::{HttpReport, ProbeResult, ProbeStatus, TraceReport, TransportReport};

/// Per-hop aggregated probe telemetry over a constant 5-tuple window `W`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PathHopSample {
    pub ttl: u8,
    /// `None` if 100% dark (`* * *`).
    pub ip: Option<IpAddr>,
    pub sent: u32,
    pub received: u32,
    pub rtt_p50_ms: Option<f64>,
    pub rtt_p95_ms: Option<f64>,
    /// True for the destination anchor hop (backed by TCP/HTTP end-to-end telemetry).
    pub is_destination: bool,
}

impl PathHopSample {
    /// Fractional packet loss in `[0.0, 1.0]`.
    #[must_use]
    pub fn loss_pct(&self) -> f64 {
        if self.sent == 0 {
            return 1.0;
        }
        let lost = self.sent.saturating_sub(self.received);
        (f64::from(lost) / f64::from(self.sent)).clamp(0.0, 1.0)
    }

    /// Jitter (`p95 - p50`, clamped to `>= 0.0`) when both percentiles are present.
    #[must_use]
    pub fn jitter_ms(&self) -> Option<f64> {
        match (self.rtt_p50_ms, self.rtt_p95_ms) {
            (Some(p50), Some(p95)) => Some((p95 - p50).max(0.0)),
            _ => None,
        }
    }

    /// True if at least one reply with a valid IP was received for this hop.
    #[must_use]
    pub fn responded(&self) -> bool {
        self.ip.is_some() && self.received > 0
    }
}

/// Configurable thresholds for bottom-up path classification.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct PathClassifyConfig {
    /// Minimum loss floor above which loss is considered non-noise (default `0.03` = 3%).
    pub loss_epsilon: f64,
    /// Tolerance in ms for comparing RTTs / detecting slow-path ICMP and duplicate hops (default `2.0` ms).
    pub rtt_delta_ms: f64,
    /// Minimum persistent p50 RTT jump in ms to flag an `RttStep` (default `25.0` ms).
    pub rtt_step_ms: f64,
    /// Jitter (`p95 - p50`) threshold in ms for `CongestionOrigin` / bufferbloat (default `10.0` ms).
    pub jitter_spike_ms: f64,
}

impl Default for PathClassifyConfig {
    fn default() -> Self {
        Self {
            loss_epsilon: 0.03,
            rtt_delta_ms: 2.0,
            rtt_step_ms: 25.0,
            jitter_spike_ms: 10.0,
        }
    }
}

/// Primary semantic classification for an individual hop.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HopStatus {
    Healthy,
    Filtered,
    CoppLimited,
    SlowPathIcmp,
    DataLossOrigin,
    RttStep,
    CongestionOrigin,
    DuplicateHop,
    RoutingLoop,
}

/// UI/CLI display severity allowing control-plane artifacts to be dimmed while
/// highlighting real data-plane culprits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DisplaySeverity {
    Dim,
    Neutral,
    Warn,
    Critical,
}

impl HopStatus {
    #[must_use]
    pub const fn severity(self) -> DisplaySeverity {
        match self {
            Self::Filtered | Self::CoppLimited | Self::SlowPathIcmp | Self::DuplicateHop => {
                DisplaySeverity::Dim
            }
            Self::Healthy => DisplaySeverity::Neutral,
            Self::RttStep | Self::CongestionOrigin => DisplaySeverity::Warn,
            Self::DataLossOrigin | Self::RoutingLoop => DisplaySeverity::Critical,
        }
    }

    const fn priority(self) -> u8 {
        match self {
            Self::Healthy => 0,
            Self::Filtered => 1,
            Self::DuplicateHop => 2,
            Self::SlowPathIcmp => 3,
            Self::CoppLimited => 4,
            Self::RttStep => 5,
            Self::CongestionOrigin => 6,
            Self::DataLossOrigin => 7,
            Self::RoutingLoop => 8,
        }
    }
}

/// Overall path health summary anchored on the destination data plane.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PathHealth {
    Healthy,
    Degraded,
    Critical,
}

/// Contiguous range of dark (`Filtered`) hops collapsed for display and attribution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpaqueSegment {
    pub start_ttl: u8,
    pub end_ttl: u8,
    pub attributed_culprit: bool,
}

/// Classified telemetry and attribution metadata for a single hop.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ClassifiedHop {
    pub ttl: u8,
    pub ip: Option<IpAddr>,
    pub loss_pct: f64,
    pub rtt_p50_ms: Option<f64>,
    pub rtt_p95_ms: Option<f64>,
    pub jitter_ms: Option<f64>,
    pub is_destination: bool,
    pub status: HopStatus,
    pub secondary_flags: Vec<HopStatus>,
    pub severity: DisplaySeverity,
    pub down_min_loss: Option<f64>,
    pub down_min_rtt_ms: Option<f64>,
    /// Excess control-plane loss (`loss_pct - down_min_loss`) when `CoppLimited`.
    pub excess_copp_loss: Option<f64>,
    pub reason: Option<String>,
}

/// Complete bottom-up path classification output.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PathClassification {
    pub health: PathHealth,
    pub destination_reached: bool,
    pub destination_loss_pct: Option<f64>,
    pub destination_rtt_p50_ms: Option<f64>,
    pub hops: Vec<ClassifiedHop>,
    pub opaque_segments: Vec<OpaqueSegment>,
    pub attributed_culprit_ttl: Option<u8>,
    pub opaque_segment: Option<(u8, u8)>,
}

/// Build `PathHopSample`s from a `TraceReport` anchored by the destination's
/// TCP/HTTP probe ground truth and run bottom-up `classify_path`.
#[must_use]
pub fn classify_trace_report(
    trace: &TraceReport,
    transport: &ProbeResult<TransportReport>,
    http: &ProbeResult<HttpReport>,
) -> PathClassification {
    let mut samples: Vec<PathHopSample> = trace
        .hops
        .iter()
        .map(|h| {
            let ip = h.ip.as_deref().and_then(|s| s.parse::<IpAddr>().ok());
            let responded = ip.is_some();
            let rtt_ms = h.rtt_us.map(|us| (us as f64) / 1000.0);
            PathHopSample {
                ttl: h.ttl,
                ip,
                sent: 1,
                received: u32::from(responded),
                rtt_p50_ms: rtt_ms,
                rtt_p95_ms: rtt_ms,
                is_destination: h.reached_destination,
            }
        })
        .collect();

    // If traceroute UDP/ICMP probes were filtered at the edge, anchor bottom-up
    // classification on the TCP SYN-ACK or HTTP destination probe ground truth.
    let has_dest_hop = samples.iter().any(|s| s.is_destination && s.responded());
    if !has_dest_hop {
        let tcp_rtt_ms = transport
            .data
            .as_ref()
            .and_then(|t| t.tcp.data.as_ref())
            .map(|tcp| (tcp.connect_us as f64) / 1000.0);
        let http_ok = http.status == ProbeStatus::Ok && http.data.is_some();
        let http_rtt_ms = http
            .data
            .as_ref()
            .and_then(|h| h.hops.first())
            .map(|hop| (hop.timings.connect_us as f64) / 1000.0);

        if tcp_rtt_ms.is_some() || http_ok {
            let dest_ip = trace.target_ip.parse::<IpAddr>().ok();
            let dest_rtt = tcp_rtt_ms.or(http_rtt_ms);
            let next_ttl = samples
                .iter()
                .map(|s| s.ttl)
                .max()
                .unwrap_or(0)
                .saturating_add(1);
            samples.push(PathHopSample {
                ttl: next_ttl,
                ip: dest_ip,
                sent: 1,
                received: 1,
                rtt_p50_ms: dest_rtt,
                rtt_p95_ms: dest_rtt,
                is_destination: true,
            });
        }
    }

    classify_path(&samples, &PathClassifyConfig::default())
}

/// Run the deterministic bottom-up path classification pass over a snapshot of hops.
#[must_use]
pub fn classify_path(samples: &[PathHopSample], cfg: &PathClassifyConfig) -> PathClassification {
    if samples.is_empty() {
        return PathClassification {
            health: PathHealth::Critical,
            destination_reached: false,
            destination_loss_pct: None,
            destination_rtt_p50_ms: None,
            hops: Vec::new(),
            opaque_segments: Vec::new(),
            attributed_culprit_ttl: None,
            opaque_segment: None,
        };
    }

    let mut sorted: Vec<PathHopSample> = samples.to_vec();
    sorted.sort_by_key(|h| h.ttl);
    let n = sorted.len();

    let dest_idx = sorted
        .iter()
        .rposition(|h| h.is_destination && h.responded());
    let destination_reached = dest_idx.is_some();
    let destination_loss_pct = dest_idx.map(|i| sorted[i].loss_pct());
    let destination_rtt_p50_ms = dest_idx.and_then(|i| sorted[i].rtt_p50_ms);

    let mut flags: Vec<Vec<HopStatus>> = vec![Vec::new(); n];
    let mut reasons: Vec<Option<String>> = vec![None; n];
    let mut excess_copp: Vec<Option<f64>> = vec![None; n];

    let mut add_flag = |idx: usize, status: HopStatus, reason: String| {
        if !flags[idx].contains(&status) {
            flags[idx].push(status);
        }
        if reasons[idx].is_none() {
            reasons[idx] = Some(reason);
        }
    };

    // ------------------------------------------------------------------------
    // Step 1: Structural Edge Cases — RoutingLoop & DuplicateHop
    // ------------------------------------------------------------------------
    let mut is_loop = vec![false; n];

    // 1a. >= 3 consecutive identical IPs -> RoutingLoop
    let mut run_start = 0usize;
    while run_start < n {
        if let Some(ip) = sorted[run_start].ip {
            let mut run_end = run_start + 1;
            while run_end < n && sorted[run_end].ip == Some(ip) {
                run_end += 1;
            }
            if run_end - run_start >= 3 {
                for (idx, flag) in is_loop.iter_mut().enumerate().take(run_end).skip(run_start) {
                    *flag = true;
                    add_flag(
                        idx,
                        HopStatus::RoutingLoop,
                        format!(
                            "IP {ip} repeated across {} consecutive hops",
                            run_end - run_start
                        ),
                    );
                }
            }
            run_start = run_end;
        } else {
            run_start += 1;
        }
    }

    // 1b. Non-consecutive cycle without reaching destination (e.g., A -> B -> A -> B)
    if !destination_reached {
        for i in 0..n {
            let Some(ip_i) = sorted[i].ip else {
                continue;
            };
            if is_loop[i] {
                continue;
            }
            let mut occurrences = vec![i];
            let mut saw_other = false;
            for (j, hop_j) in sorted.iter().enumerate().skip(i + 1) {
                if hop_j.ip == Some(ip_i) {
                    if saw_other {
                        occurrences.push(j);
                    }
                } else if hop_j.ip.is_some() {
                    saw_other = true;
                }
            }
            if occurrences.len() >= 2 {
                let first = *occurrences.first().unwrap();
                let last = *occurrences.last().unwrap();
                for idx in first..=last {
                    if sorted[idx].ip.is_some() && !is_loop[idx] {
                        is_loop[idx] = true;
                        add_flag(
                            idx,
                            HopStatus::RoutingLoop,
                            format!(
                                "routing cycle detected involving {ip_i} without reaching destination"
                            ),
                        );
                    }
                }
            }
        }
    }

    // 1c. DuplicateHop: adjacent identical IP with near-identical RTT (not a loop)
    let mut is_duplicate = vec![false; n];
    for i in 0..n.saturating_sub(1) {
        if is_loop[i] || is_loop[i + 1] {
            continue;
        }
        if let (Some(ip_a), Some(ip_b)) = (sorted[i].ip, sorted[i + 1].ip)
            && ip_a == ip_b
        {
            let rtt_close = match (sorted[i].rtt_p50_ms, sorted[i + 1].rtt_p50_ms) {
                (Some(a), Some(b)) => (b - a).abs() <= cfg.rtt_delta_ms,
                (None, None) => true,
                _ => false,
            };
            if rtt_close {
                is_duplicate[i + 1] = true;
                add_flag(
                    i + 1,
                    HopStatus::DuplicateHop,
                    format!(
                        "duplicate reply from {ip_b} matching hop {} RTT (VRF hairpin / MPLS TTL artifact)",
                        sorted[i].ttl
                    ),
                );
            }
        }
    }

    // ------------------------------------------------------------------------
    // Step 2: Bottom-Up Downstream Minimum Envelopes (Hop N down to 1)
    // ------------------------------------------------------------------------
    let mut down_min_loss: Vec<Option<f64>> = vec![None; n];
    let mut down_min_rtt: Vec<Option<f64>> = vec![None; n];

    let mut min_loss_below: Option<f64> = None;
    let mut min_rtt_below: Option<f64> = None;

    for i in (0..n).rev() {
        down_min_loss[i] = min_loss_below;
        down_min_rtt[i] = min_rtt_below;

        let h = &sorted[i];
        if h.responded() {
            let lp = h.loss_pct();
            min_loss_below = Some(match min_loss_below {
                Some(curr) => curr.min(lp),
                None => lp,
            });
            if let Some(rtt) = h.rtt_p50_ms {
                min_rtt_below = Some(match min_rtt_below {
                    Some(curr) => curr.min(rtt),
                    None => rtt,
                });
            }
        }
    }

    // ------------------------------------------------------------------------
    // Step 3: Control-Plane Artifact Classification (Bottom-Up)
    // ------------------------------------------------------------------------
    let mut is_filtered = vec![false; n];
    let mut is_copp = vec![false; n];
    let mut is_slow_path = vec![false; n];

    for i in (0..n).rev() {
        if is_loop[i] {
            continue;
        }
        let h = &sorted[i];
        let lp = h.loss_pct();

        // Filtered: 100% loss while downstream responds (down_min_loss < 1.0)
        if !h.is_destination
            && (!h.responded() || lp >= 1.0 - f64::EPSILON)
            && down_min_loss[i].is_some_and(|m| m < 1.0 - f64::EPSILON)
        {
            is_filtered[i] = true;
            add_flag(
                i,
                HopStatus::Filtered,
                "ICMP TTL-exceeded replies filtered; downstream hops respond normally".to_string(),
            );
            continue;
        }

        if h.is_destination || !h.responded() {
            continue;
        }

        // CoppLimited: hop loss exceeds downstream minimum by more than loss_epsilon
        if let Some(d_min_loss) = down_min_loss[i]
            && lp > d_min_loss + cfg.loss_epsilon
        {
            let excess = lp - d_min_loss;
            is_copp[i] = true;
            excess_copp[i] = Some(excess);
            add_flag(
                i,
                HopStatus::CoppLimited,
                format!(
                    "control-plane ICMP rate limiting ({:.1}% excess loss vs {:.1}% downstream)",
                    excess * 100.0,
                    d_min_loss * 100.0
                ),
            );
        }

        // SlowPathIcmp: hop p50 RTT exceeds downstream minimum RTT by more than rtt_delta_ms
        if let (Some(rtt), Some(d_min_rtt)) = (h.rtt_p50_ms, down_min_rtt[i])
            && rtt > d_min_rtt + cfg.rtt_delta_ms
        {
            is_slow_path[i] = true;
            add_flag(
                i,
                HopStatus::SlowPathIcmp,
                format!(
                    "slow-path ICMP reply ({rtt:.1} ms exceeds downstream minimum {d_min_rtt:.1} ms)"
                ),
            );
        }
    }

    // ------------------------------------------------------------------------
    // Step 4: Collapse Contiguous Filtered Hops into OpaqueSegments
    // ------------------------------------------------------------------------
    let mut opaque_segments: Vec<OpaqueSegment> = Vec::new();
    let mut seg_idx = 0usize;
    while seg_idx < n {
        if is_filtered[seg_idx] {
            let start = seg_idx;
            while seg_idx + 1 < n && is_filtered[seg_idx + 1] {
                seg_idx += 1;
            }
            opaque_segments.push(OpaqueSegment {
                start_ttl: sorted[start].ttl,
                end_ttl: sorted[seg_idx].ttl,
                attributed_culprit: false,
            });
        }
        seg_idx += 1;
    }

    let preceding_opaque = |idx: usize, segments: &[OpaqueSegment]| -> Option<usize> {
        if idx == 0 || !is_filtered[idx - 1] {
            return None;
        }
        let prev_ttl = sorted[idx - 1].ttl;
        segments.iter().position(|s| s.end_ttl == prev_ttl)
    };

    // ------------------------------------------------------------------------
    // Step 5: Data-Plane Culprit Attribution (Anchored on Destination)
    // ------------------------------------------------------------------------
    let mut attributed_culprit_ttl: Option<u8> = None;
    let mut culprit_opaque_range: Option<(u8, u8)> = None;

    if let Some(d_idx) = dest_idx {
        let dest_loss = sorted[d_idx].loss_pct();

        // 5a. DataLossOrigin
        if dest_loss > cfg.loss_epsilon {
            let mut origin_idx: Option<usize> = None;
            for k in 0..=d_idx {
                if is_filtered[k] || is_copp[k] || is_duplicate[k] || is_loop[k] {
                    continue;
                }
                let hk = &sorted[k];
                if !hk.responded() {
                    continue;
                }
                let lk = hk.loss_pct();
                if lk <= cfg.loss_epsilon {
                    continue;
                }
                let persists = (k + 1..=d_idx).all(|j| {
                    if !sorted[j].responded() {
                        true
                    } else {
                        sorted[j].loss_pct() >= lk - cfg.loss_epsilon
                    }
                });
                if persists {
                    origin_idx = Some(k);
                    break;
                }
            }

            if let Some(k) = origin_idx {
                if k == d_idx
                    && let Some(seg_pos) = preceding_opaque(d_idx, &opaque_segments)
                {
                    opaque_segments[seg_pos].attributed_culprit = true;
                    let seg = opaque_segments[seg_pos];
                    culprit_opaque_range = Some((seg.start_ttl, seg.end_ttl));
                } else {
                    add_flag(
                        k,
                        HopStatus::DataLossOrigin,
                        format!(
                            "data-plane packet loss originates here ({:.1}% persisting to destination)",
                            sorted[k].loss_pct() * 100.0
                        ),
                    );
                    attributed_culprit_ttl = Some(sorted[k].ttl);
                }
            }
        }

        // 5b. RttStep: significant p50 jump relative to last non-slow-path hop persisting to dest
        let mut prev_clean_rtt: Option<f64> = None;
        for k in 0..=d_idx {
            if is_filtered[k] || is_slow_path[k] || is_duplicate[k] || is_loop[k] {
                continue;
            }
            let Some(rtt_k) = sorted[k].rtt_p50_ms else {
                continue;
            };
            if let Some(prev_rtt) = prev_clean_rtt {
                let jump = rtt_k - prev_rtt;
                if jump >= cfg.rtt_step_ms {
                    let persists = (k + 1..=d_idx).all(|j| {
                        if !sorted[j].responded() || is_slow_path[j] {
                            true
                        } else {
                            sorted[j]
                                .rtt_p50_ms
                                .is_none_or(|rj| rj >= rtt_k - cfg.rtt_delta_ms)
                        }
                    });
                    if persists {
                        if k == d_idx
                            && let Some(seg_pos) = preceding_opaque(d_idx, &opaque_segments)
                        {
                            opaque_segments[seg_pos].attributed_culprit = true;
                            if culprit_opaque_range.is_none() {
                                let seg = opaque_segments[seg_pos];
                                culprit_opaque_range = Some((seg.start_ttl, seg.end_ttl));
                            }
                        } else {
                            add_flag(
                                k,
                                HopStatus::RttStep,
                                format!(
                                    "persistent +{jump:.1} ms p50 RTT step ({prev_rtt:.1} ms -> {rtt_k:.1} ms)"
                                ),
                            );
                            if attributed_culprit_ttl.is_none() && culprit_opaque_range.is_none() {
                                attributed_culprit_ttl = Some(sorted[k].ttl);
                            }
                        }
                    }
                }
            }
            prev_clean_rtt = Some(rtt_k);
        }

        // 5c. CongestionOrigin / Bufferbloat: jitter spike persisting to destination
        if let Some(dest_jitter) = sorted[d_idx].jitter_ms()
            && dest_jitter > cfg.jitter_spike_ms
        {
            for k in 0..=d_idx {
                if is_filtered[k] || is_slow_path[k] || is_duplicate[k] || is_loop[k] {
                    continue;
                }
                let Some(jk) = sorted[k].jitter_ms() else {
                    continue;
                };
                if jk <= cfg.jitter_spike_ms {
                    continue;
                }
                let persists = (k + 1..=d_idx).all(|j| {
                    if !sorted[j].responded() || is_slow_path[j] {
                        true
                    } else {
                        sorted[j]
                            .jitter_ms()
                            .is_none_or(|jj| jj >= cfg.jitter_spike_ms - cfg.rtt_delta_ms)
                    }
                });
                if persists {
                    if k == d_idx
                        && let Some(seg_pos) = preceding_opaque(d_idx, &opaque_segments)
                    {
                        opaque_segments[seg_pos].attributed_culprit = true;
                        if culprit_opaque_range.is_none() {
                            let seg = opaque_segments[seg_pos];
                            culprit_opaque_range = Some((seg.start_ttl, seg.end_ttl));
                        }
                    } else {
                        add_flag(
                            k,
                            HopStatus::CongestionOrigin,
                            format!(
                                "persistent jitter/bufferbloat spike ({jk:.1} ms p95-p50 persisting to destination)"
                            ),
                        );
                        if attributed_culprit_ttl.is_none() && culprit_opaque_range.is_none() {
                            attributed_culprit_ttl = Some(sorted[k].ttl);
                        }
                    }
                    break;
                }
            }
        }
    } else if let Some(loop_idx) = is_loop.iter().position(|&v| v) {
        attributed_culprit_ttl = Some(sorted[loop_idx].ttl);
    }

    // ------------------------------------------------------------------------
    // Step 6: Assemble Per-Hop Output & Path Health Summary
    // ------------------------------------------------------------------------
    let mut classified_hops = Vec::with_capacity(n);
    let mut has_critical = !destination_reached;
    let mut has_warn = false;

    for i in 0..n {
        let h = &sorted[i];
        let mut hop_flags = std::mem::take(&mut flags[i]);
        hop_flags.sort_by_key(|s| std::cmp::Reverse(s.priority()));

        let status = hop_flags.first().copied().unwrap_or(HopStatus::Healthy);
        let secondary_flags = if hop_flags.len() > 1 {
            hop_flags[1..].to_vec()
        } else {
            Vec::new()
        };
        let severity = status.severity();

        if severity == DisplaySeverity::Critical {
            has_critical = true;
        } else if severity == DisplaySeverity::Warn {
            has_warn = true;
        }

        classified_hops.push(ClassifiedHop {
            ttl: h.ttl,
            ip: h.ip,
            loss_pct: h.loss_pct(),
            rtt_p50_ms: h.rtt_p50_ms,
            rtt_p95_ms: h.rtt_p95_ms,
            jitter_ms: h.jitter_ms(),
            is_destination: h.is_destination,
            status,
            secondary_flags,
            severity,
            down_min_loss: down_min_loss[i],
            down_min_rtt_ms: down_min_rtt[i],
            excess_copp_loss: excess_copp[i],
            reason: reasons[i].take(),
        });
    }

    if culprit_opaque_range.is_some() {
        if destination_loss_pct.is_some_and(|l| l > cfg.loss_epsilon) {
            has_critical = true;
        } else {
            has_warn = true;
        }
    }

    let health = if has_critical {
        PathHealth::Critical
    } else if has_warn {
        PathHealth::Degraded
    } else {
        PathHealth::Healthy
    };

    PathClassification {
        health,
        destination_reached,
        destination_loss_pct,
        destination_rtt_p50_ms,
        hops: classified_hops,
        opaque_segments,
        attributed_culprit_ttl,
        opaque_segment: culprit_opaque_range,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hop(
        ttl: u8,
        ip: Option<&str>,
        sent: u32,
        received: u32,
        p50: Option<f64>,
        p95: Option<f64>,
        is_destination: bool,
    ) -> PathHopSample {
        PathHopSample {
            ttl,
            ip: ip.map(|s| s.parse().expect("valid test ip")),
            sent,
            received,
            rtt_p50_ms: p50,
            rtt_p95_ms: p95,
            is_destination,
        }
    }

    fn clean(ttl: u8, ip: &str, p50: f64, is_dest: bool) -> PathHopSample {
        hop(ttl, Some(ip), 20, 20, Some(p50), Some(p50 + 1.5), is_dest)
    }

    fn dark(ttl: u8) -> PathHopSample {
        hop(ttl, None, 20, 0, None, None, false)
    }

    #[test]
    fn clean_path_with_two_dark_hops_is_filtered_and_healthy() {
        let path = vec![
            clean(1, "10.0.0.1", 1.2, false),
            dark(2),
            dark(3),
            clean(4, "198.51.100.1", 12.0, false),
            clean(5, "203.0.113.10", 14.5, true),
        ];

        let res = classify_path(&path, &PathClassifyConfig::default());
        assert_eq!(res.health, PathHealth::Healthy);
        assert!(res.destination_reached);
        assert_eq!(res.hops[1].status, HopStatus::Filtered);
        assert_eq!(res.hops[1].severity, DisplaySeverity::Dim);
        assert_eq!(res.hops[2].status, HopStatus::Filtered);
        assert_eq!(res.hops[4].status, HopStatus::Healthy);
        assert_eq!(
            res.opaque_segments,
            vec![OpaqueSegment {
                start_ttl: 2,
                end_ttl: 3,
                attributed_culprit: false,
            }]
        );
        assert_eq!(res.attributed_culprit_ttl, None);
        assert_eq!(res.opaque_segment, None);
    }

    #[test]
    fn intermediate_40pct_loss_with_zero_dest_loss_is_copp_limited() {
        let path = vec![
            clean(1, "10.0.0.1", 1.0, false),
            clean(2, "10.0.1.1", 5.0, false),
            hop(
                3,
                Some("198.51.100.3"),
                20,
                12,
                Some(10.0),
                Some(12.0),
                false,
            ), // 40% loss
            clean(4, "198.51.100.4", 15.0, false),
            clean(5, "203.0.113.10", 18.0, true), // 0% loss
        ];

        let res = classify_path(&path, &PathClassifyConfig::default());
        assert_eq!(res.health, PathHealth::Healthy);
        assert_eq!(res.hops[2].status, HopStatus::CoppLimited);
        assert_eq!(res.hops[2].severity, DisplaySeverity::Dim);
        assert!((res.hops[2].excess_copp_loss.unwrap() - 0.40).abs() < 1e-6);
        assert_eq!(res.attributed_culprit_ttl, None);
    }

    #[test]
    fn hop5_15pct_loss_persisting_to_destination_is_data_loss_origin() {
        let path = vec![
            clean(1, "10.0.0.1", 1.0, false),
            clean(2, "10.0.1.1", 4.0, false),
            clean(3, "10.0.2.1", 8.0, false),
            clean(4, "10.0.3.1", 12.0, false),
            hop(
                5,
                Some("198.51.100.5"),
                20,
                17,
                Some(16.0),
                Some(18.0),
                false,
            ), // 15% loss
            hop(
                6,
                Some("198.51.100.6"),
                20,
                17,
                Some(20.0),
                Some(22.0),
                false,
            ), // 15% loss
            hop(
                7,
                Some("198.51.100.7"),
                20,
                17,
                Some(24.0),
                Some(26.0),
                false,
            ), // 15% loss
            hop(
                8,
                Some("203.0.113.10"),
                20,
                17,
                Some(26.0),
                Some(28.0),
                true,
            ), // 15% loss
        ];

        let res = classify_path(&path, &PathClassifyConfig::default());
        assert_eq!(res.health, PathHealth::Critical);
        assert_eq!(res.hops[4].ttl, 5);
        assert_eq!(res.hops[4].status, HopStatus::DataLossOrigin);
        assert_eq!(res.hops[4].severity, DisplaySeverity::Critical);
        assert_eq!(res.attributed_culprit_ttl, Some(5));
        assert_eq!(res.hops[5].status, HopStatus::Healthy);
    }

    #[test]
    fn hop4_90ms_before_hop5_30ms_is_slow_path_icmp() {
        let path = vec![
            clean(1, "10.0.0.1", 1.0, false),
            clean(2, "10.0.1.1", 5.0, false),
            clean(3, "10.0.2.1", 10.0, false),
            clean(4, "198.51.100.4", 90.0, false),
            clean(5, "198.51.100.5", 30.0, false),
            clean(6, "203.0.113.10", 32.0, true),
        ];

        let res = classify_path(&path, &PathClassifyConfig::default());
        assert_eq!(res.health, PathHealth::Healthy);
        assert_eq!(res.hops[3].ttl, 4);
        assert_eq!(res.hops[3].status, HopStatus::SlowPathIcmp);
        assert_eq!(res.hops[3].severity, DisplaySeverity::Dim);
        assert_eq!(res.hops[3].down_min_rtt_ms, Some(30.0));
    }

    #[test]
    fn consecutive_identical_ip_on_hops_7_and_8_is_duplicate_hop_not_loop() {
        let path = vec![
            clean(1, "10.0.0.1", 1.0, false),
            clean(6, "198.51.100.6", 20.0, false),
            clean(7, "198.51.100.7", 30.0, false),
            clean(8, "198.51.100.7", 30.5, false),
            clean(9, "203.0.113.10", 35.0, true),
        ];

        let res = classify_path(&path, &PathClassifyConfig::default());
        assert_eq!(res.health, PathHealth::Healthy);
        assert_eq!(res.hops[2].status, HopStatus::Healthy);
        assert_eq!(res.hops[3].ttl, 8);
        assert_eq!(res.hops[3].status, HopStatus::DuplicateHop);
        assert_eq!(res.hops[3].severity, DisplaySeverity::Dim);
    }

    #[test]
    fn same_ip_repeating_on_hops_7_8_9_is_routing_loop() {
        let path = vec![
            clean(1, "10.0.0.1", 1.0, false),
            clean(6, "198.51.100.6", 20.0, false),
            clean(7, "198.51.100.7", 30.0, false),
            clean(8, "198.51.100.7", 30.2, false),
            clean(9, "198.51.100.7", 30.4, false),
        ];

        let res = classify_path(&path, &PathClassifyConfig::default());
        assert_eq!(res.health, PathHealth::Critical);
        assert!(!res.destination_reached);
        for idx in 2..=4 {
            assert_eq!(res.hops[idx].status, HopStatus::RoutingLoop);
            assert_eq!(res.hops[idx].severity, DisplaySeverity::Critical);
        }
        assert_eq!(res.attributed_culprit_ttl, Some(7));
    }

    #[test]
    fn dark_tail_hops_9_to_13_with_10pct_dest_loss_attributes_opaque_segment() {
        let path = vec![
            clean(7, "198.51.100.7", 15.0, false),
            clean(8, "198.51.100.8", 18.0, false),
            dark(9),
            dark(10),
            dark(11),
            dark(12),
            dark(13),
            hop(
                14,
                Some("203.0.113.10"),
                20,
                18,
                Some(25.0),
                Some(27.0),
                true,
            ), // 10% loss
        ];

        let res = classify_path(&path, &PathClassifyConfig::default());
        assert_eq!(res.health, PathHealth::Critical);
        assert!(res.destination_reached);
        assert_eq!(res.attributed_culprit_ttl, None);
        assert_eq!(res.opaque_segment, Some((9, 13)));
        assert_eq!(
            res.opaque_segments,
            vec![OpaqueSegment {
                start_ttl: 9,
                end_ttl: 13,
                attributed_culprit: true,
            }]
        );
    }

    #[test]
    fn detects_persistent_rtt_step_and_congestion_origin() {
        let path = vec![
            clean(1, "10.0.0.1", 2.0, false),
            clean(2, "10.0.1.1", 5.0, false),
            hop(
                3,
                Some("198.51.100.3"),
                20,
                20,
                Some(95.0),
                Some(115.0),
                false,
            ), // +90ms step & 20ms jitter
            hop(
                4,
                Some("203.0.113.10"),
                20,
                20,
                Some(98.0),
                Some(120.0),
                true,
            ), // persists
        ];

        let res = classify_path(&path, &PathClassifyConfig::default());
        assert_eq!(res.health, PathHealth::Degraded);
        assert_eq!(res.hops[2].ttl, 3);
        assert_eq!(res.hops[2].status, HopStatus::CongestionOrigin);
        assert!(res.hops[2].secondary_flags.contains(&HopStatus::RttStep));
        assert_eq!(res.attributed_culprit_ttl, Some(3));
    }
}
