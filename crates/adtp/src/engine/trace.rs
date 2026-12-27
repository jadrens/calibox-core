//! Environment-gated 50 ms connection diagnostic trace (`CALIBOX_ADTP_TRACE=<path>`).
//!
//! Disabled by default with zero runtime overhead: `OnceLock` inspects the environment once
//! when the first connection opens, and `ConnDriver::trace` stays `None` whenever unset.

use std::fmt::Write as _;
use std::fs::{File, OpenOptions};
use std::io::{self, Write as _};
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use crate::clock::Instant;
use crate::mux::MuxTraceSnapshot;

pub(super) const TRACE_INTERVAL: Duration = Duration::from_millis(50);

const HEADER: &str = "# t_ms\tcwnd\tpacing_bps\tbw_est_bps\tstate\tin_flight\tloss_est\trepair_ratio\tfc_headroom\ttx_queue\tstall_reason\tbatch_errors\tcid\trole\tpath\tsrtt_us\tmin_rtt_us\tp_fast\tp_base\tpkts_sent\tpkts_recv\tpkts_lost\tretx\tfec_recov\n";

struct TraceFile {
    file: File,
    buf: String,
}

pub(super) struct TraceSink {
    epoch: Instant,
    writer: Mutex<TraceFile>,
}

impl TraceSink {
    pub(super) fn from_env() -> Option<Arc<Self>> {
        static SINK: OnceLock<Option<Arc<TraceSink>>> = OnceLock::new();
        SINK.get_or_init(|| {
            let raw = std::env::var_os("CALIBOX_ADTP_TRACE")?;
            if raw.is_empty() {
                return None;
            }
            Self::open_at(Path::new(&raw), Instant::now()).ok()
        })
        .clone()
    }

    pub(super) fn open_at(path: &Path, epoch: Instant) -> io::Result<Arc<Self>> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            let _ = std::fs::create_dir_all(parent);
        }
        let mut file = OpenOptions::new().create(true).append(true).open(path)?;
        if file.metadata().is_ok_and(|m| m.len() == 0) {
            let _ = file.write_all(HEADER.as_bytes());
        }
        Ok(Arc::new(Self {
            epoch,
            writer: Mutex::new(TraceFile {
                file,
                buf: String::with_capacity(256),
            }),
        }))
    }

    pub(super) fn write_row(&self, now: Instant, row: &TraceRow<'_>) {
        let t_ms = now.saturating_duration_since(self.epoch).as_millis() as u64;
        let Ok(mut guard) = self.writer.lock() else {
            return;
        };
        guard.buf.clear();
        let _ = writeln!(
            guard.buf,
            "{}\t{}\t{}\t{}\t{}\t{}\t{:.4}\t{:.4}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{:.4}\t{:.4}\t{}\t{}\t{}\t{}\t{}",
            t_ms,
            row.cwnd_bytes,
            row.pacing_bps,
            row.bw_est_bps,
            row.state,
            row.in_flight_bytes,
            row.loss_est,
            row.repair_ratio,
            row.fc_headroom,
            row.tx_queue_bytes,
            row.stall_reason,
            row.batch_errors,
            row.cid,
            row.role,
            row.path_id,
            row.srtt_us,
            row.min_rtt_us,
            row.p_fast,
            row.p_base,
            row.packets_sent,
            row.packets_recv,
            row.packets_lost,
            row.retransmissions,
            row.fec_recovered_peer,
        );
        let TraceFile { file, buf } = &mut *guard;
        let _ = file.write_all(buf.as_bytes());
    }
}

pub(super) struct TraceRow<'a> {
    pub(super) cwnd_bytes: u64,
    pub(super) pacing_bps: u64,
    pub(super) bw_est_bps: u64,
    pub(super) state: &'a str,
    pub(super) in_flight_bytes: u64,
    pub(super) loss_est: f64,
    pub(super) repair_ratio: f64,
    pub(super) fc_headroom: u64,
    pub(super) tx_queue_bytes: usize,
    pub(super) stall_reason: &'a str,
    pub(super) batch_errors: u64,
    pub(super) cid: u32,
    pub(super) role: &'a str,
    pub(super) path_id: u8,
    pub(super) srtt_us: u64,
    pub(super) min_rtt_us: u64,
    pub(super) p_fast: f64,
    pub(super) p_base: f64,
    pub(super) packets_sent: u64,
    pub(super) packets_recv: u64,
    pub(super) packets_lost: u64,
    pub(super) retransmissions: u64,
    pub(super) fec_recovered_peer: u64,
}

pub(super) struct StallInputs {
    pub(super) mux: MuxTraceSnapshot,
    pub(super) tx_queue_bytes: usize,
    pub(super) in_flight_bytes: u64,
    pub(super) cwnd_bytes: u64,
    pub(super) pacer_waiting: bool,
    pub(super) path_stalled: bool,
    pub(super) path_doubt: bool,
    pub(super) app_limited: bool,
    pub(super) policer_capped: bool,
    pub(super) wmax_capped: bool,
    pub(super) train_capped: bool,
}

pub(super) struct ConnTrace {
    pub(super) sink: Arc<TraceSink>,
    next_at: Instant,
    last_rto: Option<(Instant, u32)>,
    pub(super) interval_batch_partial: bool,
    pub(super) interval_batch_block: bool,
    pub(super) interval_send_err: bool,
    pub(super) interval_mtu_fallback: bool,
    pub(super) interval_path_stalled: bool,
    reason_buf: String,
}

impl ConnTrace {
    pub(super) fn from_env(now: Instant) -> Option<Box<Self>> {
        let sink = TraceSink::from_env()?;
        Some(Self::with_sink(sink, now))
    }

    pub(super) fn with_sink(sink: Arc<TraceSink>, now: Instant) -> Box<Self> {
        Box::new(Self {
            sink,
            next_at: now,
            last_rto: None,
            interval_batch_partial: false,
            interval_batch_block: false,
            interval_send_err: false,
            interval_mtu_fallback: false,
            interval_path_stalled: false,
            reason_buf: String::with_capacity(64),
        })
    }

    #[inline]
    pub(super) fn note_rto(&mut self, now: Instant, pto_count: u32) {
        self.last_rto = Some((now, pto_count.max(1)));
    }

    #[inline]
    pub(super) fn should_emit(&mut self, now: Instant, force: bool) -> bool {
        if !force && now < self.next_at {
            return false;
        }
        while self.next_at <= now {
            self.next_at += TRACE_INTERVAL;
        }
        true
    }

    pub(super) fn format_reason(&mut self, now: Instant, s: &StallInputs) -> &str {
        self.reason_buf.clear();
        let push = |buf: &mut String, tag: &str| {
            if !buf.is_empty() {
                buf.push('+');
            }
            buf.push_str(tag);
        };
        if let Some((at, count)) = self.last_rto {
            let age = now.saturating_duration_since(at);
            if age <= Duration::from_secs(1) {
                if !self.reason_buf.is_empty() {
                    self.reason_buf.push('+');
                }
                let _ = write!(self.reason_buf, "pto{}@{}ms", count, age.as_millis());
            }
        }
        if std::mem::take(&mut self.interval_batch_partial) {
            push(&mut self.reason_buf, "batch_partial");
        }
        if std::mem::take(&mut self.interval_batch_block) {
            push(&mut self.reason_buf, "batch_block");
        }
        if std::mem::take(&mut self.interval_send_err) {
            push(&mut self.reason_buf, "send_err");
        }
        if std::mem::take(&mut self.interval_mtu_fallback) {
            push(&mut self.reason_buf, "mtu_fallback");
        }
        if std::mem::take(&mut self.interval_path_stalled) {
            push(&mut self.reason_buf, "route_stall");
        }
        if s.path_stalled {
            push(&mut self.reason_buf, "path_stalled");
        } else if s.path_doubt {
            push(&mut self.reason_buf, "path_doubt");
        }
        if s.mux.conn_fc_blocked {
            push(&mut self.reason_buf, "fc_conn");
        } else if s.mux.stream_fc_blocked {
            push(&mut self.reason_buf, "fc_stream");
        }
        if s.tx_queue_bytes > 0 && s.in_flight_bytes >= s.cwnd_bytes {
            push(&mut self.reason_buf, "cwnd");
        }
        if s.tx_queue_bytes > 0 && s.pacer_waiting {
            push(&mut self.reason_buf, "pacer");
        }
        if s.policer_capped {
            push(&mut self.reason_buf, "policer_cap");
        }
        if s.wmax_capped {
            push(&mut self.reason_buf, "wmax_cap");
        }
        if s.train_capped {
            push(&mut self.reason_buf, "train_cap");
        }
        if s.mux.rx_hol_blocked {
            push(&mut self.reason_buf, "rx_hol");
        }
        if self.reason_buf.is_empty() {
            if s.tx_queue_bytes == 0 && s.in_flight_bytes == 0 {
                self.reason_buf.push_str("idle");
            } else if s.tx_queue_bytes == 0 && s.app_limited {
                self.reason_buf.push_str("app_limited");
            } else {
                self.reason_buf.push_str("none");
            }
        }
        &self.reason_buf
    }
}
