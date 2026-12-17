//! What the history says: boots (how high the load went and how long until it calmed down),
//! days, and busy periods with the process most often on top. Pure functions over rows, so
//! the window, `--report` and the tests share them.
//!
//! Averages are weighted by time: the recorder samples every 10 s while the Mac is busy and
//! every 30 s otherwise, so a plain mean of samples would count busy moments three times.

use std::collections::HashMap;
use std::fmt::Write as _;

use crate::history::{Row, local_parts};

/// A sample stands for the time until the next one, but never more than this (the normal
/// cadence): a gap means the Mac was asleep or off, not idle.
pub const MAX_WEIGHT_S: i64 = 30;
/// The boot storm is looked for in the first half hour after a boot,
const BOOT_WINDOW_S: u64 = 30 * 60;
/// and only when recording began within 10 minutes of the boot; later, it's over.
const BOOT_SEEN_S: u64 = 10 * 60;
/// Samples in the same boot at most this far apart belong to the same busy period.
const JOIN_GAP_S: u64 = 60;

/// When the Mac counts as busy or calm, scaled to its size.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Limits {
    /// Busy at a 1-minute load average of twice the core count or more (20 on a 10-core
    /// Mac): twice as many threads want a core as there are cores.
    pub busy_load: f32,
    /// Calm again below one runnable thread per core.
    pub calm_load: f32,
    /// Defender at half a core or more counts as busy too, for the sampling cadence.
    pub busy_defender: f32,
}

impl Limits {
    pub fn for_cores(cores: usize) -> Limits {
        let n = cores.max(1) as f32;
        Limits { busy_load: 2.0 * n, calm_load: n, busy_defender: 50.0 }
    }

    pub fn here() -> Limits {
        Limits::for_cores(cores())
    }
}

pub fn cores() -> usize {
    std::thread::available_parallelism().map_or(8, |n| n.get())
}

#[derive(Clone, Debug, PartialEq)]
pub struct Boot {
    /// When the Mac started, epoch seconds.
    pub at: i64,
    pub offset_min: i32,
    /// Uptime at the first sample: large when recording started long after the boot.
    pub first_seen_s: u64,
    /// The highest load in the first half hour, and when (uptime). `None` when recording
    /// began more than 10 minutes after the boot.
    pub peak: Option<(f32, u64)>,
    /// Uptime when the load first fell below calm after that peak; `None` if it never did or
    /// was never above it.
    pub calm_after_s: Option<u64>,
    /// Defender's average CPU in the first 10 minutes, percent of one core.
    pub defender_first10: Option<f32>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Day {
    /// "2026-12-17", local.
    pub date: String,
    pub samples: usize,
    /// Seconds the samples cover.
    pub covered_s: i64,
    pub defender_avg: f32,
    pub defender_max: f32,
    /// Share of the time Defender used half a core or more, percent.
    pub defender_high_pct: f32,
    pub load_avg: f32,
    /// Share of the time the Mac was busy, percent.
    pub busy_pct: f32,
    /// The process most often on top while busy.
    pub top_busy: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Busy {
    pub start: i64,
    pub offset_min: i32,
    pub seconds: i64,
    pub peak_load: f32,
    pub defender_avg: f32,
    pub top: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Summary {
    pub samples: usize,
    pub covered_s: i64,
    /// Defender's time-weighted average CPU, percent of one core.
    pub defender_avg: f32,
    pub defender_max: f32,
    /// Average disk reads, MB/s, over the rows that have them.
    pub read_avg: Option<f32>,
    pub boots: Vec<Boot>,
    pub days: Vec<Day>,
    pub busy: Vec<Busy>,
}

impl Summary {
    pub fn busy_seconds(&self) -> i64 {
        self.busy.iter().map(|b| b.seconds).sum()
    }
}

/// How long each row stands for: until the next row, at most `MAX_WEIGHT_S`.
pub fn weights(rows: &[Row]) -> Vec<i64> {
    (0..rows.len())
        .map(|i| rows.get(i + 1).map_or(MAX_WEIGHT_S, |next| (next.t - rows[i].t).clamp(1, MAX_WEIGHT_S)))
        .collect()
}

/// The most frequent name, the first seen winning a tie.
fn most_often<'a>(names: impl Iterator<Item = &'a str>) -> Option<String> {
    let mut counts: HashMap<&str, (usize, usize)> = HashMap::new();
    for (i, name) in names.filter(|n| !n.is_empty()).enumerate() {
        counts.entry(name).or_insert((0, i)).0 += 1;
    }
    counts.into_iter().max_by(|a, b| a.1.0.cmp(&b.1.0).then(b.1.1.cmp(&a.1.1))).map(|(n, _)| n.to_owned())
}

/// Rows must be oldest first.
pub fn summarize(rows: &[Row], limits: Limits) -> Summary {
    let w = weights(rows);
    let mut s = Summary { samples: rows.len(), ..Summary::default() };
    let total_w: i64 = w.iter().sum();
    s.covered_s = total_w;
    if rows.is_empty() {
        return s;
    }
    s.defender_avg = rows.iter().zip(&w).map(|(r, w)| r.defender_cpu * *w as f32).sum::<f32>() / total_w.max(1) as f32;
    s.defender_max = rows.iter().map(|r| r.defender_cpu).fold(0.0, f32::max);
    let reads: Vec<(f32, i64)> = rows.iter().zip(&w).filter_map(|(r, w)| r.read_mb_s.map(|v| (v, *w))).collect();
    let read_w: i64 = reads.iter().map(|x| x.1).sum();
    s.read_avg = (read_w > 0).then(|| reads.iter().map(|(v, w)| v * *w as f32).sum::<f32>() / read_w as f32);
    s.boots = boots(rows, limits);
    s.days = days(rows, &w, limits);
    s.busy = busy(rows, &w, limits);
    s
}

/// Index ranges of rows that belong to one boot.
fn boot_runs(rows: &[Row]) -> Vec<std::ops::Range<usize>> {
    let mut runs = vec![];
    let mut start = 0;
    for i in 1..rows.len() {
        let (a, b) = (&rows[i - 1], &rows[i]);
        if b.uptime_s < a.uptime_s || (b.boot() - a.boot()).abs() > 120 {
            runs.push(start..i);
            start = i;
        }
    }
    if !rows.is_empty() {
        runs.push(start..rows.len());
    }
    runs
}

fn boots(rows: &[Row], limits: Limits) -> Vec<Boot> {
    boot_runs(rows)
        .into_iter()
        .map(|run| {
            let rs = &rows[run];
            let first = &rs[0];
            let peak = rs
                .iter()
                .filter(|r| first.uptime_s <= BOOT_SEEN_S && r.uptime_s <= BOOT_WINDOW_S)
                .fold(None, |best: Option<(f32, u64)>, r| match best {
                    Some((l, _)) if l >= r.load1 => best,
                    _ => Some((r.load1, r.uptime_s)),
                });
            let calm_after_s = peak.filter(|(l, _)| *l >= limits.calm_load).and_then(|(_, at)| {
                rs.iter().find(|r| r.uptime_s > at && r.load1 < limits.calm_load).map(|r| r.uptime_s)
            });
            let first10: Vec<f32> = rs.iter().filter(|r| r.uptime_s <= 600).map(|r| r.defender_cpu).collect();
            Boot {
                at: first.boot(),
                offset_min: first.offset_min,
                first_seen_s: first.uptime_s,
                peak,
                calm_after_s,
                defender_first10: (!first10.is_empty()).then(|| first10.iter().sum::<f32>() / first10.len() as f32),
            }
        })
        .collect()
}

fn days(rows: &[Row], w: &[i64], limits: Limits) -> Vec<Day> {
    let mut out: Vec<Day> = vec![];
    let mut acc = (0f32, 0f32, 0i64, 0i64); // defender·w, load·w, high w, busy w
    let mut tops: Vec<&str> = vec![];
    let flush = |out: &mut Vec<Day>, acc: &mut (f32, f32, i64, i64), tops: &mut Vec<&str>| {
        if let Some(d) = out.last_mut() {
            let cw = d.covered_s.max(1) as f32;
            d.defender_avg = acc.0 / cw;
            d.load_avg = acc.1 / cw;
            d.defender_high_pct = acc.2 as f32 / cw * 100.0;
            d.busy_pct = acc.3 as f32 / cw * 100.0;
            d.top_busy = most_often(tops.iter().copied());
        }
        *acc = (0.0, 0.0, 0, 0);
        tops.clear();
    };
    for (r, w) in rows.iter().zip(w) {
        let date = r.date();
        if out.last().is_none_or(|d| d.date != date) {
            flush(&mut out, &mut acc, &mut tops);
            out.push(Day {
                date,
                samples: 0,
                covered_s: 0,
                defender_avg: 0.0,
                defender_max: 0.0,
                defender_high_pct: 0.0,
                load_avg: 0.0,
                busy_pct: 0.0,
                top_busy: None,
            });
        }
        let Some(d) = out.last_mut() else { continue };
        d.samples += 1;
        d.covered_s += w;
        d.defender_max = d.defender_max.max(r.defender_cpu);
        acc.0 += r.defender_cpu * *w as f32;
        acc.1 += r.load1 * *w as f32;
        if r.defender_cpu >= limits.busy_defender {
            acc.2 += w;
        }
        if r.load1 >= limits.busy_load {
            acc.3 += w;
            tops.push(&r.top_proc);
        }
    }
    flush(&mut out, &mut acc, &mut tops);
    out
}

fn busy(rows: &[Row], w: &[i64], limits: Limits) -> Vec<Busy> {
    let mut out: Vec<Busy> = vec![];
    // Per open period: its rows' (defender sum, count, top names, last row index).
    let mut def = (0f32, 0usize);
    let mut tops: Vec<&str> = vec![];
    let mut last: Option<usize> = None;
    let close = |out: &mut Vec<Busy>, def: &mut (f32, usize), tops: &mut Vec<&str>| {
        if let Some(b) = out.last_mut() {
            b.defender_avg = def.0 / def.1.max(1) as f32;
            b.top = most_often(tops.iter().copied());
        }
        *def = (0.0, 0);
        tops.clear();
    };
    for (i, r) in rows.iter().enumerate() {
        if r.load1 < limits.busy_load {
            continue;
        }
        let joins = last.is_some_and(|j| {
            let p = &rows[j];
            (r.boot() - p.boot()).abs() <= 120 && r.uptime_s >= p.uptime_s && r.uptime_s - p.uptime_s <= JOIN_GAP_S
        });
        if !joins {
            close(&mut out, &mut def, &mut tops);
            out.push(Busy { start: r.t, offset_min: r.offset_min, seconds: 0, peak_load: 0.0, defender_avg: 0.0, top: None });
        }
        if let Some(b) = out.last_mut() {
            b.seconds = r.t - b.start + w[i];
            b.peak_load = b.peak_load.max(r.load1);
        }
        def.0 += r.defender_cpu;
        def.1 += 1;
        tops.push(&r.top_proc);
        last = Some(i);
    }
    close(&mut out, &mut def, &mut tops);
    out
}

/// One chart column: the rows in `[start, start + secs)`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Bin {
    pub start: i64,
    pub secs: i64,
    /// Seconds the samples in it cover; 0 when the Mac was asleep or off.
    pub covered_s: i64,
    /// Defender, percent of one core, time-weighted.
    pub defender_avg: f32,
    pub defender_max: f32,
    /// Everything, percent of one core summed (as `ps` counts).
    pub total_avg: f32,
    pub load_avg: f32,
    pub load_max: f32,
    pub read_avg: Option<f32>,
}

/// `[from, to)` cut into `n` equal columns. Rows oldest first.
pub fn bins(rows: &[Row], from: i64, to: i64, n: usize) -> Vec<Bin> {
    let n = n.max(1);
    let secs = ((to - from).max(1) as f64 / n as f64).ceil() as i64;
    let mut out: Vec<Bin> = (0..n).map(|i| Bin { start: from + i as i64 * secs, secs, ..Bin::default() }).collect();
    let mut reads = vec![(0f32, 0i64); n];
    let first = rows.partition_point(|r| r.t < from);
    let w = weights(&rows[first..]);
    for (r, w) in rows[first..].iter().zip(w) {
        if r.t >= to {
            break;
        }
        let i = (((r.t - from) / secs) as usize).min(n - 1);
        let b = &mut out[i];
        b.covered_s += w;
        b.defender_avg += r.defender_cpu * w as f32;
        b.total_avg += r.total_cpu * w as f32;
        b.load_avg += r.load1 * w as f32;
        b.defender_max = b.defender_max.max(r.defender_cpu);
        b.load_max = b.load_max.max(r.load1);
        if let Some(v) = r.read_mb_s {
            reads[i].0 += v * w as f32;
            reads[i].1 += w;
        }
    }
    for (b, (rs, rw)) in out.iter_mut().zip(reads) {
        if b.covered_s > 0 {
            let cw = b.covered_s as f32;
            b.defender_avg /= cw;
            b.total_avg /= cw;
            b.load_avg /= cw;
        }
        b.read_avg = (rw > 0).then(|| rs / rw as f32);
    }
    out
}

/// The history the window shows, summed up once a minute off the UI thread.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Past {
    pub now: i64,
    pub limits: Option<Limits>,
    /// The past 24 hours, 7 days and 30 days.
    pub ranges: Vec<Stretch>,
    /// When the oldest row in the history was taken.
    pub first: Option<i64>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Stretch {
    pub from: i64,
    pub to: i64,
    pub summary: Summary,
    pub bins: Vec<Bin>,
}

/// The ranges as (seconds, columns): 10-minute columns for a day, hours for a week, 4 hours
/// for 30 days.
pub const STRETCHES: [(i64, usize); 3] = [(86_400, 144), (7 * 86_400, 168), (30 * 86_400, 180)];

impl Past {
    /// Rows oldest first, covering at least the longest stretch.
    pub fn build(rows: &[Row], now: i64, limits: Limits) -> Past {
        let ranges = STRETCHES
            .iter()
            .map(|(secs, n)| {
                let from = now - secs;
                let i = rows.partition_point(|r| r.t < from);
                Stretch { from, to: now, summary: summarize(&rows[i..], limits), bins: bins(&rows[i..], from, now, *n) }
            })
            .collect();
        Past { now, limits: Some(limits), ranges, first: rows.first().map(|r| r.t) }
    }

    pub fn week(&self) -> Option<&Stretch> {
        self.ranges.get(1)
    }
}

/// Thirty made-up working days for the demo and its screenshots: the Mac starts at 08:00 on
/// weekdays with a boot storm, sleeps at night and at weekends, and has a few builds that
/// keep it busy. Every 30 seconds, ending at `now`.
pub fn demo_rows(now: i64) -> Vec<Row> {
    let mut seed = 0x9e37_79b9u32;
    let mut rnd = move || {
        seed ^= seed << 13;
        seed ^= seed >> 17;
        seed ^= seed << 5;
        (seed % 10_000) as f32 / 10_000.0
    };
    let offset = 60;
    let mut rows = vec![];
    let tops = ["Safari", "Mail", "WindowServer", "Xcode", "Slack"];
    let first_day = (now + offset as i64 * 60).div_euclid(86_400) - 30;
    for day in first_day..=first_day + 30 {
        // Thursday is day 0 since the epoch; skip Saturdays and Sundays.
        if matches!(day.rem_euclid(7), 2 | 3) {
            continue;
        }
        let boot = day * 86_400 + 8 * 3600 - offset as i64 * 60 + (rnd() * 1200.0) as i64;
        let storm = 150.0 + rnd() * 330.0;
        let build_at = 3600 * (2 + (rnd() * 6.0) as u64);
        let build_len = 120 + (rnd() * 900.0) as u64;
        for up in (30..9 * 3600u64).step_by(30) {
            let t = boot + up as i64;
            if t > now {
                break;
            }
            let (load, defender, top) = if up < 600 {
                let k = up as f32 / 600.0;
                (storm * (1.0 - k) * (k * 6.0).min(1.0) + 4.0, 180.0 * (1.0 - k) + 20.0, "loginwindow")
            } else if (build_at..build_at + build_len).contains(&up) {
                (24.0 + rnd() * 20.0, 45.0 + rnd() * 40.0, "rustc")
            } else {
                (2.0 + rnd() * 5.0, 8.0 + rnd() * 22.0, tops[(rnd() * tops.len() as f32) as usize % tops.len()])
            };
            let cpu = |share: f32| defender * share;
            rows.push(Row {
                t,
                offset_min: offset,
                uptime_s: up,
                load1: load,
                runnable: (load / 3.0) as u32 + 1,
                defender_cpu: defender,
                defender_mb: 1000.0 + rnd() * 80.0,
                total_cpu: defender + load * 12.0 + rnd() * 60.0,
                top_proc: top.to_owned(),
                top_cpu: 20.0 + rnd() * 60.0,
                power: "ac".to_owned(),
                read_mb_s: Some(1.0 + rnd() * 6.0 + if up < 600 { 40.0 } else { 0.0 }),
                groups: Some([cpu(0.45), cpu(0.4), cpu(0.1), 0.0, cpu(0.05)]),
                source: "recorder".to_owned(),
            });
        }
    }
    rows
}

/// "2026-12-17 09:45".
pub fn stamp(t: i64, offset_min: i32) -> String {
    let (y, mo, d, h, mi, _) = local_parts(t, offset_min);
    format!("{y:04}-{mo:02}-{d:02} {h:02}:{mi:02}")
}

/// "Thu 17.12 09:45".
pub fn short_stamp(t: i64, offset_min: i32) -> String {
    let (_, mo, d, h, mi, _) = local_parts(t, offset_min);
    let days = (t + offset_min as i64 * 60).div_euclid(86_400);
    let wd = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"][days.rem_euclid(7) as usize];
    format!("{wd} {d}.{mo} {h:02}:{mi:02}")
}

/// "4 min", "1 h 5 min", "45 s".
pub fn duration(secs: i64) -> String {
    match secs {
        s if s < 60 => format!("{s} s"),
        s if s < 3600 => format!("{} min", (s + 30) / 60),
        s if s >= 10 * 3600 => format!("{} h", (s + 1800) / 3600),
        s => {
            let m = (s + 30) / 60;
            if m % 60 == 0 { format!("{} h", m / 60) } else { format!("{} h {} min", m / 60, m % 60) }
        }
    }
}

/// The text `--report` prints: boots, days, and the last 25 busy periods.
pub fn report(s: &Summary, days: i64, limits: Limits) -> String {
    let mut o = String::new();
    let _ = writeln!(o, "Defender Watch history, past {days} days: {} samples covering {}.", s.samples, duration(s.covered_s));
    let _ = writeln!(o, "Defender used {:.0}% of one core on average (peak {:.0}%).", s.defender_avg, s.defender_max);
    let _ = writeln!(o);
    let _ = writeln!(o, "BOOTS (load = 1-minute load average; calm = minutes until it fell below {:.0})", limits.calm_load);
    let _ = writeln!(o, "{:<16} {:>9} {:>7} {:>9} {:>9} {:>23}", "boot", "seen from", "peak", "peak at", "calm at", "defender, first 10 min");
    for b in &s.boots {
        let (peak, at) = b.peak.map_or(("-".to_owned(), "-".to_owned()), |(l, at)| (format!("{l:.0}"), format!("{:.1} m", at as f32 / 60.0)));
        let calm = b.calm_after_s.map_or("-".to_owned(), |c| format!("{:.1} m", c as f32 / 60.0));
        let first10 = b.defender_first10.map_or("-".to_owned(), |d| format!("{d:.0} %"));
        let seen = format!("{:.1} m", b.first_seen_s as f32 / 60.0);
        let _ = writeln!(o, "{:<16} {:>9} {:>7} {:>9} {:>9} {:>23}", stamp(b.at, b.offset_min), seen, peak, at, calm, first10);
    }
    if s.boots.is_empty() {
        let _ = writeln!(o, "(none)");
    }
    let _ = writeln!(o);
    let _ = writeln!(o, "DAYS (defender CPU in % of one core; busy = load >= {:.0}; shares are of the time recorded)", limits.busy_load);
    let _ = writeln!(o, "{:<10} {:>8} {:>9} {:>8} {:>8} {:>11} {:>9} {:>6}  most often on top when busy",
        "day", "samples", "recorded", "def avg", "def max", "def >= 50%", "load avg", "busy");
    for d in &s.days {
        let _ = writeln!(o, "{:<10} {:>8} {:>9} {:>7.0}% {:>7.0}% {:>10.0}% {:>9.1} {:>5.0}%  {}",
            d.date, d.samples, duration(d.covered_s), d.defender_avg, d.defender_max, d.defender_high_pct, d.load_avg, d.busy_pct,
            d.top_busy.as_deref().unwrap_or("-"));
    }
    let _ = writeln!(o);
    let _ = writeln!(o, "BUSY PERIODS (load >= {:.0}; the last 25)", limits.busy_load);
    let _ = writeln!(o, "{:<16} {:>9} {:>6} {:>8}  most often on top", "start", "length", "peak", "def avg");
    for b in s.busy.iter().skip(s.busy.len().saturating_sub(25)) {
        let _ = writeln!(o, "{:<16} {:>9} {:>6.0} {:>7.0}%  {}",
            stamp(b.start, b.offset_min), duration(b.seconds), b.peak_load, b.defender_avg, b.top.as_deref().unwrap_or("-"));
    }
    if s.busy.is_empty() {
        let _ = writeln!(o, "(none)");
    }
    o
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::timeline::days_from_civil;

    const LIMITS: Limits = Limits { busy_load: 20.0, calm_load: 10.0, busy_defender: 50.0 };

    fn r(t: i64, uptime_s: u64, load1: f32, defender_cpu: f32, top: &str) -> Row {
        Row {
            t,
            offset_min: 60,
            uptime_s,
            load1,
            runnable: 2,
            defender_cpu,
            defender_mb: 900.0,
            total_cpu: 100.0,
            top_proc: top.into(),
            top_cpu: 20.0,
            power: "ac".into(),
            read_mb_s: None,
            groups: None,
            source: "recorder".into(),
        }
    }

    /// A made-up day: a boot at 08:00 local with a storm, a quiet morning, a build at 10:00
    /// and a short sleep, then a second boot in the afternoon that the recorder only saw
    /// from its 40th minute.
    fn day() -> Vec<Row> {
        let boot = days_from_civil(2026, 3, 2) * 86_400 + 7 * 3600; // 08:00 at +0100
        let mut rows = vec![];
        // 0–20 min after boot, every 10 s: the load climbs to 300 at 90 s, falls below 10 at 6 min.
        for i in 1..=120u64 {
            let up = i * 10;
            let load = if up <= 90 { up as f32 * 3.33 } else if up < 360 { 300.0 - (up - 90) as f32 * 1.08 } else { 4.0 };
            rows.push(r(boot + up as i64, up, load, if up <= 600 { 150.0 } else { 20.0 }, if up < 300 { "loginwindow" } else { "Finder" }));
        }
        // 20 min to 2 h, every 30 s, calm.
        for up in (1230..7200u64).step_by(30) {
            rows.push(r(boot + up as i64, up, 3.0, 10.0, "Mail"));
        }
        // 2 h: a 3-minute build, every 10 s, load 40, with one 50 s lull that joins.
        for up in (7200..7380u64).step_by(10) {
            let lull = (7260..7300).contains(&up);
            rows.push(r(boot + up as i64, up, if lull { 5.0 } else { 40.0 }, 60.0, if up % 30 == 0 { "ld" } else { "rustc" }));
        }
        // Asleep from 2 h 3 min to 4 h, then calm until 5 h.
        for up in (14_400..18_000u64).step_by(30) {
            rows.push(r(boot + up as i64, up, 2.0, 8.0, "Mail"));
        }
        // A second boot at 14:00, first seen 40 min in.
        let boot2 = boot + 6 * 3600;
        for up in (2400..3000u64).step_by(30) {
            rows.push(r(boot2 + up as i64, up, if up == 2700 { 25.0 } else { 6.0 }, 12.0, "Safari"));
        }
        rows
    }

    #[test]
    fn boots_have_a_peak_and_a_calm_time() {
        let s = summarize(&day(), LIMITS);
        assert_eq!(s.boots.len(), 2);
        let b = &s.boots[0];
        assert_eq!(stamp(b.at, b.offset_min), "2026-03-02 08:00");
        let (peak, at) = b.peak.unwrap_or_default();
        assert!((peak - 299.7).abs() < 0.1, "{peak}");
        assert_eq!(at, 90);
        assert_eq!(b.calm_after_s, Some(360));
        assert_eq!(b.defender_first10, Some(150.0));
        // Seen only from minute 40: no storm to report.
        let late = &s.boots[1];
        assert_eq!(late.first_seen_s, 2400);
        assert_eq!(late.peak, None);
        assert_eq!(late.calm_after_s, None);
        assert_eq!(late.defender_first10, None);
    }

    #[test]
    fn busy_periods_join_short_lulls_and_name_the_top_process() {
        let s = summarize(&day(), LIMITS);
        // The boot storm, the build, and the single busy sample after the second boot.
        assert_eq!(s.busy.len(), 3);
        let storm = &s.busy[0];
        assert_eq!(storm.top.as_deref(), Some("loginwindow"));
        let build = &s.busy[1];
        assert_eq!(stamp(build.start, build.offset_min), "2026-03-02 10:00");
        // 7200 → 7370, plus 30 s for the last sample: the Mac went to sleep after it.
        assert_eq!(build.seconds, 200);
        assert_eq!(build.peak_load, 40.0);
        assert_eq!(build.top.as_deref(), Some("rustc"));
        assert_eq!(build.defender_avg, 60.0);
        assert_eq!(s.busy[2].seconds, 30);
        assert_eq!(s.busy[2].top.as_deref(), Some("Safari"));
    }

    #[test]
    fn averages_are_weighted_by_time_not_samples() {
        // 6 samples 10 s apart at 100 %, then 2 samples 30 s apart at 0 %: 60 s against 60 s.
        let mut rows: Vec<Row> = (0..6).map(|i| r(i * 10, 1000 + i as u64 * 10, 1.0, 100.0, "")).collect();
        rows.push(r(60, 1060, 1.0, 0.0, ""));
        rows.push(r(90, 1090, 1.0, 0.0, ""));
        let s = summarize(&rows, LIMITS);
        assert_eq!(s.covered_s, 120);
        assert!((s.defender_avg - 50.0).abs() < 1e-3, "{}", s.defender_avg);
        // A long gap (asleep) counts as one normal interval, not as hours.
        let gap = [r(0, 100, 1.0, 100.0, ""), r(36_000, 36_100, 1.0, 0.0, "")];
        assert_eq!(summarize(&gap, LIMITS).covered_s, 60);
    }

    #[test]
    fn days_split_on_local_midnight() {
        // 23:59:30 and 00:00:30 local (+0100).
        let midnight = days_from_civil(2026, 3, 3) * 86_400 - 3600;
        let rows = [r(midnight - 30, 5000, 30.0, 60.0, "a"), r(midnight + 30, 5060, 2.0, 0.0, "b")];
        let s = summarize(&rows, LIMITS);
        assert_eq!(s.days.len(), 2);
        assert_eq!(s.days[0].date, "2026-03-02");
        assert_eq!(s.days[0].busy_pct, 100.0);
        assert_eq!(s.days[0].defender_high_pct, 100.0);
        assert_eq!(s.days[0].top_busy.as_deref(), Some("a"));
        assert_eq!(s.days[1].date, "2026-03-03");
        assert_eq!(s.days[1].busy_pct, 0.0);
        assert_eq!(s.days[1].top_busy, None);
    }

    #[test]
    fn bins_leave_gaps_empty() {
        let rows = day();
        let boot = rows[0].boot();
        let b = bins(&rows, boot, boot + 6 * 3600, 6);
        assert_eq!(b.len(), 6);
        assert!(b[0].covered_s > 3000);
        assert!(b[2].covered_s > 0, "the build");
        assert_eq!(b[3].covered_s, 0, "asleep from 2 h 3 min to 4 h");
        assert_eq!(b[3].defender_avg, 0.0);
        assert!(b[0].load_max > 299.0);
        assert_eq!(b[0].read_avg, None);
    }

    #[test]
    fn limits_scale_with_cores() {
        assert_eq!(Limits::for_cores(10), LIMITS);
        assert_eq!(Limits::for_cores(8).busy_load, 16.0);
    }

    #[test]
    fn report_has_three_sections() {
        let text = report(&summarize(&day(), LIMITS), 7, LIMITS);
        assert!(text.contains("BOOTS"));
        assert!(text.contains("2026-03-02 08:00"));
        assert!(text.contains("rustc"));
        assert!(text.contains("BUSY PERIODS"));
        assert_eq!(duration(45), "45 s");
        assert_eq!(duration(3900), "1 h 5 min");
        assert_eq!(duration(198 * 3600 + 60), "198 h");
        assert_eq!(short_stamp(days_from_civil(2026, 12, 17) * 86_400 + 8 * 3600, 60), "Thu 17.12 09:00");
    }
}
