//! The recorded history: one row per sample from the background job's recorder, kept in
//! monthly CSV files on this Mac for about 400 days.
//!
//! The columns start with the ones of a simple shell logger's CSV (`time,uptime_s,load1,
//! runnable,defender_cpu,defender_mb,total_cpu,top_proc,top_cpu,power`), so such a file can be
//! imported as is, and add the startup disk's reads and the family's CPU per group.
//! Imported rows leave those extra columns empty.
//!
//! Units follow `ps`: CPU in percent of ONE core, summed over processes (so `total_cpu` on a
//! 10-core Mac goes up to 1000), memory in MB.

use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

use crate::timeline::{civil_from_days, days_from_civil};

pub const HEADER: &str = "time,uptime_s,load1,runnable,defender_cpu,defender_mb,total_cpu,top_proc,top_cpu,power,\
disk_read_mb_s,cpu_defender,cpu_sysext,cpu_telemetry,cpu_dlp,cpu_intune,source";

/// History older than this is deleted, a month file at a time.
pub const KEEP_DAYS: i64 = 400;

/// CPU per group, in `state::Group` order: Defender, SysExt, Telemetry, Dlp, Intune.
pub type Groups = [f32; 5];

#[derive(Clone, Debug, PartialEq)]
pub struct Row {
    /// UTC epoch seconds.
    pub t: i64,
    /// Local time minus UTC, minutes, when the row was written.
    pub offset_min: i32,
    pub uptime_s: u64,
    pub load1: f32,
    /// Processes with a thread on a core or waiting for one.
    pub runnable: u32,
    /// The watched family's CPU, percent of one core.
    pub defender_cpu: f32,
    pub defender_mb: f32,
    /// Every process's CPU, summed, percent of one core.
    pub total_cpu: f32,
    /// The busiest process outside the family (its name only), and its CPU.
    pub top_proc: String,
    pub top_cpu: f32,
    /// "ac", "battery" or "?".
    pub power: String,
    /// The startup disk's reads (the whole Mac's: Defender's own reads need root to see),
    /// MB/s over the interval. `None` in imported rows.
    pub read_mb_s: Option<f32>,
    pub groups: Option<Groups>,
    /// "recorder", or "import" for rows read from another logger's CSV.
    pub source: String,
}

impl Row {
    /// "2026-12-17 09:45:12+0100".
    pub fn time_text(&self) -> String {
        let (y, mo, d, h, mi, s) = local_parts(self.t, self.offset_min);
        let off = self.offset_min;
        let sign = if off < 0 { '-' } else { '+' };
        format!("{y:04}-{mo:02}-{d:02} {h:02}:{mi:02}:{s:02}{sign}{:02}{:02}", off.abs() / 60, off.abs() % 60)
    }

    /// The local date, "2026-12-17".
    pub fn date(&self) -> String {
        let (y, mo, d, ..) = local_parts(self.t, self.offset_min);
        format!("{y:04}-{mo:02}-{d:02}")
    }

    /// The local month, "2026-12": the file the row goes in.
    pub fn month(&self) -> String {
        let (y, mo, ..) = local_parts(self.t, self.offset_min);
        format!("{y:04}-{mo:02}")
    }

    /// The boot this row belongs to, as epoch seconds.
    pub fn boot(&self) -> i64 {
        self.t - self.uptime_s as i64
    }

    pub fn to_csv(&self) -> String {
        let opt = |v: Option<f32>, digits: usize| v.map_or(String::new(), |v| format!("{v:.digits$}"));
        let groups = match self.groups {
            Some(g) => g.iter().map(|v| format!("{v:.1}")).collect::<Vec<_>>().join(","),
            None => ",,,,".to_owned(),
        };
        format!(
            "{},{},{:.2},{},{:.1},{:.0},{:.0},{},{:.0},{},{},{},{}",
            self.time_text(),
            self.uptime_s,
            self.load1,
            self.runnable,
            self.defender_cpu,
            self.defender_mb,
            self.total_cpu,
            clean(&self.top_proc),
            self.top_cpu,
            clean(&self.power),
            opt(self.read_mb_s, 2),
            groups,
            clean(&self.source),
        )
    }

    /// One CSV line, ours or the older 10-column format. Lines without a time zone get the
    /// Mac's offset for that moment.
    pub fn parse(line: &str) -> Option<Row> {
        let f: Vec<&str> = line.trim_end().split(',').collect();
        if f.len() < 10 {
            return None;
        }
        let (t, offset_min) = parse_time(f[0])?;
        let num = |s: &str| s.trim().parse::<f32>().ok();
        let opt = |i: usize| f.get(i).and_then(|s| num(s));
        let groups = (11..16).map(opt).collect::<Option<Vec<f32>>>().and_then(|v| v.try_into().ok());
        Some(Row {
            t,
            offset_min,
            uptime_s: f[1].trim().parse().ok()?,
            load1: num(f[2])?,
            runnable: f[3].trim().parse().ok()?,
            defender_cpu: num(f[4])?,
            defender_mb: num(f[5])?,
            total_cpu: num(f[6])?,
            top_proc: f[7].to_owned(),
            top_cpu: num(f[8]).unwrap_or(0.0),
            power: f[9].to_owned(),
            read_mb_s: opt(10),
            groups,
            source: f.get(16).map_or("import", |s| if s.is_empty() { "import" } else { s }).to_owned(),
        })
    }
}

/// No commas or line breaks inside a field.
fn clean(s: &str) -> String {
    s.replace([',', '\n', '\r'], " ")
}

/// (year, month, day, hour, minute, second) in local time.
pub fn local_parts(t: i64, offset_min: i32) -> (i64, i64, i64, i64, i64, i64) {
    let local = t + offset_min as i64 * 60;
    let (y, mo, d) = civil_from_days(local.div_euclid(86_400));
    let s = local.rem_euclid(86_400);
    (y, mo, d, s / 3600, s / 60 % 60, s % 60)
}

/// "2026-12-17 09:45:12+0100" or "2026-12-17 09:45:12" (local, zone looked up) → (UTC epoch
/// seconds, offset minutes).
pub fn parse_time(s: &str) -> Option<(i64, i32)> {
    let s = s.trim();
    let num = |a: usize, b: usize| s.get(a..b)?.parse::<i64>().ok();
    let (y, mo, d, h, mi, sec) = (num(0, 4)?, num(5, 7)?, num(8, 10)?, num(11, 13)?, num(14, 16)?, num(17, 19)?);
    let local = days_from_civil(y, mo, d) * 86_400 + h * 3600 + mi * 60 + sec;
    let offset = match s.get(19..) {
        Some(z) if z.len() >= 5 => {
            let sign = match z.as_bytes()[0] {
                b'+' => 1,
                b'-' => -1,
                _ => return None,
            };
            sign * (z.get(1..3)?.parse::<i32>().ok()? * 60 + z.get(3..5)?.parse::<i32>().ok()?)
        }
        Some("") | None => {
            // Guess with the offset for the moment read as UTC, then correct once: right
            // except within an hour of a DST switch.
            let guess = local_offset_min(local);
            local_offset_min(local - guess as i64 * 60)
        }
        Some(_) => return None,
    };
    Some((local - offset as i64 * 60, offset))
}

/// The Mac's local time minus UTC at epoch second `t`, in minutes.
#[cfg(unix)]
pub fn local_offset_min(t: i64) -> i32 {
    let time = t as libc::time_t;
    // SAFETY: localtime_r only writes the `tm` we hand it, and reads `time`.
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    let ok = unsafe { !libc::localtime_r(&time, &mut tm).is_null() };
    if ok { (tm.tm_gmtoff / 60) as i32 } else { 0 }
}

#[cfg(not(unix))]
pub fn local_offset_min(_: i64) -> i32 {
    0
}

pub fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
}

/// `~/Library/Application Support/defender-watch/history`.
pub fn dir() -> PathBuf {
    let home = std::env::var_os("HOME").map_or_else(|| PathBuf::from("."), PathBuf::from);
    home.join("Library/Application Support/defender-watch/history")
}

fn month_file(dir: &Path, month: &str) -> PathBuf {
    dir.join(format!("{month}.csv"))
}

/// Writers (the recorder, an import) take this lock so an import's rewrite never loses a row
/// the recorder appends meanwhile.
fn lock(dir: &Path) -> std::io::Result<File> {
    std::fs::create_dir_all(dir)?;
    let f = OpenOptions::new().create(true).truncate(false).write(true).open(dir.join(".lock"))?;
    f.lock()?;
    Ok(f)
}

/// Append one row to its month's file, with a header when the file is new.
pub fn append(dir: &Path, row: &Row) -> std::io::Result<()> {
    let _lock = lock(dir)?;
    let path = month_file(dir, &row.month());
    let fresh = !path.exists();
    let mut f = OpenOptions::new().create(true).append(true).open(&path)?;
    let mut text = String::new();
    if fresh {
        text.push_str(HEADER);
        text.push('\n');
    }
    text.push_str(&row.to_csv());
    text.push('\n');
    f.write_all(text.as_bytes())
}

/// The month files, oldest first, as ("2026-12", path).
fn months(dir: &Path) -> Vec<(String, PathBuf)> {
    let Ok(entries) = std::fs::read_dir(dir) else { return vec![] };
    let mut out: Vec<(String, PathBuf)> = entries
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            let month = name.strip_suffix(".csv")?;
            (month.len() == 7 && month.as_bytes()[4] == b'-').then(|| (month.to_owned(), e.path()))
        })
        .collect();
    out.sort();
    out
}

fn read_file(path: &Path, since: i64, out: &mut Vec<Row>) {
    let Ok(f) = File::open(path) else { return };
    for line in BufReader::new(f).lines().map_while(Result::ok) {
        if let Some(row) = Row::parse(&line).filter(|r| r.t >= since) {
            out.push(row);
        }
    }
}

/// Every row at or after `since` (epoch seconds), oldest first.
pub fn read_since(dir: &Path, since: i64) -> Vec<Row> {
    // A month file can hold rows up to a day older than its name says (time zones), so
    // start a month early.
    let (y, mo, ..) = local_parts(since, 0);
    let (py, pmo) = if mo == 1 { (y - 1, 12) } else { (y, mo - 1) };
    let first = format!("{py:04}-{pmo:02}");
    let mut rows = vec![];
    for (month, path) in months(dir) {
        if month >= first {
            read_file(&path, since, &mut rows);
        }
    }
    rows.sort_by_key(|r| r.t);
    rows
}

/// Delete month files that ended more than `KEEP_DAYS` ago.
pub fn prune(dir: &Path, now: i64) -> usize {
    let cutoff = now - KEEP_DAYS * 86_400;
    let mut removed = 0;
    for (month, path) in months(dir) {
        let (Ok(y), Ok(mo)) = (month[..4].parse::<i64>(), month[5..].parse::<i64>()) else { continue };
        let (ny, nmo) = if mo == 12 { (y + 1, 1) } else { (y, mo + 1) };
        let end = days_from_civil(ny, nmo, 1) * 86_400;
        if end < cutoff && std::fs::remove_file(&path).is_ok() {
            removed += 1;
        }
    }
    removed
}

/// Read rows from other CSV files (the 10-column logger format or ours) into the history.
/// Only rows older than the oldest one already recorded are taken, so running it twice, or
/// on a log that kept running next to the recorder, adds nothing twice. Returns (imported,
/// skipped).
pub fn import(dir: &Path, files: &[PathBuf]) -> std::io::Result<(usize, usize)> {
    let _lock = lock(dir)?;
    let oldest = months(dir).first().and_then(|(_, path)| {
        let mut rows = vec![];
        read_file(path, i64::MIN, &mut rows);
        rows.iter().map(|r| r.t).min()
    });
    let mut new: Vec<Row> = vec![];
    let mut skipped = 0;
    for file in files {
        let f = File::open(file)?;
        for line in BufReader::new(f).lines().map_while(Result::ok) {
            if line.starts_with("time,") || line.trim().is_empty() {
                continue;
            }
            match Row::parse(&line) {
                Some(row) if oldest.is_none_or(|o| row.t < o) => new.push(row),
                _ => skipped += 1,
            }
        }
    }
    new.sort_by_key(|r| r.t);
    new.dedup_by_key(|r| r.t);
    let imported = new.len();
    let mut by_month: std::collections::BTreeMap<String, Vec<Row>> = Default::default();
    for row in new {
        by_month.entry(row.month()).or_default().push(row);
    }
    for (month, rows) in by_month {
        let path = month_file(dir, &month);
        let mut all = rows;
        read_file(&path, i64::MIN, &mut all);
        all.sort_by_key(|r| r.t);
        let mut text = format!("{HEADER}\n");
        for row in &all {
            text.push_str(&row.to_csv());
            text.push('\n');
        }
        let tmp = dir.join(format!(".{month}.csv.tmp"));
        std::fs::write(&tmp, text)?;
        std::fs::rename(&tmp, &path)?;
    }
    Ok((imported, skipped))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("dw-history-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    pub fn row(t: i64, uptime_s: u64, load1: f32, defender_cpu: f32, top: &str) -> Row {
        Row {
            t,
            offset_min: 60,
            uptime_s,
            load1,
            runnable: 2,
            defender_cpu,
            defender_mb: 900.0,
            total_cpu: 150.0,
            top_proc: top.into(),
            top_cpu: 30.0,
            power: "ac".into(),
            read_mb_s: Some(0.25),
            groups: Some([10.0, 5.0, 1.0, 0.0, 0.5]),
            source: "recorder".into(),
        }
    }

    #[test]
    fn rows_round_trip_through_csv() {
        let r = row(1_797_500_000, 1789, 6.98, 24.0, "Some App");
        let line = r.to_csv();
        assert_eq!(line.split(',').count(), HEADER.split(',').count());
        assert_eq!(Row::parse(&line), Some(r));
    }

    #[test]
    fn times_carry_their_zone() {
        let (t, off) = parse_time("2026-12-17 09:45:12+0100").unwrap_or_default();
        assert_eq!(off, 60);
        let r = Row { t, offset_min: off, ..row(0, 0, 0.0, 0.0, "") };
        assert_eq!(r.time_text(), "2026-12-17 09:45:12+0100");
        assert_eq!(r.date(), "2026-12-17");
        assert_eq!(r.month(), "2026-12");
        assert_eq!(parse_time("2026-07-01 00:30:00-0230").map(|x| x.1), Some(-150));
        assert!(parse_time("17.12.2026").is_none());
    }

    #[test]
    fn old_ten_column_rows_parse_without_extras() {
        let r = Row::parse("2026-12-17 09:46:14,1851,5.15,2,3,913,326,Some Helper (Renderer),165,battery");
        let r = r.unwrap_or_else(|| row(0, 0, 0.0, 0.0, ""));
        assert_eq!(r.uptime_s, 1851);
        assert_eq!(r.top_proc, "Some Helper (Renderer)");
        assert_eq!(r.power, "battery");
        assert_eq!(r.read_mb_s, None);
        assert_eq!(r.groups, None);
        assert_eq!(r.source, "import");
        assert!(Row::parse("time,uptime_s,load1").is_none());
    }

    #[test]
    fn append_read_and_prune() {
        let dir = scratch("append");
        let t0 = days_from_civil(2026, 11, 30) * 86_400 + 22 * 3600 + 59 * 60;
        for i in 0..4 {
            let _ = append(&dir, &row(t0 + i * 30, 100 + i as u64 * 30, 1.0, 2.0, "x"));
        }
        // 22:59 UTC + 1 h lands in December for the last rows.
        assert!(dir.join("2026-11.csv").exists());
        assert!(dir.join("2026-12.csv").exists());
        let rows = read_since(&dir, t0 + 30);
        assert_eq!(rows.len(), 3);
        assert!(rows.windows(2).all(|w| w[0].t < w[1].t));
        assert_eq!(prune(&dir, t0 + 300 * 86_400), 0);
        assert_eq!(prune(&dir, t0 + 405 * 86_400), 1);
        assert_eq!(read_since(&dir, 0).len(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn import_takes_only_older_rows_once() {
        let dir = scratch("import");
        let t0 = days_from_civil(2026, 12, 10) * 86_400;
        let _ = append(&dir, &row(t0 + 3600, 4000, 1.0, 2.0, "x"));
        let old = dir.with_extension("old.csv");
        let lines = [
            "time,uptime_s,load1,runnable,defender_cpu,defender_mb,total_cpu,top_proc,top_cpu,power".to_owned(),
            Row { source: "import".into(), read_mb_s: None, groups: None, ..row(t0, 400, 30.0, 80.0, "a") }.to_csv(),
            Row { source: "import".into(), read_mb_s: None, groups: None, ..row(t0 + 30, 430, 25.0, 60.0, "b") }.to_csv(),
            // Overlaps what the recorder already has: skipped.
            row(t0 + 3600, 4000, 1.0, 2.0, "x").to_csv(),
            "garbage".to_owned(),
        ];
        let _ = std::fs::write(&old, lines.join("\n"));
        let first = import(&dir, std::slice::from_ref(&old)).unwrap_or_default();
        assert_eq!(first, (2, 2));
        let again = import(&dir, std::slice::from_ref(&old)).unwrap_or_default();
        assert_eq!(again.0, 0);
        let rows = read_since(&dir, 0);
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].top_proc, "a");
        assert_eq!(rows[2].source, "recorder");
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_file(&old);
    }
}
