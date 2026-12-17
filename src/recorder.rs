//! The recorder: part of the background job (`--notify`). It appends one row to the history
//! (see `history`) every 30 seconds, and every 10 seconds for the first 20 minutes after a
//! boot and while the Mac is busy, so short spikes are caught.
//!
//! Defender's processes run as root, and macOS shows another user's CPU and memory only to
//! root, so `sysinfo` reads them as zero. `ps` may read them (it is setuid), so each sample
//! runs one `ps` and takes every process's CPU *time*: the difference between two samples is
//! exactly what it used in between, unlike `ps`'s own %CPU, a decaying average. Load and
//! uptime are system calls; disk reads come from the startup disk's counters through
//! `sysinfo`; `pmset` tells AC from battery every 10th sample.
//!
//! The row names the busiest process outside the Defender family, by name only; it stays in
//! the history on this Mac.

use std::collections::HashMap;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use sysinfo::{DiskRefreshKind, Disks, System};

use crate::history::{self, Groups, Row};
use crate::sampler::group_of;
use crate::summary::Limits;

const NORMAL: Duration = Duration::from_secs(30);
const FAST: Duration = Duration::from_secs(10);
/// Sample fast for this long after a boot.
const AFTER_BOOT_S: u64 = 20 * 60;

/// One line of `ps -Ao pid=,stat=,time=,rss=,comm=`.
#[derive(Clone, Debug, PartialEq)]
pub struct Proc {
    pub pid: u32,
    /// The state starts with R: on a core or waiting for one.
    pub runnable: bool,
    /// CPU time used since it started, seconds.
    pub cpu_s: f64,
    pub rss_kb: f64,
    /// The executable's path (or name).
    pub comm: String,
}

/// "16:40.42" (minutes may pass 59), "1:02:03.50", "2-01:00:00.00" → seconds.
pub fn cpu_time(s: &str) -> Option<f64> {
    let (days, rest) = match s.split_once('-') {
        Some((d, r)) => (d.parse::<f64>().ok()?, r),
        None => (0.0, s),
    };
    let mut total = 0.0;
    for part in rest.split(':') {
        total = total * 60.0 + part.parse::<f64>().ok()?;
    }
    Some(days * 86_400.0 + total)
}

pub fn parse_ps(text: &str) -> Vec<Proc> {
    text.lines()
        .filter_map(|line| {
            let mut f = line.split_whitespace();
            let pid = f.next()?.parse().ok()?;
            let stat = f.next()?;
            let cpu_s = cpu_time(f.next()?)?;
            let rss_kb = f.next()?.parse().ok()?;
            let comm = f.collect::<Vec<_>>().join(" ");
            Some(Proc { pid, runnable: stat.starts_with('R'), cpu_s, rss_kb, comm })
        })
        .collect()
}

fn ps() -> Option<Vec<Proc>> {
    let out = Command::new("ps").args(["-Ao", "pid=,stat=,time=,rss=,comm="]).output().ok()?;
    out.status.success().then(|| parse_ps(&String::from_utf8_lossy(&out.stdout)))
}

/// What one interval of `dt` seconds adds up to, given each process's CPU time at the start.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Measured {
    pub runnable: u32,
    pub defender_cpu: f32,
    pub defender_mb: f32,
    pub groups: Groups,
    pub total_cpu: f32,
    pub top_proc: String,
    pub top_cpu: f32,
}

pub fn measure(now: &[Proc], before: &HashMap<u32, f64>, dt: f64) -> Measured {
    let mut m = Measured::default();
    for p in now {
        // A process new since the last sample used all its time in between.
        let used = (p.cpu_s - before.get(&p.pid).copied().unwrap_or(0.0)).max(0.0);
        let cpu = (used / dt.max(0.1) * 100.0) as f32;
        m.total_cpu += cpu;
        if p.runnable {
            m.runnable += 1;
        }
        if let Some((_, group)) = group_of(&p.comm.to_lowercase()) {
            m.defender_cpu += cpu;
            m.groups[group.index()] += cpu;
            m.defender_mb += (p.rss_kb / 1024.0) as f32;
        } else if cpu > m.top_cpu {
            m.top_cpu = cpu;
            m.top_proc = p.comm.rsplit('/').next().unwrap_or(&p.comm).to_owned();
        }
    }
    m
}

fn times(procs: &[Proc]) -> HashMap<u32, f64> {
    procs.iter().map(|p| (p.pid, p.cpu_s)).collect()
}

/// The startup disk's bytes read since the last refresh.
fn disk_read(disks: &mut Disks) -> u64 {
    disks.refresh_specifics(false, DiskRefreshKind::nothing().with_io_usage());
    disks.iter().find(|d| d.mount_point() == Path::new("/")).map_or(0, |d| d.usage().read_bytes)
}

pub fn run() {
    let dir = history::dir();
    let limits = Limits::here();
    let mut disks = Disks::new_with_refreshed_list_specifics(DiskRefreshKind::nothing().with_io_usage()).ok();
    // A first look sets the baselines; the first row comes one interval later.
    let mut before = loop {
        if let Some(procs) = ps() {
            break times(&procs);
        }
        std::thread::sleep(NORMAL);
    };
    let mut last = Instant::now();
    let removed = history::prune(&dir, history::now());
    eprintln!("defender-watch recorder: writing to {} ({removed} old month files removed)", dir.display());
    let mut power = String::from("?");
    let mut n = 0u64;
    let mut fast = true;
    loop {
        std::thread::sleep(if fast { FAST } else { NORMAL });
        let Some(procs) = ps() else { continue };
        let read = disks.as_mut().map(disk_read);
        let dt = last.elapsed().as_secs_f64();
        last = Instant::now();
        if n.is_multiple_of(10) {
            power = power_source().unwrap_or(power);
        }
        let m = measure(&procs, &before, dt);
        before = times(&procs);
        let t = history::now();
        let row = Row {
            t,
            offset_min: history::local_offset_min(t),
            uptime_s: System::uptime().unwrap_or(0),
            load1: System::load_average().map_or(0.0, |l| l.one as f32),
            runnable: m.runnable,
            defender_cpu: m.defender_cpu,
            defender_mb: m.defender_mb,
            total_cpu: m.total_cpu,
            top_proc: m.top_proc,
            top_cpu: m.top_cpu,
            power: power.clone(),
            read_mb_s: read.map(|b| (b as f64 / 1_048_576.0 / dt.max(0.1)) as f32),
            groups: Some(m.groups),
            source: "recorder".to_owned(),
        };
        if let Err(err) = history::append(&dir, &row) {
            eprintln!("recorder: could not write the history: {err}");
        }
        n += 1;
        // About once a day, drop months beyond the retention.
        if n.is_multiple_of(2880) {
            history::prune(&dir, history::now());
        }
        fast = row.uptime_s < AFTER_BOOT_S || row.load1 >= limits.busy_load || row.defender_cpu >= limits.busy_defender;
    }
}

/// "ac" or "battery", from `pmset -g ps`.
fn power_source() -> Option<String> {
    let out = Command::new("pmset").args(["-g", "ps"]).output().ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    if text.contains("AC Power") {
        Some("ac".into())
    } else if text.contains("Battery Power") {
        Some("battery".into())
    } else {
        None
    }
}

/// For the window: read the past 30 days of history, sum it up for the Performance and
/// Overview pages, and once fill the Timeline's CPU lane for the time before the window
/// opened. Then follow what the recorder appends, once a minute.
pub fn follow(store: std::sync::Arc<crate::state::Store>, wake: rune::Waker) {
    const KEEP: i64 = 30 * 86_400;
    let dir = history::dir();
    let limits = Limits::here();
    let opened = history::now();
    let mut rows = history::read_since(&dir, opened - KEEP);

    let cores = crate::summary::cores().max(1) as f32;
    let mut timeline = crate::timeline::Timeline { offset_min: Some(history::local_offset_min(opened)), ..Default::default() };
    // Only minutes before the window opened: from then on the live sampler fills them.
    for r in rows.iter().filter(|r| r.t >= opened - 86_400 && r.t.div_euclid(60) < opened.div_euclid(60)) {
        timeline.add_cpu(r.t.div_euclid(60), r.defender_cpu, r.total_cpu / cores);
    }
    loop {
        let now = history::now();
        let past = std::sync::Arc::new(crate::summary::Past::build(&rows, now, limits));
        let seed = std::mem::take(&mut timeline);
        store.publish(|snap| {
            snap.past = Some(past);
            if !seed.cpu.is_empty() {
                snap.timeline.merge(seed);
            }
        });
        wake();
        std::thread::sleep(Duration::from_secs(60));
        let newest = rows.last().map_or(now - KEEP, |r| r.t);
        rows.extend(history::read_since(&dir, newest + 1));
        let cut = rows.partition_point(|r| r.t < history::now() - KEEP);
        rows.drain(..cut);
    }
}

/// `--report [days]`: the history summed up, as text.
pub fn report(days: i64) {
    let rows = history::read_since(&history::dir(), history::now() - days * 86_400);
    if rows.is_empty() {
        println!("No history yet. The background job records it: defender-watch --install-notify");
        return;
    }
    let limits = Limits::here();
    print!("{}", crate::summary::report(&crate::summary::summarize(&rows, limits), days, limits));
}

/// `--import <csv>...`: read another logger's CSV files into the history.
pub fn import(files: &[String]) {
    if files.is_empty() {
        return eprintln!("usage: defender-watch --import <file.csv>...");
    }
    let paths: Vec<_> = files.iter().map(|f| Path::new(f).to_path_buf()).collect();
    match history::import(&history::dir(), &paths) {
        Ok((imported, skipped)) => println!("Imported {imported} rows into {} ({skipped} skipped).", history::dir().display()),
        Err(err) => eprintln!("import failed: {err}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PS: &str = "    1 Ss     2:03.50  14000 /sbin/launchd
  569 Ss    16:40.42 195456 /Applications/Microsoft Defender.app/Contents/MacOS/wdavdaemon
  577 Rs     1:00.00  23872 /Library/SystemExtensions/X/com.microsoft.wdav.epsext.systemextension/Contents/MacOS/epsext
  900 R      0:30.00  80000 /Applications/Some App.app/Contents/MacOS/Some App
  901 S      0:05.00   1000 /usr/bin/new-thing
garbage line
";

    #[test]
    fn cpu_times_parse() {
        assert_eq!(cpu_time("0:01.25"), Some(1.25));
        assert_eq!(cpu_time("16:40.42"), Some(1000.42));
        assert_eq!(cpu_time("1:02:03.50"), Some(3723.5));
        assert_eq!(cpu_time("2-01:00:00.00"), Some(2.0 * 86_400.0 + 3600.0));
        assert_eq!(cpu_time("x"), None);
    }

    #[test]
    fn ps_lines_keep_paths_with_spaces() {
        let procs = parse_ps(PS);
        assert_eq!(procs.len(), 5);
        assert_eq!(procs[3].comm, "/Applications/Some App.app/Contents/MacOS/Some App");
        assert!(procs[2].runnable);
        assert!(!procs[1].runnable);
    }

    #[test]
    fn cpu_is_the_time_used_between_samples() {
        let procs = parse_ps(PS);
        let mut before = times(&procs);
        // 10 s later: wdavdaemon used 2 s, epsext 1 s, Some App 5 s; new-thing is new.
        before.insert(569, 1000.42 - 2.0);
        before.insert(577, 59.0);
        before.insert(900, 25.0);
        before.remove(&901);
        let m = measure(&procs, &before, 10.0);
        assert!((m.defender_cpu - 30.0).abs() < 1e-3, "{}", m.defender_cpu);
        assert!((m.groups[0] - 20.0).abs() < 1e-3);
        assert!((m.groups[1] - 10.0).abs() < 1e-3);
        assert!((m.defender_mb - (195_456.0 + 23_872.0) / 1024.0).abs() < 0.01);
        // new-thing's whole 5 s counts: as busy as Some App, which came first.
        assert_eq!(m.top_proc, "Some App");
        assert!((m.top_cpu - 50.0).abs() < 1e-3);
        assert!((m.total_cpu - 130.0).abs() < 1e-3);
        assert_eq!(m.runnable, 2);
    }
}
