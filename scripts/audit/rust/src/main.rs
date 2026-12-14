//! lks-fsscan — fast, read-only filesystem permission scanner for lks-audit.
//!
//! Finds SUID/SGID regular files, world-writable regular files, world-writable
//! directories without the sticky bit, and files carrying `security.capability`
//! extended attributes (file capabilities). Directories are walked in parallel with
//! a shared work queue; symlinks are never followed and, like `find -xdev`, the
//! walk stays on the filesystem of each root unless `--cross-fs` is given.
//!
//! The scanner opens no file for writing and changes no metadata.

use std::collections::VecDeque;
use std::ffi::CString;
use std::fs;
use std::io::{self, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;

const S_ISUID: u32 = 0o4000;
const S_ISGID: u32 = 0o2000;
const S_ISVTX: u32 = 0o1000;
const S_IWOTH: u32 = 0o0002;

extern "C" {
    // ssize_t lgetxattr(const char *path, const char *name, void *value, size_t size);
    fn lgetxattr(path: *const i8, name: *const i8, value: *mut u8, size: usize) -> isize;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Kind {
    Suid,
    Sgid,
    WorldWritable,
    WorldWritableDirNoSticky,
    FileCaps,
}

impl Kind {
    fn as_str(self) -> &'static str {
        match self {
            Kind::Suid => "suid",
            Kind::Sgid => "sgid",
            Kind::WorldWritable => "world_writable",
            Kind::WorldWritableDirNoSticky => "world_writable_dir_no_sticky",
            Kind::FileCaps => "file_caps",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Finding {
    kind: Kind,
    path: PathBuf,
    mode: u32,
    uid: u32,
    gid: u32,
}

/// Classify one inode by its metadata (pure function, unit-tested).
fn classify(mode: u32, is_file: bool, is_dir: bool) -> Vec<Kind> {
    let mut v = Vec::new();
    if is_file {
        if mode & S_ISUID != 0 {
            v.push(Kind::Suid);
        }
        if mode & S_ISGID != 0 {
            v.push(Kind::Sgid);
        }
        if mode & S_IWOTH != 0 {
            v.push(Kind::WorldWritable);
        }
    } else if is_dir && mode & S_IWOTH != 0 && mode & S_ISVTX == 0 {
        v.push(Kind::WorldWritableDirNoSticky);
    }
    v
}

fn has_file_caps(path: &Path) -> bool {
    let Ok(cpath) = CString::new(path.as_os_str().as_bytes()) else { return false };
    let name = b"security.capability\0";
    // SAFETY: both pointers are valid NUL-terminated strings; size 0 queries the length only.
    let n = unsafe { lgetxattr(cpath.as_ptr().cast(), name.as_ptr().cast(), std::ptr::null_mut(), 0) };
    n > 0
}

struct Config {
    roots: Vec<PathBuf>,
    threads: usize,
    json: bool,
    cross_fs: bool,
    caps: bool,
    excludes: Vec<PathBuf>,
}

struct Shared {
    queue: Mutex<(VecDeque<(PathBuf, u64)>, usize)>, // (work, busy workers)
    cv: Condvar,
    findings: Mutex<Vec<Finding>>,
    denied: AtomicUsize,
    scanned: AtomicUsize,
}

fn worker(sh: Arc<Shared>, cfg: Arc<Config>) {
    loop {
        let job = {
            let mut q = sh.queue.lock().expect("queue poisoned");
            loop {
                if let Some(j) = q.0.pop_front() {
                    q.1 += 1;
                    break Some(j);
                }
                if q.1 == 0 {
                    break None;
                }
                q = sh.cv.wait(q).expect("queue poisoned");
            }
        };
        let Some((dir, dev)) = job else {
            sh.cv.notify_all();
            return;
        };
        let mut local = Vec::new();
        let mut subdirs = Vec::new();
        match fs::read_dir(&dir) {
            Err(_) => {
                sh.denied.fetch_add(1, Ordering::Relaxed);
            }
            Ok(rd) => {
                for ent in rd.flatten() {
                    let path = ent.path();
                    let Ok(md) = fs::symlink_metadata(&path) else {
                        sh.denied.fetch_add(1, Ordering::Relaxed);
                        continue;
                    };
                    sh.scanned.fetch_add(1, Ordering::Relaxed);
                    let ft = md.file_type();
                    if ft.is_symlink() {
                        continue;
                    }
                    let mode = md.permissions().mode();
                    for k in classify(mode, ft.is_file(), ft.is_dir()) {
                        local.push(Finding { kind: k, path: path.clone(), mode: mode & 0o7777, uid: md.uid(), gid: md.gid() });
                    }
                    if cfg.caps && ft.is_file() && has_file_caps(&path) {
                        local.push(Finding { kind: Kind::FileCaps, path: path.clone(), mode: mode & 0o7777, uid: md.uid(), gid: md.gid() });
                    }
                    if ft.is_dir()
                        && (cfg.cross_fs || md.dev() == dev)
                        && !cfg.excludes.iter().any(|e| path.starts_with(e))
                    {
                        subdirs.push((path, dev));
                    }
                }
            }
        }
        if !local.is_empty() {
            sh.findings.lock().expect("findings poisoned").extend(local);
        }
        let mut q = sh.queue.lock().expect("queue poisoned");
        q.0.extend(subdirs);
        q.1 -= 1;
        drop(q);
        sh.cv.notify_all();
    }
}

fn scan(cfg: Config) -> (Vec<Finding>, usize, usize) {
    let cfg = Arc::new(cfg);
    let mut init = VecDeque::new();
    for r in &cfg.roots {
        match fs::symlink_metadata(r) {
            Ok(md) if md.is_dir() => init.push_back((r.clone(), md.dev())),
            _ => eprintln!("lks-fsscan: skipping {} (not a directory)", r.display()),
        }
    }
    let sh = Arc::new(Shared {
        queue: Mutex::new((init, 0)),
        cv: Condvar::new(),
        findings: Mutex::new(Vec::new()),
        denied: AtomicUsize::new(0),
        scanned: AtomicUsize::new(0),
    });
    let handles: Vec<_> = (0..cfg.threads.max(1))
        .map(|_| {
            let (s, c) = (Arc::clone(&sh), Arc::clone(&cfg));
            thread::spawn(move || worker(s, c))
        })
        .collect();
    for h in handles {
        let _ = h.join();
    }
    let mut f = std::mem::take(&mut *sh.findings.lock().expect("findings poisoned"));
    f.sort();
    (f, sh.scanned.load(Ordering::Relaxed), sh.denied.load(Ordering::Relaxed))
}

fn json_escape(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\t' => o.push_str("\\t"),
            '\r' => o.push_str("\\r"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o
}

const USAGE: &str = "Usage: lks-fsscan [-j THREADS] [--json] [--cross-fs] [--no-caps] [-x EXCLUDE]... [ROOT]...
Read-only scan for SUID/SGID, world-writable files, world-writable dirs without sticky bit
and file capabilities. Default roots: /bin /sbin /usr /lib /lib64 /opt /etc /var /srv /boot.
Exit codes: 0 no findings, 1 findings, 3 usage error.";

fn parse_args(args: &[String]) -> Result<Config, String> {
    let threads = thread::available_parallelism().map(|n| n.get()).unwrap_or(4).min(16);
    let mut cfg = Config { roots: Vec::new(), threads, json: false, cross_fs: false, caps: true, excludes: Vec::new() };
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "-j" | "--threads" => {
                cfg.threads = it.next().and_then(|v| v.parse().ok()).ok_or("-j needs a number")?;
            }
            "--json" => cfg.json = true,
            "--cross-fs" => cfg.cross_fs = true,
            "--no-caps" => cfg.caps = false,
            "-x" | "--exclude" => cfg.excludes.push(PathBuf::from(it.next().ok_or("-x needs a path")?)),
            "-h" | "--help" => return Err(String::new()),
            s if s.starts_with('-') => return Err(format!("unknown option {s}")),
            s => cfg.roots.push(PathBuf::from(s)),
        }
    }
    if cfg.roots.is_empty() {
        cfg.roots = ["/bin", "/sbin", "/usr", "/lib", "/lib64", "/opt", "/etc", "/var", "/srv", "/boot"]
            .iter()
            .map(PathBuf::from)
            .filter(|p| fs::symlink_metadata(p).map(|m| m.is_dir()).unwrap_or(false))
            .collect();
    }
    for p in ["/proc", "/sys", "/dev", "/run"] {
        cfg.excludes.push(PathBuf::from(p));
    }
    Ok(cfg)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cfg = match parse_args(&args) {
        Ok(c) => c,
        Err(e) => {
            if e.is_empty() {
                println!("{USAGE}");
                return ExitCode::SUCCESS;
            }
            eprintln!("lks-fsscan: {e}\n{USAGE}");
            return ExitCode::from(3);
        }
    };
    let json = cfg.json;
    let roots: Vec<String> = cfg.roots.iter().map(|p| p.display().to_string()).collect();
    let (findings, scanned, denied) = scan(cfg);
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());
    let res = if json {
        (|| -> io::Result<()> {
            write!(out, "{{\"tool\":\"lks-fsscan\",\"version\":\"{}\",\"roots\":[", env!("CARGO_PKG_VERSION"))?;
            for (i, r) in roots.iter().enumerate() {
                write!(out, "{}\"{}\"", if i > 0 { "," } else { "" }, json_escape(r))?;
            }
            write!(out, "],\"scanned\":{scanned},\"unreadable\":{denied},\"findings\":[")?;
            for (i, f) in findings.iter().enumerate() {
                write!(
                    out,
                    "{}\n{{\"kind\":\"{}\",\"path\":\"{}\",\"mode\":\"{:04o}\",\"uid\":{},\"gid\":{}}}",
                    if i > 0 { "," } else { "" },
                    f.kind.as_str(),
                    json_escape(&f.path.to_string_lossy()),
                    f.mode,
                    f.uid,
                    f.gid
                )?;
            }
            writeln!(out, "\n]}}")
        })()
    } else {
        (|| -> io::Result<()> {
            for f in &findings {
                writeln!(out, "{:<30} {:04o} {:>6}:{:<6} {}", f.kind.as_str(), f.mode, f.uid, f.gid, f.path.display())?;
            }
            writeln!(out, "# {} findings, {scanned} entries scanned, {denied} unreadable", findings.len())
        })()
    };
    if let Err(e) = res.and_then(|_| out.flush()) {
        if e.kind() != io::ErrorKind::BrokenPipe {
            eprintln!("lks-fsscan: {e}");
        }
    }
    if findings.is_empty() { ExitCode::SUCCESS } else { ExitCode::from(1) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_bits() {
        assert_eq!(classify(0o4755, true, false), vec![Kind::Suid]);
        assert_eq!(classify(0o6755, true, false), vec![Kind::Suid, Kind::Sgid]);
        assert_eq!(classify(0o0666, true, false), vec![Kind::WorldWritable]);
        assert_eq!(classify(0o0777, false, true), vec![Kind::WorldWritableDirNoSticky]);
        assert!(classify(0o1777, false, true).is_empty());
        assert!(classify(0o0755, true, false).is_empty());
    }

    #[test]
    fn json_escaping() {
        assert_eq!(json_escape("a\"b\\c\n\u{1}"), "a\\\"b\\\\c\\n\\u0001");
    }

    #[test]
    fn scan_temp_tree() {
        let base = std::env::temp_dir().join(format!("lks-fsscan-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("sub/deeper")).unwrap();
        fs::create_dir_all(base.join("open")).unwrap();
        fs::write(base.join("sub/deeper/ww"), b"x").unwrap();
        fs::write(base.join("sub/plain"), b"x").unwrap();
        fs::set_permissions(base.join("sub/deeper/ww"), fs::Permissions::from_mode(0o666)).unwrap();
        fs::set_permissions(base.join("open"), fs::Permissions::from_mode(0o777)).unwrap();
        let cfg = Config { roots: vec![base.clone()], threads: 3, json: false, cross_fs: false, caps: true, excludes: vec![] };
        let (f, scanned, _) = scan(cfg);
        let _ = fs::remove_dir_all(&base);
        let kinds: Vec<_> = f.iter().map(|x| x.kind).collect();
        assert!(kinds.contains(&Kind::WorldWritable), "{f:?}");
        assert!(kinds.contains(&Kind::WorldWritableDirNoSticky), "{f:?}");
        assert_eq!(f.len(), 2, "{f:?}");
        assert!(scanned >= 5);
    }
}
