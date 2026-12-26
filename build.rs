use std::path::Path;
use std::process::Command;

fn git(args: &[&str]) -> Option<String> {
    let out = Command::new("git").args(args).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8(out.stdout).ok()?.trim().to_string();
    (!s.is_empty()).then_some(s)
}

fn watch_git_path(rel: &str) {
    if let Some(p) = git(&["rev-parse", "--git-path", rel]) {
        if Path::new(&p).exists() {
            println!("cargo::rerun-if-changed={p}");
        }
    }
}

fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    watch_git_path("HEAD");
    watch_git_path("packed-refs");
    watch_git_path("index");
    if let Some(head_path) = git(&["rev-parse", "--git-path", "HEAD"]) {
        if let Ok(head) = std::fs::read_to_string(&head_path) {
            if let Some(r) = head.trim().strip_prefix("ref: ") {
                watch_git_path(r.trim());
            }
        }
    }

    let meta = match (git(&["rev-parse", "--short=7", "HEAD"]), git(&["log", "-1", "--format=%cI"])) {
        (Some(hash), Some(time)) => {
            let dirty = if git(&["status", "--porcelain", "--untracked-files=no"]).is_some() { "-dirty" } else { "" };
            format!(" ({hash}{dirty} {time})")
        }
        (Some(hash), None) => format!(" ({hash})"),
        _ => String::new(),
    };
    println!("cargo::rustc-env=KPT_BUILD_META={meta}");
}
