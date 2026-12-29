//! Build: cargo build --example svd_corpus
//! Run: target/debug/examples/svd_corpus CHECKOUT NEW_REPORT.jsonl [--jobs N]
//! `registers` counts named register views, `addresses` distinct start addresses.

use std::collections::HashSet;
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::thread;

use anyhow::{Context, Result, ensure};
use clap::Parser;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

#[derive(Parser)]
struct Args {
    /// Root of the SVD Git checkout (files are read from the working tree).
    checkout: PathBuf,
    /// New JSONL report. Existing reports are never overwritten.
    report: PathBuf,
    #[arg(long, default_value_t = 2, value_parser = clap::value_parser!(u8).range(1..=16))]
    jobs: u8,
}

fn native_path(bytes: &[u8]) -> Result<&Path> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        Ok(Path::new(OsStr::from_bytes(bytes)))
    }
    #[cfg(not(unix))]
    {
        Ok(Path::new(OsStr::new(std::str::from_utf8(bytes)?)))
    }
}

fn inspect(root: &Path, path: &[u8]) -> Value {
    let mut row = json!({"path": String::from_utf8_lossy(path), "sha256": null, "ok": false});
    if std::str::from_utf8(path).is_err() {
        // Preserve the exact Git path even when JSON cannot represent it as a string.
        row["path_bytes"] = json!(path);
    }
    let result = (|| -> Result<Value> {
        let bytes = fs::read(root.join(native_path(path)?)).context("read SVD")?;
        row["sha256"] = json!(format!("{:x}", Sha256::digest(&bytes)));
        zword::svd::catalog_summary(&bytes)
    })();
    match result {
        Ok(mut summary) => {
            row["ok"] = json!(true);
            for key in ["registers", "addresses", "fields"] {
                row[key] = summary[key].take();
            }
            if let Some(warnings) = summary.get_mut("warnings") {
                row["warnings"] = warnings.take();
            }
        }
        Err(error) => row["error"] = json!(format!("{error:#}")),
    }
    row
}

fn main() -> Result<()> {
    let args = Args::parse();
    let git = Command::new("git")
        .current_dir(&args.checkout)
        .args([
            "ls-files",
            "--cached",
            "--deduplicate",
            "-z",
            "--",
            ":(icase)*.svd",
        ])
        .output()
        .context("list tracked SVD files")?;
    ensure!(
        git.status.success(),
        "git ls-files: {}",
        String::from_utf8_lossy(&git.stderr)
    );
    let paths: Vec<_> = git
        .stdout
        .split(|&b| b == 0)
        .filter(|p| !p.is_empty())
        .collect();
    ensure!(!paths.is_empty(), "no tracked SVD files");
    let mut report =
        BufWriter::new(File::create_new(&args.report).context("create new JSONL report")?);
    let next = AtomicUsize::new(0);
    let mut hashes = HashSet::new();
    let (mut ok, mut failed, mut warned) = (0usize, 0usize, 0usize);
    thread::scope(|scope| -> Result<()> {
        let (send, receive) = mpsc::sync_channel(usize::from(args.jobs));
        let (paths, next, root) = (&paths, &next, &args.checkout);
        for _ in 0..usize::from(args.jobs).min(paths.len()) {
            let send = send.clone();
            scope.spawn(move || {
                while let Some(path) = paths.get(next.fetch_add(1, Ordering::Relaxed)) {
                    if send.send(inspect(root, path)).is_err() {
                        break;
                    }
                }
            });
        }
        drop(send);
        for mut row in receive {
            serde_json::to_writer(&mut report, &row)?;
            report.write_all(b"\n")?;
            if row["ok"] == true {
                ok += 1;
                warned += usize::from(row.get("warnings").is_some());
            } else {
                failed += 1;
            }
            if let Value::String(hash) = row["sha256"].take() {
                hashes.insert(hash);
            }
        }
        Ok(())
    })?;
    report.flush()?;
    ensure!(ok + failed == paths.len(), "incomplete corpus report");
    println!(
        "{}",
        json!({"files": paths.len(), "unique_sha256": hashes.len(), "ok": ok,
               "with_warnings": warned, "failed": failed})
    );
    Ok(())
}
