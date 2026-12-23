//! Serial, fail-stop batch entry point for per-demo order extraction.
use anyhow::{Context, Result, ensure};
use clap::Parser;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs,
    io::Write,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::PathBuf,
    process::Command,
};

/// Run `tf2-order` on a list of demos, stopping at the first failure.
#[derive(Parser)]
struct Args {
    /// JSON file with an array of jobs.
    #[arg(long)]
    jobs: PathBuf,
    /// New output folder. It must not exist yet.
    #[arg(long)]
    output: PathBuf,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Job {
    sha256: String,
    demo: PathBuf,
    manifest: Option<PathBuf>,
    gameplay: Option<PathBuf>,
    native: Option<PathBuf>,
    chat: Option<PathBuf>,
    #[serde(default)]
    allow_truncated: bool,
}
#[derive(Serialize)]
struct Completed {
    sha256: String,
    order_sha256: String,
}
fn valid_hash(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn main() -> Result<()> {
    let args = Args::parse();
    let raw = fs::read(&args.jobs)?;
    ensure!(raw.len() <= 4 * 1024 * 1024, "job list too large");
    let jobs: Vec<Job> = serde_json::from_slice(&raw)?;
    ensure!(jobs.len() <= 10_000, "too many batch jobs");
    let mut seen = BTreeSet::new();
    for job in &jobs {
        ensure!(
            valid_hash(&job.sha256) && seen.insert(&job.sha256),
            "invalid or duplicate demo hash"
        );
        ensure!(job.demo.is_absolute(), "demo path must be absolute");
        for p in [&job.manifest, &job.gameplay, &job.native, &job.chat]
            .into_iter()
            .flatten()
        {
            ensure!(p.is_absolute(), "sidecar path must be absolute");
        }
    }
    fs::DirBuilder::new()
        .recursive(false)
        .mode(0o700)
        .create(&args.output)
        .context("reserve new batch directory")?;
    let binary = std::env::current_exe()?.with_file_name("tf2-order");
    let mut done = Vec::new();
    for job in jobs {
        let target = args.output.join(format!("{}.json", job.sha256));
        let mut child = Command::new(&binary);
        child
            .arg(&job.demo)
            .arg("--expected-sha256")
            .arg(&job.sha256)
            .arg("--output")
            .arg(&target);
        for (flag, path) in [
            ("--manifest", &job.manifest),
            ("--gameplay", &job.gameplay),
            ("--native", &job.native),
            ("--chat", &job.chat),
        ] {
            if let Some(p) = path {
                child.arg(flag).arg(p);
            }
        }
        if job.allow_truncated {
            child.arg("--allow-truncated");
        }
        ensure!(
            child.status()?.success(),
            "order job failed; batch remains unsealed"
        );
        let order_sha256 = format!("{:x}", Sha256::digest(fs::read(&target)?));
        done.push(Completed {
            sha256: job.sha256,
            order_sha256,
        });
    }
    let receipt = serde_json::json!({"schema_version":1,"jobs_sha256":format!("{:x}",Sha256::digest(&raw)),"completed":done});
    let stage = args.output.join(".batch.stage");
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&stage)?;
    serde_json::to_writer(&mut f, &receipt)?;
    f.write_all(b"\n")?;
    f.sync_all()?;
    fs::hard_link(&stage, args.output.join("batch.json"))?;
    fs::remove_file(stage)?;
    fs::File::open(args.output)?.sync_all()?;
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn source_hash_is_canonical() {
        assert!(valid_hash(&"a".repeat(64)));
        assert!(!valid_hash(&"A".repeat(64)));
        assert!(!valid_hash("../../bad"));
    }
}
