use std::{fs, path::Path, process::Command};

fn command(root: &Path, out: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_tf2-extract"));
    cmd.arg("--out")
        .arg(out)
        .arg(root.join("one.dem"))
        .arg(root.join("two.dem"));
    cmd
}

fn inputs(root: &Path) {
    fs::write(root.join("one.dem"), b"invalid demo one").unwrap();
    fs::write(root.join("two.dem"), b"invalid demo two").unwrap();
}

#[test]
fn rerun_preserves_index_and_existing_completed_output() {
    let tmp = tempfile::tempdir().unwrap();
    inputs(tmp.path());
    let out = tmp.path().join("nested").join("batch");
    assert!(!command(tmp.path(), &out).status().unwrap().success());
    let before = fs::read(out.join("batch.json")).unwrap();
    fs::create_dir(out.join("demo-completed")).unwrap();
    fs::write(out.join("demo-completed/manifest.json"), b"keep this").unwrap();

    let second = command(tmp.path(), &out).output().unwrap();
    assert!(!second.status.success());
    assert!(
        String::from_utf8_lossy(&second.stderr)
            .contains("could not reserve new batch output directory")
    );
    assert_eq!(fs::read(out.join("batch.json")).unwrap(), before);
    assert_eq!(
        fs::read(out.join("demo-completed/manifest.json")).unwrap(),
        b"keep this"
    );
}

#[test]
fn simultaneous_batches_have_exactly_one_owner() {
    let tmp = tempfile::tempdir().unwrap();
    inputs(tmp.path());
    let out = tmp.path().join("batch");
    let first = command(tmp.path(), &out)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let second = command(tmp.path(), &out)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let outputs = [
        first.wait_with_output().unwrap(),
        second.wait_with_output().unwrap(),
    ];
    assert!(outputs.iter().all(|o| !o.status.success()));
    assert_eq!(
        outputs
            .iter()
            .filter(|o| String::from_utf8_lossy(&o.stderr)
                .contains("could not reserve new batch output directory"))
            .count(),
        1
    );
    let index: serde_json::Value =
        serde_json::from_slice(&fs::read(out.join("batch.json")).unwrap()).unwrap();
    assert_eq!(index.as_array().unwrap().len(), 2);
}
