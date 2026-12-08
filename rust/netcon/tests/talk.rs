use std::path::PathBuf;
use std::process::Command;

#[test]
fn one_chat_line_crosses_rust_and_python() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let python = root.join("venv/bin/python");
    assert!(python.is_file(), "venv/bin/python is required for the netcon cross check");
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).expect("clock").as_nanos();
    let work = std::env::temp_dir().join(format!("netcon-talk-{nanos}"));
    std::fs::create_dir_all(&work).expect("workdir");
    let output = Command::new(&python)
        .arg(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/talk.py"))
        .arg(env!("CARGO_BIN_EXE_netcon"))
        .arg(&python)
        .arg(root.join("build/releases/netcon-encrydecry/netcon.py"))
        .arg(&work)
        .env("TERM", "xterm-256color")
        .output()
        .expect("talk.py");
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}
