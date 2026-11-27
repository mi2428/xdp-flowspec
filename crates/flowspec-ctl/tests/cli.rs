use std::fs;
use std::io::{BufRead, BufReader, ErrorKind, Write};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

struct FakeAgent {
    directory: PathBuf,
    socket: PathBuf,
    received: Arc<Mutex<Vec<String>>>,
    handle: Option<JoinHandle<()>>,
}

impl FakeAgent {
    fn start(replies: &[&str]) -> FakeAgent {
        let directory = std::env::temp_dir().join(format!(
            "flowspecctl-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("the system clock after the epoch")
                .as_nanos()
        ));
        fs::create_dir_all(&directory).expect("create the test directory");
        let socket = directory.join("agent.sock");
        let listener = UnixListener::bind(&socket).expect("bind the test socket");
        listener
            .set_nonblocking(true)
            .expect("make the test listener non-blocking");
        let replies: Vec<String> = replies.iter().map(|reply| format!("{reply}\n")).collect();
        let received = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&received);
        let handle = thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(10);
            for reply in replies {
                let stream = loop {
                    match listener.accept() {
                        Ok((stream, _)) => break stream,
                        Err(err) if err.kind() == ErrorKind::WouldBlock => {
                            assert!(Instant::now() < deadline, "flowspecctl never connected");
                            thread::sleep(Duration::from_millis(5));
                        }
                        Err(err) => panic!("accepting a connection: {err}"),
                    }
                };
                let mut reader = BufReader::new(stream);
                let mut line = String::new();
                reader
                    .read_line(&mut line)
                    .expect("read the flowspecctl request line");
                recorded.lock().expect("the recorded lines").push(line);
                reader
                    .get_mut()
                    .write_all(reply.as_bytes())
                    .expect("write the canned response");
            }
        });
        FakeAgent {
            directory,
            socket,
            received,
            handle: Some(handle),
        }
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_flowspecctl"))
            .arg("--socket")
            .arg(&self.socket)
            .args(args)
            .output()
            .expect("run flowspecctl")
    }

    fn finish(mut self) -> Vec<String> {
        self.handle
            .take()
            .expect("a live fake agent")
            .join()
            .expect("the fake agent thread");
        std::mem::take(&mut *self.received.lock().expect("the recorded lines"))
    }
}

impl Drop for FakeAgent {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
        let _ = fs::remove_dir_all(&self.directory);
    }
}

fn stdout(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).expect("utf-8 stdout")
}

fn stderr(output: &Output) -> String {
    String::from_utf8(output.stderr.clone()).expect("utf-8 stderr")
}

#[test]
fn dump_prints_the_agent_response_and_exits_zero() {
    let agent = FakeAgent::start(&[
        r#"{"ok":true,"rules":[{"rule_id":1,"components":[{"type":"dst-prefix","addr":"192.0.2.0","prefix_len":24}],"actions":[{"kind":"discard"}]}],"active":true}"#,
    ]);
    let output = agent.run(&["dump"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let printed = stdout(&output);
    assert!(
        printed.starts_with("vrf: default\nactive: true\n["),
        "{printed}"
    );
    assert!(printed.contains("\"rule_id\": 1"), "{printed}");
    assert_eq!(stderr(&output), "");
    assert_eq!(agent.finish(), vec![r#"{"op":"dump"}"#.to_owned() + "\n"]);
}

#[test]
fn a_vrf_scoped_dump_addresses_that_instance_and_labels_the_reply() {
    let agent = FakeAgent::start(&[r#"{"ok":true,"rules":[],"active":true}"#]);
    let output = agent.run(&["--vrf", "blue", "dump"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert_eq!(stdout(&output), "vrf: blue\nactive: true\n[]\n");
    assert_eq!(
        agent.finish(),
        vec![r#"{"op":"dump","vrf":"blue"}"#.to_owned() + "\n"]
    );
}

#[test]
fn a_rejected_rule_exits_one_and_reports_on_stderr() {
    let agent = FakeAgent::start(&[
        r#"{"ok":false,"error":"invalid_rule","message":"unknown component type 99"}"#,
    ]);
    let output = agent.run(&["add", "--match", "[]", "--action", "[]"]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(stdout(&output), "");
    assert_eq!(
        stderr(&output),
        "error: invalid_rule: unknown component type 99\n"
    );
    assert_eq!(
        agent.finish(),
        vec![r#"{"op":"add_rule","rule":{},"commit":false}"#.to_owned() + "\n"]
    );
}

#[test]
fn add_nlri_sends_the_family_and_actions() {
    let agent = FakeAgent::start(&[r#"{"ok":true,"rule_id":7}"#]);
    let output = agent.run(&[
        "add-nlri",
        "--nlri",
        "0x0118C00002",
        "--family",
        "ipv4",
        "--action",
        r#"[{"kind":"mark","dscp":46}]"#,
        "--commit",
    ]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert_eq!(stdout(&output), "rule 7 added in default\n");
    assert_eq!(
        agent.finish(),
        vec![
            r#"{"op":"add_rule","rule":{"actions":[{"kind":"mark","dscp":46}],"nlri_hex":"0118C00002","family":"ipv4"},"commit":true}"#
                .to_owned()
                + "\n"
        ]
    );
}
