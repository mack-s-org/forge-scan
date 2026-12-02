use forge_scan::fuzz::{fuzz_repo, ExploitKind, FuzzOptions};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

fn temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("forge_scan_v029_{label}_{nanos}"));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn spawn_test_server<F>(max_conns: usize, responder: F) -> Option<(u16, thread::JoinHandle<()>)>
where
    F: Fn(usize) -> String + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").ok()?;
    let _ = listener.set_nonblocking(true);
    let port = listener.local_addr().ok()?.port();
    let responder = Arc::new(responder);
    let req_seq = Arc::new(AtomicUsize::new(0));
    let handle = thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut accepted = 0usize;
        let mut workers = Vec::new();
        while accepted < max_conns && Instant::now() < deadline {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    accepted += 1;
                    let r = Arc::clone(&responder);
                    let seq = Arc::clone(&req_seq);
                    workers.push(thread::spawn(move || {
                        let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
                        let mut buf = [0u8; 512];
                        let n = stream.read(&mut buf).unwrap_or(0);
                        if n == 0 {
                            return; // pre-flight probe
                        }
                        let idx = seq.fetch_add(1, Ordering::SeqCst);
                        let resp = r(idx);
                        let _ = stream.write_all(resp.as_bytes());
                    }));
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
        for w in workers {
            let _ = w.join();
        }
    });
    Some((port, handle))
}

#[test]
fn fuzz_http_get_and_idempotent_200_do_not_false_positive_while_distinct_id_race_still_fires() {
    let dir = temp_dir("http_modes");

    // 1. GET endpoint returning 200 OK concurrently -> MUST NOT fire CONFIRMED_RACE
    let Some((get_port, get_srv)) = spawn_test_server(5, |_| {
        "HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}".to_string()
    }) else {
        let _ = fs::remove_dir_all(&dir);
        return; // sandbox disallows loopback bind
    };
    let mut opts = FuzzOptions::new(dir.clone());
    opts.local_url = Some(format!("http://127.0.0.1:{get_port}/health"));
    opts.local_method = "GET".to_string();
    opts.workers = 4;
    let rep = fuzz_repo(&opts).expect("fuzz GET");
    let _ = get_srv.join();
    if rep.unable_to_run.iter().any(|u| {
        u.reason.contains("Operation not permitted") || u.reason.contains("Permission denied")
    }) {
        let _ = fs::remove_dir_all(&dir);
        return;
    }
    assert!(
        !rep.confirmed_exploits.iter().any(|e| e.kind == ExploitKind::ConfirmedRace),
        "GET 200 OK must NOT fire CONFIRMED_RACE: {:?}",
        rep.confirmed_exploits
    );

    // 2. Idempotent POST returning 200 OK with identical cached entity ID -> MUST NOT fire CONFIRMED_RACE
    let (idem_port, idem_srv) = spawn_test_server(5, |_| {
        let body = r#"{"id":"turn_42","seq":7,"status":"committed"}"#;
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    })
    .expect("bind idem");
    let mut opts2 = FuzzOptions::new(dir.clone());
    opts2.local_url = Some(format!("http://127.0.0.1:{idem_port}/v1/turn"));
    opts2.local_method = "POST".to_string();
    opts2.local_body = Some(r#"{"idempotency_key":"k1","text":"hi"}"#.to_string());
    opts2.workers = 4;
    let rep2 = fuzz_repo(&opts2).expect("fuzz idempotent POST");
    let _ = idem_srv.join();
    assert!(
        !rep2.confirmed_exploits.iter().any(|e| e.kind == ExploitKind::ConfirmedRace),
        "idempotent 200 OK returning identical entity ID must NOT fire CONFIRMED_RACE: {:?}",
        rep2.confirmed_exploits
    );

    // 3. Idempotent POST returning 201 Created once + 200 OK on replays -> MUST NOT fire CONFIRMED_RACE
    let (rest_port, rest_srv) = spawn_test_server(5, |idx| {
        if idx == 0 {
            let body = r#"{"ok":true,"created":true}"#;
            format!(
                "HTTP/1.1 201 Created\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
        } else {
            let body = r#"{"ok":true,"created":false}"#;
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
        }
    })
    .expect("bind rest");
    let mut opts3 = FuzzOptions::new(dir.clone());
    opts3.local_url = Some(format!("http://127.0.0.1:{rest_port}/v1/orders"));
    opts3.local_method = "POST".to_string();
    opts3.workers = 4;
    let rep3 = fuzz_repo(&opts3).expect("fuzz 201+200 POST");
    let _ = rest_srv.join();
    assert!(
        !rep3.confirmed_exploits.iter().any(|e| e.kind == ExploitKind::ConfirmedRace),
        "201 Created + 200 OK replay must NOT fire CONFIRMED_RACE: {:?}",
        rep3.confirmed_exploits
    );

    // 4. Racy POST creating DISTINCT entity IDs concurrently -> MUST STILL fire CONFIRMED_RACE!
    let (race_port, race_srv) = spawn_test_server(5, |idx| {
        let body = format!(r#"{{"id":"order_{idx}","ok":true}}"#);
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    })
    .expect("bind race");
    let mut opts4 = FuzzOptions::new(dir.clone());
    opts4.local_url = Some(format!("http://127.0.0.1:{race_port}/v1/withdraw"));
    opts4.local_method = "POST".to_string();
    opts4.workers = 4;
    let rep4 = fuzz_repo(&opts4).expect("fuzz racy POST");
    let _ = race_srv.join();
    assert!(
        rep4.confirmed_exploits.iter().any(|e| e.kind == ExploitKind::ConfirmedRace),
        "racy POST creating distinct IDs concurrently MUST fire CONFIRMED_RACE: {:?}",
        rep4.confirmed_exploits
    );

    let _ = fs::remove_dir_all(&dir);
}
