#![cfg(feature = "db")]

use demesne_gocompat::json::{self, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

struct Server {
    child: Child,
    host: String,
    path: PathBuf,
}

impl Drop for Server {
    fn drop(&mut self) {
        self.child.kill().expect("stop test server");
        self.child.wait().expect("reap server");
    }
}

impl Server {
    fn start() -> Self {
        let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("visualise.demesne");
        std::fs::write(&path, include_str!("../../../examples/canonical/boolean.demesne")).expect("fixture");
        let mut child = Command::new(env!("CARGO_BIN_EXE_demesne"))
            .args(["visualise", path.to_str().expect("path"), "--no-open"])
            .stdout(Stdio::piped())
            .spawn()
            .expect("start");
        let mut line = String::new();
        BufReader::new(child.stdout.take().expect("stdout")).read_line(&mut line).expect("address");
        let host = line.trim().strip_prefix("Demesne visualise: http://").expect("server URL").to_string();
        Self { child, host, path }
    }

    fn request(&self, method: &str, route: &str, headers: &str, body: &str) -> (String, String) {
        let (head, body) = self.request_bytes(method, route, headers, body);
        (head, String::from_utf8(body).expect("text response"))
    }

    fn request_bytes(&self, method: &str, route: &str, headers: &str, body: &str) -> (String, Vec<u8>) {
        let mut stream = TcpStream::connect(&self.host).expect("connect");
        stream.set_read_timeout(Some(Duration::from_secs(10))).expect("timeout");
        write!(stream, "{method} {route} HTTP/1.1\r\nHost: {}\r\nContent-Length: {}\r\n{headers}\r\n{body}", self.host, body.len()).expect("request");
        let mut response = Vec::new();
        stream.read_to_end(&mut response).expect("response");
        let at = response.windows(4).position(|w| w == b"\r\n\r\n").expect("HTTP response");
        (String::from_utf8(response[..at].into()).expect("headers"), response[at + 4..].into())
    }

    fn edit(path: &str, original: &str, text: &str) -> String {
        json::marshal(&Value::Struct(vec![("path".into(), Value::str(path)), ("original".into(), Value::str(original)), ("text".into(), Value::str(text))]))
    }
}

const API: &str = "X-Demesne: 1\r\nContent-Type: application/json\r\n";

#[test]
fn local_editor_validates_saves_detects_conflicts_and_refuses_foreign_requests() {
    let server = Server::start();
    let (head, body) = server.request("GET", "/", "", "");
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    assert!(body.contains("Demesne spec source"), "{body}");
    let (head, logo) = server.request_bytes("GET", "/logo.png", "", "");
    assert!(head.starts_with("HTTP/1.1 200") && head.contains("Content-Type: image/png"), "{head}");
    assert_eq!(logo, include_bytes!("../../../assets/logo.png"), "the bundled logo matches the project asset");
    let (head, _) = server.request("GET", "/api/state", "", "");
    assert!(head.starts_with("HTTP/1.1 400"), "an ordinary browser request cannot read spec files: {head}");
    let (head, body) = server.request("GET", "/api/state", API, "");
    assert!(head.starts_with("HTTP/1.1 200"), "{head}: {body}");
    let value = json::parse(&body).expect("state");
    assert!(value.get("model").is_some_and(|v| v.as_object().is_some()), "{body}");
    let path = server.path.to_str().expect("path");
    let original = std::fs::read_to_string(&server.path).expect("source");
    let changed = original.replace("viewer and member and not banned", "(viewer + member) and not banned");
    let permission = demesne_syntax::parse(&original).expect("parse").objects[0].perms[0].clone();
    let rewrite = json::marshal(&Value::Struct(vec![
        ("path".into(), Value::str(path)),
        ("original".into(), Value::str(&original)),
        ("text".into(), Value::str(&original)),
        ("object".into(), Value::str("resource")),
        ("verb".into(), Value::str("view")),
        ("expected".into(), Value::str(permission.tree.display())),
        ("replacement".into(), Value::str("(viewer + member) and not banned")),
    ]));
    let (head, body) = server.request("POST", "/api/edit", API, &rewrite);
    assert!(head.starts_with("HTTP/1.1 200"), "{head}: {body}");
    let edited = json::parse(&body).expect("edited state");
    assert_eq!(edited.get("files").and_then(Value::as_array).expect("files")[0].get("text").and_then(Value::as_str), Some(changed.as_str()));
    assert_eq!(std::fs::read_to_string(&server.path).expect("source"), original, "visual editing only changes the draft");
    let edit = Server::edit(path, &original, &changed);
    for (route, headers, body) in [
        ("/api/state", "", String::new()),
        ("/api/save", "X-Demesne: 1\r\nContent-Type: application/json\r\nOrigin: https://untrusted.example\r\n", edit.clone()),
        ("/api/save", API, Server::edit("/etc/passwd", "", &changed)),
        ("/api/save", API, Server::edit(path, &original, "object {")),
    ] {
        let (head, _) = server.request("POST", route, headers, &body);
        assert!(head.starts_with("HTTP/1.1 400"), "{route}: {head}");
        assert_eq!(std::fs::read_to_string(&server.path).expect("source"), original);
    }
    let (head, body) = server.request("POST", "/api/validate", API, &edit);
    assert!(head.starts_with("HTTP/1.1 200"), "{head}: {body}");
    assert_eq!(std::fs::read_to_string(&server.path).expect("source"), original, "validation cannot save");
    let (head, body) = server.request("POST", "/api/save", API, &edit);
    assert!(head.starts_with("HTTP/1.1 200"), "{head}: {body}");
    assert_eq!(std::fs::read_to_string(&server.path).expect("source"), changed);
    let (head, body) = server.request("POST", "/api/save", API, &edit);
    assert!(head.starts_with("HTTP/1.1 400") && body.contains("changed on disk"), "{head}: {body}");
    assert_eq!(std::fs::read_to_string(&server.path).expect("source"), changed);
}

#[test]
fn a_refusal_reaches_a_client_still_sending_its_body() {
    let server = Server::start();
    let body = "x".repeat(4 * 1024 * 1024);
    let (head, answer) = server.request("POST", "/api/save", "X-Demesne: 1\r\nContent-Type: application/json\r\nOrigin: https://untrusted.example\r\n", &body);
    assert!(head.starts_with("HTTP/1.1 400") && answer.contains("cross-origin"), "{head}: {answer}");
}
