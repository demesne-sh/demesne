use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::time::Duration;

const MAX_HEADERS: usize = 16 * 1024;
const MAX_BODY: usize = 8 * 1024 * 1024;

pub(super) struct Request {
    pub method: String,
    pub path: String,
    pub body: String,
}

pub(super) fn read(stream: &mut TcpStream, host: &str) -> Result<Request, String> {
    stream.set_read_timeout(Some(Duration::from_secs(5))).map_err(|e| e.to_string())?;
    stream.set_write_timeout(Some(Duration::from_secs(5))).map_err(|e| e.to_string())?;
    let mut reader = BufReader::new(stream);
    let mut head = Vec::new();
    loop {
        let n = reader.by_ref().take((MAX_HEADERS + 1 - head.len()) as u64).read_until(b'\n', &mut head).map_err(|e| e.to_string())?;
        if n == 0 || head.len() > MAX_HEADERS {
            return Err("incomplete or oversized HTTP headers".into());
        }
        if head.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let head = std::str::from_utf8(&head).map_err(|e| e.to_string())?;
    let mut lines = head.split("\r\n");
    let parts: Vec<_> = lines.next().unwrap_or_default().split(' ').collect();
    let [method, path, "HTTP/1.1"] = parts.as_slice() else { return Err("expected HTTP/1.1".into()) };
    let mut headers = BTreeMap::new();
    for line in lines.filter(|s| !s.is_empty()) {
        let (key, value) = line.split_once(':').ok_or("invalid HTTP header")?;
        if headers.insert(key.to_ascii_lowercase(), value.trim()).is_some() {
            return Err("duplicate HTTP header".into());
        }
    }
    if headers.get("host") != Some(&host) || headers.contains_key("transfer-encoding") {
        return Err("unexpected host or transfer encoding".into());
    }
    let origin = format!("http://{host}");
    if headers.get("origin").is_some_and(|o| *o != origin) {
        return Err("cross-origin requests are refused".into());
    }
    if path.starts_with("/api/") && headers.get("x-demesne") != Some(&"1") {
        return Err("API requests require X-Demesne: 1".into());
    }
    let length = headers.get("content-length").map_or(Ok(0), |n| n.parse::<usize>()).map_err(|e| e.to_string())?;
    if length > MAX_BODY {
        return Err("request exceeds 8 MiB".into());
    }
    if *method == "POST" && headers.get("content-type") != Some(&"application/json") {
        return Err("expected application/json".into());
    }
    let mut body = vec![0; length];
    reader.read_exact(&mut body).map_err(|e| e.to_string())?;
    Ok(Request { method: (*method).into(), path: (*path).into(), body: String::from_utf8(body).map_err(|e| e.to_string())? })
}

pub(super) fn refuse(stream: &mut TcpStream, body: &[u8]) -> std::io::Result<()> {
    send(stream, "400 Bad Request", "application/json", body)?;
    stream.shutdown(Shutdown::Write)?;
    std::io::copy(&mut stream.take((MAX_HEADERS + MAX_BODY) as u64), &mut std::io::sink())?;
    Ok(())
}

pub(super) fn send(stream: &mut TcpStream, status: &str, kind: &str, body: &[u8]) -> std::io::Result<()> {
    write!(
        stream,
        "HTTP/1.1 {status}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nContent-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'\r\n\r\n",
        body.len()
    )?;
    stream.write_all(body)
}
