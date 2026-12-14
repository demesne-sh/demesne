mod http;

use demesne_cli::{Files, R, inspect, load_specs, need, spec_args, strip_flag};
use demesne_gocompat::json::{self, Value};
use std::fs::{self, OpenOptions};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::io::Write;
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::Command;

struct Workspace {
    paths: Vec<String>,
    disk: Vec<PathBuf>,
    database: Option<String>,
}

struct Documents(Vec<(String, String)>);

impl Documents {
    fn revision(&self) -> String {
        let mut hash = DefaultHasher::new();
        self.0.hash(&mut hash);
        format!("{:016x}", hash.finish())
    }
}

impl Files for Documents {
    fn read(&self, path: &str) -> Result<Vec<u8>, String> {
        self.0.iter().find(|(p, _)| p == path).map(|(_, s)| s.as_bytes().to_vec()).ok_or_else(|| format!("unknown spec {path}"))
    }
}

fn object(fields: impl IntoIterator<Item = (&'static str, Value)>) -> Value {
    Value::Struct(fields.into_iter().map(|(k, v)| (k.into(), v)).collect())
}

fn string<'a>(body: &'a Value, field: &str) -> Result<&'a str, String> {
    body.get(field).and_then(Value::as_str).ok_or_else(|| format!("{field} must be a string"))
}

impl Workspace {
    fn documents(&self) -> Result<Documents, String> {
        self.paths
            .iter()
            .zip(&self.disk)
            .map(|(p, d)| {
                let text = fs::read_to_string(d).map_err(|e| format!("{p}: {e}"))?;
                Ok((p.clone(), text))
            })
            .collect::<Result<Vec<_>, _>>()
            .map(Documents)
    }

    fn state(&self, docs: &Documents) -> Value {
        let (model, error) = match inspect(docs, &self.paths).and_then(|s| json::parse(&s).map_err(|e| e.to_string())) {
            Ok(model) => (model, Value::Null),
            Err(error) => (Value::Null, Value::str(error)),
        };
        object([
            ("revision", Value::str(docs.revision())),
            ("files", Value::Array(docs.0.iter().map(|(p, s)| object([("path", Value::str(p)), ("text", Value::str(s))])).collect())),
            ("model", model),
            ("error", error),
            ("database", Value::Bool(self.database.is_some())),
        ])
    }

    fn changed(&self, body: &Value) -> Result<(Documents, usize), String> {
        let path = string(body, "path")?;
        let index = self.paths.iter().position(|p| p == path).ok_or("file is outside this workspace")?;
        let mut docs = self.documents()?;
        if docs.0[index].1 != string(body, "original")? {
            return Err("file changed on disk; reload it before saving or validating this edit".into());
        }
        docs.0[index].1 = string(body, "text")?.into();
        Ok((docs, index))
    }

    fn save(&self, body: &Value) -> Result<Value, String> {
        let (docs, index) = self.changed(body)?;
        inspect(&docs, &self.paths)?;
        let path = &self.disk[index];
        let temp = path.with_extension(format!("demesne-{}.tmp", std::process::id()));
        let mut file = OpenOptions::new().write(true).create_new(true).open(&temp).map_err(|e| format!("create save file: {e}"))?;
        let result = (|| {
            file.set_permissions(fs::metadata(path)?.permissions())?;
            file.write_all(docs.0[index].1.as_bytes())?;
            file.sync_all()?;
            if fs::read_to_string(path)? != string(body, "original").map_err(std::io::Error::other)? {
                return Err(std::io::Error::other("file changed on disk during save"));
            }
            fs::rename(&temp, path)
        })();
        if let Err(error) = result {
            fs::remove_file(&temp).map_err(|cleanup| format!("save: {error}; remove save file: {cleanup}"))?;
            return Err(format!("save: {error}"));
        }
        Ok(self.state(&docs))
    }

    fn edit(&self, body: &Value) -> Result<Value, String> {
        let (mut docs, index) = self.changed(body)?;
        let parsed = demesne_syntax::parse_files(docs.0.iter().map(|(p, s)| (p.as_str(), s.as_bytes()))).map_err(|e| e.to_string())?;
        let name = string(body, "object")?;
        let verb = string(body, "verb")?;
        let object = parsed.spec().objects.iter().find(|o| o.name == name).ok_or("unknown object")?;
        if object.use_template.is_some() {
            return Err("edit this shared template in source; a template change affects every object that uses it".into());
        }
        let permission = object.perms.iter().find(|p| p.verb == verb).ok_or("unknown permission")?;
        let place = parsed.place(&demesne_syntax::Finding::at(permission.pos.line, ""));
        if place.file() != Some(docs.0[index].0.as_str()) {
            return Err("open the permission's source file before editing its rule".into());
        }
        docs.0[index].1 = demesne_syntax::rewrite_permission(
            &docs.0[index].1,
            place.line().ok_or("permission has no source line")?,
            verb,
            string(body, "expected")?,
            string(body, "replacement")?,
        )
        .map_err(|e| e.to_string())?;
        inspect(&docs, &self.paths)?;
        Ok(self.state(&docs))
    }

    fn explain(&self, body: &Value) -> Result<Value, String> {
        let database = self.database.as_deref().ok_or("restart visualise with --database and DATABASE_URL to enable explanations")?;
        let docs = self.documents()?;
        let loaded = load_specs(&docs, &self.paths)?;
        let claims = body.get("claims").filter(|v| v.as_object().is_some()).ok_or("claims must be a JSON object")?;
        let result = super::explain::run(loaded.spec(), database, string(body, "object")?, string(body, "verb")?, string(body, "id")?, &json::marshal(claims))?;
        Ok(super::explain::value(&result))
    }

    fn api(&self, request: &http::Request) -> Result<Value, String> {
        if request.method == "GET" && request.path == "/api/revision" {
            return self.documents().map(|d| object([("revision", Value::str(d.revision()))]));
        }
        if request.method == "GET" && request.path == "/api/state" {
            return self.documents().map(|d| self.state(&d));
        }
        if request.method != "POST" {
            return Err("unknown API method".into());
        }
        let body = json::parse(&request.body).map_err(|e| e.to_string())?;
        match request.path.as_str() {
            "/api/validate" => self.changed(&body).map(|(docs, _)| self.state(&docs)),
            "/api/save" => self.save(&body),
            "/api/edit" => self.edit(&body),
            "/api/explain" => self.explain(&body),
            _ => Err("unknown API route".into()),
        }
    }
}

fn browser(url: &str) -> std::io::Result<()> {
    let mut command = if cfg!(target_os = "macos") {
        Command::new("open")
    } else if cfg!(target_os = "windows") {
        let mut c = Command::new("cmd");
        c.args(["/C", "start", ""]);
        c
    } else {
        Command::new("xdg-open")
    };
    let status = command.arg(url).status()?;
    if status.success() { Ok(()) } else { Err(std::io::Error::other("browser launcher failed")) }
}

#[expect(clippy::print_stdout, clippy::print_stderr, reason = "the local server prints its address and connection errors while it runs")]
pub(crate) fn command(args: &[String]) -> R {
    let (port, args) = strip_flag(args, "port", "0");
    let (no_open, args) = super::strip_bool_flag(&args, "no-open");
    let (database, args) = super::strip_bool_flag(&args, "database");
    let (paths, rest) = spec_args(&args);
    need(&paths, 1, "<spec.demesne>...")?;
    if !rest.is_empty() {
        return Err("unexpected visualise arguments".into());
    }
    let port: u16 = port.parse::<u16>().map_err(|e| format!("port must be between 0 and 65535: {e}"))?;
    let disk = paths.iter().map(|p| fs::canonicalize(p).map_err(|e| format!("{p}: {e}"))).collect::<Result<Vec<_>, _>>()?;
    let workspace = Workspace { paths, disk, database: database.then(|| super::dsn_arg(&[], 0)).transpose()? };
    workspace.documents()?;
    let listener = TcpListener::bind(("127.0.0.1", port)).map_err(|e| e.to_string())?;
    let host = listener.local_addr().map_err(|e| e.to_string())?.to_string();
    let url = format!("http://{host}");
    println!("Demesne visualise: {url}\nPress Ctrl-C to stop.");
    if !no_open && let Err(error) = browser(&url) {
        eprintln!("Open {url} in your browser ({error})");
    }
    for stream in listener.incoming() {
        let mut stream = stream.map_err(|e| e.to_string())?;
        let response = match http::read(&mut stream, &host) {
            Err(error) => http::send(&mut stream, "400 Bad Request", "application/json", json::marshal(&object([("error", Value::str(error))])).as_bytes()),
            Ok(request) if request.path.starts_with("/api/") => {
                let (status, value) = match workspace.api(&request) {
                    Ok(value) => ("200 OK", value),
                    Err(error) => ("400 Bad Request", object([("error", Value::str(error))])),
                };
                http::send(&mut stream, status, "application/json", json::marshal(&value).as_bytes())
            }
            Ok(request) => {
                let (status, kind, body) = asset(&request);
                http::send(&mut stream, status, kind, body)
            }
        };
        if let Err(error) = response {
            eprintln!("visualise connection: {error}");
        }
    }
    Ok(())
}

fn asset(request: &http::Request) -> (&'static str, &'static str, &'static [u8]) {
    if request.method != "GET" {
        return ("405 Method Not Allowed", "text/plain", b"GET required");
    }
    let (kind, body): (&str, &[u8]) = match request.path.as_str() {
        "/" => ("text/html; charset=utf-8", include_bytes!("assets/index.html")),
        "/app.js" => ("text/javascript; charset=utf-8", include_bytes!("assets/app.js")),
        "/style.css" => ("text/css; charset=utf-8", include_bytes!("assets/style.css")),
        "/logo.png" => ("image/png", include_bytes!("assets/logo.png")),
        _ => return ("404 Not Found", "text/plain", b"Not found"),
    };
    ("200 OK", kind, body)
}
