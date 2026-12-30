use postgres::{Client, NoTls, Transaction};

const SPEC: &str = "topology { level estate }\nsubject member { anchor estate; reach self; identifies sub; roles none }\nobject doc {\n  table docs\n  scoped estate\n  relation owner: member via owner_id\n  relation parent: member via composition doc_edges(child_id, parent_id)\n  permission view = owner + @claim(\"all_docs\", \"yes\") + parent @rls maps select\n}\n";
const NAMED: [&str; 3] = ["all_docs", "estate_id", "sub"];

/// The claims a caller may come with, and whether they read a document through its parent, which is ann's in e1: `None` is an error.
const CLAIMS: [(&str, Option<&str>, Option<bool>); 23] = [
    ("the owner", Some(r#"{"sub":"ann","estate_id":"e1"}"#), Some(true)),
    ("somebody else", Some(r#"{"sub":"bob","estate_id":"e1"}"#), Some(false)),
    ("the other claim", Some(r#"{"sub":"bob","estate_id":"e1","all_docs":"yes"}"#), Some(true)),
    ("a missing name", Some(r#"{"estate_id":"e1"}"#), Some(false)),
    ("a null", Some(r#"{"sub":null,"estate_id":"e1"}"#), Some(false)),
    ("a null in words", Some(r#"{"sub":"null","estate_id":"e1"}"#), Some(false)),
    ("a list", Some(r#"{"sub":"bob","estate_id":"e1","all_docs":["yes"]}"#), Some(false)),
    ("an object", Some(r#"{"sub":"bob","estate_id":"e1","all_docs":{"yes": "yes"}}"#), Some(false)),
    ("a number", Some(r#"{"sub":1.0,"estate_id":"e1"}"#), Some(false)),
    ("a true", Some(r#"{"sub":"bob","estate_id":"e1","all_docs":true}"#), Some(false)),
    ("a letter written as a code", Some(r#"{"sub":"\u0061nn","estate_id":"e1"}"#), Some(true)),
    ("a name written as a code", Some(r#"{"s\u0075b":"ann","estate_id":"e1"}"#), Some(true)),
    ("a name said twice, last the owner", Some(r#"{"sub":"bob","sub":"ann","estate_id":"e1"}"#), Some(true)),
    ("a name said twice, first the owner", Some(r#"{"sub":"ann","sub":"bob","estate_id":"e1"}"#), Some(false)),
    ("a name said twice, last a null", Some(r#"{"sub":"ann","sub":null,"estate_id":"e1"}"#), Some(false)),
    ("a name in another case", Some(r#"{"SUB":"ann","estate_id":"e1"}"#), Some(false)),
    ("no claims in an object", Some("{}"), Some(false)),
    ("a null for claims", Some("null"), Some(false)),
    ("a list for claims", Some(r#"["sub","ann"]"#), Some(false)),
    ("a word for claims", Some(r#""ann""#), Some(false)),
    ("claims not JSON", Some("not json"), None),
    ("claims empty", Some(""), None),
    ("claims unset", None, Some(false)),
];

fn connect() -> Client {
    let url = std::env::var("DEMESNE_PG_URL").ok().filter(|v| !v.is_empty()).expect("set $DEMESNE_PG_URL to run the claims checks against a live Postgres");
    Client::connect(&url, NoTls).expect("connect to $DEMESNE_PG_URL")
}

struct Installed {
    schema: String,
    setting: String,
    cast: &'static str,
}

fn install(db: &mut Client, cast: &'static str) -> Installed {
    let (schema, setting) = (format!("demesne_told_{cast}"), format!("told.{cast}_claims"));
    let src = format!(
        "definers schema \"{schema}\"\ntables schema \"{schema}\"\n{}",
        SPEC.replace("subject member", &format!("claims via \"{setting}\" {cast}\nsubject member"))
    );
    let s = demesne_syntax::parse(&src).unwrap_or_else(|e| panic!("the spec parses: {e}\n{src}"));
    demesne_emit_sql::validate(&s).unwrap_or_else(|e| panic!("the spec validates: {e}"));
    let defs = demesne_emit_sql::Sql::new(&s).emit_definers().expect("the definers compile");
    db.batch_execute(&format!(
        "SELECT pg_advisory_lock(hashtext('{schema}')); DROP SCHEMA IF EXISTS {schema} CASCADE; CREATE SCHEMA {schema};
         CREATE TABLE {schema}.docs (id text PRIMARY KEY, estate_id text, owner_id text);
         CREATE TABLE {schema}.doc_edges (child_id text, parent_id text);
         INSERT INTO {schema}.docs VALUES ('whole', 'e1', 'ann'), ('theirs', 'e1', 'zed'), ('part', 'e1', 'zed'), ('far', 'e2', 'ann'), ('far_part', 'e1', 'zed');
         INSERT INTO {schema}.doc_edges VALUES ('part', 'theirs'), ('part', 'whole'), ('far_part', 'far');"
    ))
    .expect("a fresh schema and tables");
    db.batch_execute(&demesne_emit_sql::definers_sql(&defs)).expect("the functions apply");
    Installed { schema, setting, cast }
}

fn asked<T: for<'a> postgres::types::FromSql<'a>>(tx: &mut Transaction<'_>, sql: &str) -> Result<T, String> {
    tx.batch_execute("SAVEPOINT asked").expect("a savepoint");
    let got = tx.query_one(sql, &[]).map(|row| row.get(0)).map_err(|e| e.code().map_or_else(|| e.to_string(), |code| code.code().to_owned()));
    let end = if got.is_ok() { "RELEASE SAVEPOINT asked" } else { "ROLLBACK TO SAVEPOINT asked" };
    tx.batch_execute(end).expect("the savepoint ends");
    got
}

fn told(tx: &mut Transaction<'_>, at: &Installed, claims: Option<&str>) {
    if let Some(claims) = claims {
        tx.execute("SELECT set_config($1, $2, true)", &[&at.setting, &claims]).expect("the claims");
    }
}

/// A setting no statement of the session has named yet reads as unset: only a new session has one.
fn each_in_its_own_session(check: impl Fn(&mut Transaction<'_>, &Installed, &str, Option<bool>)) {
    for cast in ["json", "jsonb"] {
        let mut db = connect();
        let at = install(&mut db, cast);
        for (what, claims, reads) in CLAIMS {
            let mut own = connect();
            let mut tx = own.transaction().expect("a transaction");
            told(&mut tx, &at, claims);
            check(&mut tx, &at, &format!("{cast}: {what}"), reads);
            tx.rollback().expect("rollback");
        }
        db.batch_execute(&format!("DROP SCHEMA {} CASCADE", at.schema)).expect("drop the schema");
    }
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_claim_read_with_the_others_is_the_one_read_alone() {
    each_in_its_own_session(|tx, at, what, _| {
        let source = format!("SELECT prosrc FROM pg_proc WHERE oid = '{}.doc_composition_parent(text, text, text)'::regprocedure", at.schema);
        let body: String = tx.query_one(&source, &[]).expect("the chain's function").get(0);
        let read = body.lines().map(str::trim).find(|line| line.contains(" INTO demesne_c ")).expect("the claims are read once");
        let read = read.replace(" INTO demesne_c ", " ");
        for claim in NAMED {
            let together: Result<Option<String>, String> = asked(tx, &format!("SELECT r.{claim} FROM ({}) r", read.trim_end_matches(';')));
            let alone: Result<Option<String>, String> = asked(tx, &format!("SELECT current_setting('{}', true)::{} ->> '{claim}'", at.setting, at.cast));
            assert_eq!(together, alone, "{what}: {claim}");
        }
    });
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_chain_that_reads_its_claims_once_lets_in_whom_the_rule_does() {
    each_in_its_own_session(|tx, at, what, reads| {
        let of = |doc: &str, token: &str| format!("SELECT {}.doc_composition_parent('{doc}', 'read', {token})", at.schema);
        for token in ["NULL", "'one'", "'one'"] {
            let got: Result<Option<bool>, String> = asked(tx, &of("part", token));
            assert_eq!(got.as_ref().ok().copied().flatten(), reads, "{what}, asked with {token}: {got:?}");
            assert_eq!(got.is_err(), reads.is_none(), "{what}, asked with {token}: {got:?}");
        }
        if reads.is_some() {
            let got: Result<Option<bool>, String> = asked(tx, &of("far_part", "NULL"));
            assert_eq!(got, Ok(Some(false)), "{what}: a parent in another estate lets nobody in");
        }
    });
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn claims_that_change_between_two_calls_of_a_statement_are_read_again() {
    let mut db = connect();
    let at = install(&mut db, "json");
    let mut tx = db.transaction().expect("a transaction");
    let calls = [("ann", true), ("bob", false), ("ann", true), ("bob", false)].map(|(who, reads)| {
        let claims = format!("{{\"sub\":\"{who}\",\"estate_id\":\"e1\"}}");
        (format!("(set_config('{}', '{claims}', true) <> '' AND {}.doc_composition_parent('part', 'read', 'one'))", at.setting, at.schema), reads)
    });
    let asked = calls.iter().map(|(call, _)| call.as_str()).collect::<Vec<_>>().join(", ");
    let got: Vec<bool> = tx.query_one(&format!("SELECT ARRAY[{asked}]"), &[]).expect("the calls").get(0);
    assert_eq!(got, calls.map(|(_, reads)| reads), "each call answers by the claims it is made under");
    tx.rollback().expect("rollback");
    db.batch_execute(&format!("DROP SCHEMA {} CASCADE", at.schema)).expect("drop the schema");
}
