use postgres::error::SqlState;
use postgres::{Client, NoTls};
use std::collections::BTreeSet;

const ROWS: &str = "demesne_atlevel_rows";
const AUTH: &str = "demesne_atlevel_auth";
const CALLER: &str = "demesne_atlevel_caller";

const SPEC: &str = "topology { level estate level space parent estate }
subject member { anchor space; reach self; identifies sub; roles none; binds owner }
object space {
  table spaces
  level space
  scoped estate
  relation owner: member via owner_id
  relation keeper: member via keeper_id
  permission view = owner @rls maps select
  permission edit = owner @rls maps update
  admit select, update = @kind(\"robot\") and keeper
}
object note {
  table notes
  scoped estate > space
  relation writer: member via object space->edit on space_id
  relation author: member via author_id
  permission view = @self(author_id) @rls maps select
  permission add  = author @rls maps insert
  permission edit = @self(author_id) @rls maps update
  admit select, insert, update at space = writer
  admit insert = @kind(\"robot\")
}
object memo {
  table memos
  scoped estate > space
  relation space_admits: member via object space admits update on space_id
  permission view = @self(author_id) @rls maps select
  permission add  = @self(author_id) @rls maps insert
  admit insert at space = space_admits
}
";

const ANN_AT_THE_ESTATE: &str = r#"{"sub":"ann","estate_id":"e1"}"#;
const ANN_AT_S1: &str = r#"{"sub":"ann","estate_id":"e1","space_id":"s1"}"#;
const BOB_AT_THE_ESTATE: &str = r#"{"sub":"bob","estate_id":"e1"}"#;
const BOB_AT_S3: &str = r#"{"sub":"bob","estate_id":"e1","space_id":"s3"}"#;
const CAT_AT_S3: &str = r#"{"sub":"cat","estate_id":"e1","space_id":"s3"}"#;
const ROBOT_AT_S1: &str = r#"{"sub":"r1","kind":"robot","estate_id":"e1","space_id":"s1"}"#;
const ROBOT_AT_THE_ESTATE: &str = r#"{"sub":"r1","kind":"robot","estate_id":"e1"}"#;

fn install(db: &mut Client) {
    let s = demesne_syntax::parse(&format!("definers schema \"{AUTH}\"\ntables schema \"{ROWS}\"\n{SPEC}")).expect("the spec parses");
    demesne_emit_sql::validate(&s).expect("the spec validates");
    let sql = demesne_emit_sql::Sql::new(&s);
    let (defs, rls) = (sql.emit_definers().expect("the definers compile"), sql.emit_rls().expect("the policies compile"));
    assert_eq!(rls.unsupported, [] as [String; 0]);
    db.batch_execute(&format!(
        "DROP SCHEMA IF EXISTS {ROWS} CASCADE; DROP SCHEMA IF EXISTS {AUTH} CASCADE; CREATE SCHEMA {ROWS}; CREATE SCHEMA {AUTH};
         DO $$ BEGIN CREATE ROLE {CALLER} NOLOGIN; EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$;
         SET search_path = {ROWS};
         CREATE TABLE spaces (id text PRIMARY KEY, estate_id text, owner_id text, keeper_id text);
         CREATE TABLE memos (id text PRIMARY KEY, estate_id text, space_id text, author_id text);
         CREATE TABLE notes (id text PRIMARY KEY, estate_id text, space_id text, author_id text, body text);
         RESET search_path;"
    ))
    .expect("fresh schemas and tables");
    for stmt in [demesne_emit_sql::definers_sql(&defs), rls.enablement_sql(), rls.policy_sql(CALLER)] {
        db.batch_execute(&stmt).unwrap_or_else(|e| panic!("apply: {e}\n{stmt}"));
    }
    db.batch_execute(&format!(
        "GRANT USAGE ON SCHEMA {ROWS}, {AUTH} TO {CALLER}; GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA {ROWS} TO {CALLER}; SET search_path = {ROWS};
         INSERT INTO spaces VALUES ('s1', 'e1', 'ann', 'r1'), ('s2', 'e1', 'ann', NULL), ('s3', 'e1', 'bob', NULL), ('s4', 'e2', 'ann', 'r1');
         INSERT INTO notes VALUES ('n1', 'e1', 's1', 'zed', 'first'), ('n2', 'e1', 's2', 'zed', 'first'), ('n3', 'e1', 's3', 'zed', 'first'), ('n4', 'e2', 's4', 'zed', 'first');
         RESET search_path;"
    ))
    .expect("grants and rows");
}

enum Change<'a> {
    Insert { estate: &'a str, space: Option<&'a str>, author: &'a str },
    Update { id: &'a str, set: &'a str },
}

fn attempt(db: &mut Client, claims: &str, change: &Change<'_>) -> Result<u64, String> {
    let mut tx = db.transaction().expect("a transaction");
    tx.batch_execute(&format!("SET LOCAL ROLE {CALLER}; SET LOCAL search_path = {ROWS}")).expect("the caller role");
    tx.execute("SELECT set_config('request.jwt.claims', $1, true)", &[&claims]).expect("the claims");
    let done = match change {
        Change::Insert { estate, space, author } => {
            tx.execute("INSERT INTO notes (id, estate_id, space_id, author_id, body) VALUES ('new', $1, $2, $3, 'new')", &[estate, space, author])
        }
        Change::Update { id, set } => tx.execute(&format!("UPDATE notes SET {set} WHERE id = $1"), &[id]),
    };
    tx.rollback().expect("rollback");
    done.map_err(|e| match e.code() {
        Some(c) if c == &SqlState::INSUFFICIENT_PRIVILEGE => "refused".to_string(),
        _ => panic!("{claims} {:?}: {e}", change_name(change)),
    })
}

fn change_name(change: &Change<'_>) -> String {
    match change {
        Change::Insert { estate, space, author } => format!("insert at {estate}/{space:?} by {author}"),
        Change::Update { id, set } => format!("update {id} set {set}"),
    }
}

fn inserts_memo(db: &mut Client, claims: &str, estate: &str, space: &str) -> bool {
    let mut tx = db.transaction().expect("a transaction");
    tx.batch_execute(&format!("SET LOCAL ROLE {CALLER}; SET LOCAL search_path = {ROWS}")).expect("the caller role");
    tx.execute("SELECT set_config('request.jwt.claims', $1, true)", &[&claims]).expect("the claims");
    let done = tx.execute("INSERT INTO memos (id, estate_id, space_id, author_id) VALUES ('new', $1, $2, 'zed')", &[&estate, &space]);
    tx.rollback().expect("rollback");
    match done {
        Ok(_) => true,
        Err(e) if e.code() == Some(&SqlState::INSUFFICIENT_PRIVILEGE) => false,
        Err(e) => panic!("{claims} memo at {estate}/{space}: {e}"),
    }
}

fn visible(db: &mut Client, claims: &str) -> BTreeSet<String> {
    let mut tx = db.transaction().expect("a transaction");
    tx.batch_execute(&format!("SET LOCAL ROLE {CALLER}; SET LOCAL search_path = {ROWS}")).expect("the caller role");
    tx.execute("SELECT set_config('request.jwt.claims', $1, true)", &[&claims]).expect("the claims");
    let ids = tx.query("SELECT id FROM notes", &[]).expect("the read").iter().map(|r| r.get(0)).collect();
    tx.rollback().expect("rollback");
    ids
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn an_arm_at_a_level_admits_where_its_borrow_binds_the_level_and_nowhere_else() {
    let url = std::env::var("DEMESNE_PG_URL").ok().filter(|v| !v.is_empty()).expect("set $DEMESNE_PG_URL to run the at-level checks against a live Postgres");
    let mut db = Client::connect(&url, NoTls).expect("connect to $DEMESNE_PG_URL");
    install(&mut db);
    let insert = |estate, space, author| Change::Insert { estate, space, author };
    let cases = [
        ("a caller at the estate writes at a space they may edit", ANN_AT_THE_ESTATE, insert("e1", Some("s2"), "zed"), true),
        ("a caller at one space writes at another they may edit", ANN_AT_S1, insert("e1", Some("s2"), "zed"), true),
        ("a row under the caller's estate in another estate's space they own", ANN_AT_THE_ESTATE, insert("e1", Some("s4"), "zed"), false),
        ("(i) a caller at the estate who may not edit the space", BOB_AT_THE_ESTATE, insert("e1", Some("s2"), "zed"), false),
        ("(ii) a caller at a sibling space who may not edit this one", BOB_AT_S3, insert("e1", Some("s2"), "zed"), false),
        ("(iii) a space of another estate, on a row naming the caller's estate", ANN_AT_THE_ESTATE, insert("e1", Some("s4"), "zed"), false),
        ("(iii) a row naming another estate", ANN_AT_THE_ESTATE, insert("e2", Some("s4"), "zed"), false),
        ("a row naming no space", ANN_AT_THE_ESTATE, insert("e1", None, "zed"), false),
        ("(iv) the robot's arm at the robot's own space", ROBOT_AT_S1, insert("e1", Some("s1"), "zed"), true),
        ("(iv) the robot's arm keeps the space's conjunct", ROBOT_AT_S1, insert("e1", Some("s2"), "zed"), false),
        ("(iv) the permission at the caller's own space", CAT_AT_S3, insert("e1", Some("s3"), "cat"), true),
        ("(iv) the permission keeps the space's conjunct", CAT_AT_S3, insert("e1", Some("s1"), "cat"), false),
    ];
    let mut failures = Vec::new();
    for (what, claims, change, want) in &cases {
        let got = attempt(&mut db, claims, change).is_ok();
        if got != *want {
            failures.push(format!("{what}: {} by {claims} admitted {got}, want {want}", change_name(change)));
        }
    }
    let updates = [
        ("an update at a space the caller may edit", ANN_AT_THE_ESTATE, "n2", "body = 'x'", Ok(1)),
        ("an update moving the row to a space the caller may not edit", ANN_AT_THE_ESTATE, "n2", "space_id = 's3'", Err("refused".to_string())),
        ("an update moving the row to a space the caller may also edit", ANN_AT_THE_ESTATE, "n2", "space_id = 's1'", Ok(1)),
        ("an update moving the row out of the estate", ANN_AT_THE_ESTATE, "n2", "estate_id = 'e2', space_id = 's4'", Err("refused".to_string())),
        ("an update at a space the caller may not edit finds nothing", ANN_AT_THE_ESTATE, "n3", "body = 'x'", Ok(0)),
        ("an update at another estate's space finds nothing", ANN_AT_THE_ESTATE, "n4", "body = 'x'", Ok(0)),
        ("a caller who may not edit the space finds nothing", BOB_AT_THE_ESTATE, "n2", "body = 'x'", Ok(0)),
    ];
    for (what, claims, id, set, want) in updates {
        let got = attempt(&mut db, claims, &Change::Update { id, set });
        if got != want {
            failures.push(format!("{what}: update {id} set {set} by {claims} gave {got:?}, want {want:?}"));
        }
    }
    let memos = [
        ("a space whose update the caller's permission admits", ANN_AT_THE_ESTATE, "e1", "s2", true),
        ("a space whose update the robot's arm admits, as its keeper", ROBOT_AT_THE_ESTATE, "e1", "s1", true),
        ("a sibling space the robot keeps nothing of", ROBOT_AT_THE_ESTATE, "e1", "s2", false),
        ("a space of another estate the robot keeps, on a row naming the caller's estate", ROBOT_AT_THE_ESTATE, "e1", "s4", false),
        ("a space whose update nothing admits to the caller", BOB_AT_THE_ESTATE, "e1", "s2", false),
    ];
    for (what, claims, estate, space, want) in memos {
        let got = inserts_memo(&mut db, claims, estate, space);
        if got != want {
            failures.push(format!("memo through the space's admission, {what}: {estate}/{space} by {claims} admitted {got}, want {want}"));
        }
    }
    let own = |ids: &[&str]| -> BTreeSet<String> { ids.iter().map(|i| (*i).to_string()).collect() };
    for (claims, want) in [(ANN_AT_THE_ESTATE, own(&["n1", "n2"])), (BOB_AT_THE_ESTATE, own(&["n3"])), (ROBOT_AT_S1, own(&[]))] {
        let got = visible(&mut db, claims);
        if got != want {
            failures.push(format!("{claims} reads {got:?}, want {want:?}"));
        }
    }
    db.batch_execute(&format!("DROP SCHEMA {ROWS} CASCADE; DROP SCHEMA {AUTH} CASCADE;")).expect("drop the schemas");
    assert!(failures.is_empty(), "{failures:#?}");
}
