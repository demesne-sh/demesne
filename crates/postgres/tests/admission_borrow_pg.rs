use postgres::error::SqlState;
use postgres::{Client, NoTls};

const ROWS: &str = "demesne_admission_rows";
const AUTH: &str = "demesne_admission_auth";
const CALLER: &str = "demesne_admission_caller";

const SPEC: &str = "topology { level estate }
subject member { anchor estate; reach self; identifies sub; roles none; binds owner }
object space {
  table spaces
  scoped estate
  relation owner: member via owner_id
  permission view = owner @rls maps select
  permission edit = owner @rls maps update
  require edit = not @row(state, \"locked\")
  admit select, update = @kind(\"robot\") and @claim(\"spaces_write\", \"true\")
}
object note {
  table notes
  scoped estate
  relation space_admits: member via object space admits update on space_id
  permission view = @self(author_id) @rls maps select
  permission add = space_admits @rls maps insert
}
object memo {
  table memos
  scoped estate
  relation space_edit: member via object space->edit on space_id
  permission view = @self(author_id) @rls maps select
  permission add = space_edit @rls maps insert
}
";

const ANN: &str = r#"{"sub":"ann","estate_id":"e1"}"#;
const BOB: &str = r#"{"sub":"bob","estate_id":"e1"}"#;
const WRITING_ROBOT: &str = r#"{"sub":"r1","kind":"robot","estate_id":"e1","spaces_write":"true"}"#;
const ROBOT: &str = r#"{"sub":"r1","kind":"robot","estate_id":"e1"}"#;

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
         CREATE TABLE spaces (id text PRIMARY KEY, estate_id text, owner_id text, state text);
         CREATE TABLE notes (id text PRIMARY KEY, estate_id text, space_id text, author_id text);
         CREATE TABLE memos (id text PRIMARY KEY, estate_id text, space_id text, author_id text);
         RESET search_path;"
    ))
    .expect("fresh schemas and tables");
    for stmt in [demesne_emit_sql::definers_sql(&defs), rls.enablement_sql(), rls.policy_sql(CALLER)] {
        db.batch_execute(&stmt).unwrap_or_else(|e| panic!("apply: {e}\n{stmt}"));
    }
    db.batch_execute(&format!(
        "GRANT USAGE ON SCHEMA {ROWS}, {AUTH} TO {CALLER}; GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA {ROWS} TO {CALLER};
         INSERT INTO {ROWS}.spaces VALUES ('s1', 'e1', 'ann', 'open'), ('s2', 'e1', 'ann', 'locked'), ('s3', 'e2', 'ann', 'open');"
    ))
    .expect("grants and rows");
}

fn inserts(db: &mut Client, claims: &str, table: &str, space: Option<&str>) -> bool {
    let mut tx = db.transaction().expect("a transaction");
    tx.batch_execute(&format!("SET LOCAL ROLE {CALLER}; SET LOCAL search_path = {ROWS}")).expect("the caller role");
    tx.execute("SELECT set_config('request.jwt.claims', $1, true)", &[&claims]).expect("the claims");
    let done = tx.execute(&format!("INSERT INTO {table} (id, estate_id, space_id, author_id) VALUES ('new', 'e1', $1, 'zed')"), &[&space]);
    tx.rollback().expect("rollback");
    match done {
        Ok(_) => true,
        Err(e) if e.code() == Some(&SqlState::INSUFFICIENT_PRIVILEGE) => false,
        Err(e) => panic!("{claims} into {table} at {space:?}: {e}"),
    }
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_borrow_of_an_admission_admits_through_the_arms_a_borrow_of_a_verb_leaves_out() {
    let url = std::env::var("DEMESNE_PG_URL").ok().filter(|v| !v.is_empty()).expect("set $DEMESNE_PG_URL to run the admission checks against a live Postgres");
    let mut db = Client::connect(&url, NoTls).expect("connect to $DEMESNE_PG_URL");
    install(&mut db);
    let cases = [
        ("the owner", ANN, Some("s1"), true, true),
        ("the owner at a locked space", ANN, Some("s2"), false, false),
        ("the owner at another estate's space", ANN, Some("s3"), false, false),
        ("the owner at no space", ANN, None, false, false),
        ("a robot carrying the write claim", WRITING_ROBOT, Some("s1"), true, false),
        ("a robot carrying the write claim at a locked space", WRITING_ROBOT, Some("s2"), false, false),
        ("a robot without the claim", ROBOT, Some("s1"), false, false),
        ("a caller who may not edit the space", BOB, Some("s1"), false, false),
    ];
    let mut failures = Vec::new();
    for (what, claims, space, through_admission, through_verb) in cases {
        let got = (inserts(&mut db, claims, "notes", space), inserts(&mut db, claims, "memos", space));
        if got != (through_admission, through_verb) {
            failures.push(format!("{what}: admitted (through admits, through ->edit) = {got:?}, want {:?}", (through_admission, through_verb)));
        }
    }
    db.batch_execute(&format!("DROP SCHEMA {ROWS} CASCADE; DROP SCHEMA {AUTH} CASCADE;")).expect("drop the schemas");
    assert!(failures.is_empty(), "{failures:#?}");
}
