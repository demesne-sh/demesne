use postgres::error::SqlState;
use postgres::{Client, NoTls, Transaction};
use std::sync::{Mutex, MutexGuard, PoisonError};

const ROWS: &str = "demesne_written_rows";
const AUTH: &str = "demesne_written_auth";
const CALLER: &str = "demesne_written_caller";

const SPEC: &str = "topology { level estate }
subject member { anchor estate; reach self; identifies sub; roles none; binds owner }
object note {
  table notes
  scoped estate
  relation author: member via author_id
  permission view = author @rls maps select
  permission add  = author @rls maps insert
  permission edit = author @rls maps update
  admit select, update = @claim(\"purpose\", \"lock\") and @within(estate)
  require written update = not @claim(\"purpose\", \"lock\")
}
object reply {
  table replies
  scoped estate
  relation editor: member via object note->edit on note_id
  permission view = editor @rls maps select
}
object device {
  table devices
  scoped estate
  relation owner: member via owner_id
  permission view = owner @rls maps select
  permission edit = owner @rls maps update
  require written update = @row(is_on, \"false\") + (owner and @claim(\"purpose\", \"register\"))
}
object message {
  table messages
  scoped estate
  relation editor: member via object device->edit on device_id
  permission view = editor @rls maps select
}
object draft {
  table drafts
  scoped estate
  relation author: member via author_id
  permission view = author @rls maps select
  permission edit = author @rls maps update
  require written update = not (@row(state, \"final\") and @claim(\"purpose\", \"lock\"))
}
object remark {
  table remarks
  scoped estate
  relation editor: member via object draft->edit on draft_id
  permission view = editor @rls maps select
}
";

static SCHEMA: Mutex<()> = Mutex::new(());

const ANN: &str = r#"{"sub":"ann","estate_id":"e1"}"#;
const ANN_LOCKING: &str = r#"{"sub":"ann","estate_id":"e1","purpose":"lock"}"#;
const ANN_REGISTERING: &str = r#"{"sub":"ann","estate_id":"e1","purpose":"register"}"#;

fn install(db: &mut Client) {
    let s = demesne_syntax::parse(&format!("definers schema \"{AUTH}\"\ntables schema \"{ROWS}\"\n{SPEC}")).expect("the spec parses");
    demesne_emit_sql::validate(&s).expect("the spec validates");
    let sql = demesne_emit_sql::Sql::new(&s);
    let (defs, rls) = (sql.emit_definers().expect("the definers compile"), sql.emit_rls().expect("the policies compile"));
    assert_eq!(rls.unsupported, [] as [String; 0]);
    db.batch_execute(&format!(
        "SELECT pg_advisory_lock(hashtext('{ROWS}')); DROP SCHEMA IF EXISTS {ROWS} CASCADE; DROP SCHEMA IF EXISTS {AUTH} CASCADE; CREATE SCHEMA {ROWS}; CREATE SCHEMA {AUTH};
         DO $$ BEGIN CREATE ROLE {CALLER} NOLOGIN; EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$;
         SET search_path = {ROWS};
         CREATE TABLE notes (id text PRIMARY KEY, estate_id text, author_id text, body text);
         CREATE TABLE replies (id text PRIMARY KEY, estate_id text, note_id text);
         CREATE TABLE devices (id text PRIMARY KEY, estate_id text, owner_id text, is_on boolean, session_id text);
         CREATE TABLE messages (id text PRIMARY KEY, estate_id text, device_id text);
         CREATE TABLE drafts (id text PRIMARY KEY, estate_id text, author_id text, state text);
         CREATE TABLE remarks (id text PRIMARY KEY, estate_id text, draft_id text);
         RESET search_path;"
    ))
    .expect("fresh schemas and tables");
    for stmt in [demesne_emit_sql::definers_sql(&defs), rls.enablement_sql(), rls.policy_sql(CALLER)] {
        db.batch_execute(&stmt).unwrap_or_else(|e| panic!("apply: {e}\n{stmt}"));
    }
    db.batch_execute(&format!(
        "GRANT USAGE ON SCHEMA {ROWS}, {AUTH} TO {CALLER}; GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA {ROWS} TO {CALLER}; SET search_path = {ROWS};
         INSERT INTO notes VALUES ('mine', 'e1', 'ann', 'a'), ('theirs', 'e1', 'bob', 'b');
         INSERT INTO replies VALUES ('r', 'e1', 'mine');
         INSERT INTO devices VALUES ('on', 'e1', 'ann', true, 's1'), ('off', 'e1', 'ann', false, 's1');
         INSERT INTO messages VALUES ('m', 'e1', 'on');
         INSERT INTO drafts VALUES ('done', 'e1', 'ann', 'final'), ('theirs', 'e1', 'bob', 'final');
         INSERT INTO remarks VALUES ('k', 'e1', 'done'), ('l', 'e1', 'theirs');
         RESET search_path;"
    ))
    .expect("grants and rows");
}

fn claims(tx: &mut Transaction<'_>, claims: &str) {
    tx.execute("SELECT set_config('request.jwt.claims', $1, true)", &[&claims]).expect("the claims");
}

fn as_caller<'a>(db: &'a mut Client, who: &str) -> Transaction<'a> {
    let mut tx = db.transaction().expect("a transaction");
    tx.batch_execute(&format!("SET LOCAL ROLE {CALLER}; SET LOCAL search_path = {ROWS}")).expect("the caller role");
    claims(&mut tx, who);
    tx
}

fn done(db: &mut Client, who: &str, statement: &str) -> Option<u64> {
    let mut tx = as_caller(db, who);
    let done = tx.execute(statement, &[]);
    tx.rollback().expect("rollback");
    match done {
        Ok(n) => Some(n),
        Err(e) if e.code() == Some(&SqlState::INSUFFICIENT_PRIVILEGE) => None,
        Err(e) => panic!("{who} {statement}: {e}"),
    }
}

fn connected() -> (MutexGuard<'static, ()>, Client) {
    let alone = SCHEMA.lock().unwrap_or_else(PoisonError::into_inner);
    let url =
        std::env::var("DEMESNE_PG_URL").ok().filter(|v| !v.is_empty()).expect("set $DEMESNE_PG_URL to run the written-row checks against a live Postgres");
    let mut db = Client::connect(&url, NoTls).expect("connect to $DEMESNE_PG_URL");
    install(&mut db);
    (alone, db)
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_require_of_the_written_row_leaves_the_lock_and_refuses_the_write() {
    let (_alone, mut db) = connected();
    for lock in ["UPDATE", "NO KEY UPDATE", "SHARE", "KEY SHARE"] {
        assert_eq!(done(&mut db, ANN_LOCKING, &format!("SELECT id FROM notes FOR {lock}")), Some(2), "FOR {lock} under the purpose");
    }
    let upsert = "INSERT INTO notes VALUES ('mine', 'e1', 'ann', 'new') ON CONFLICT (id) DO UPDATE SET body = excluded.body";
    for (what, statement) in [
        ("their own row", "UPDATE notes SET body = 'new' WHERE id = 'mine'"),
        ("a row left as it was", "UPDATE notes SET body = body WHERE id = 'mine'"),
        ("somebody else's row, made their own", "UPDATE notes SET author_id = 'ann' WHERE id = 'theirs'"),
        ("an upsert", upsert),
    ] {
        assert_eq!(done(&mut db, ANN_LOCKING, statement), None, "{what} under the purpose");
    }
    assert_eq!(done(&mut db, ANN, "UPDATE notes SET body = 'new'"), Some(1), "a request without the claim writes its own row alone");
    assert_eq!(done(&mut db, ANN, upsert), Some(1), "and upserts it");
    assert_eq!(done(&mut db, ANN_REGISTERING, "UPDATE notes SET body = 'new'"), Some(1), "and so does another purpose");
    assert_eq!(done(&mut db, ANN, "SELECT id FROM replies"), Some(1), "a borrow of the write says yes");
    assert_eq!(done(&mut db, ANN_LOCKING, "SELECT id FROM replies"), Some(0), "and no under the purpose");

    let mut tx = as_caller(&mut db, ANN_LOCKING);
    assert_eq!(tx.execute("SELECT id FROM notes WHERE id = 'mine' FOR UPDATE", &[]).expect("the lock"), 1);
    claims(&mut tx, ANN);
    assert_eq!(tx.execute("UPDATE notes SET body = 'new' WHERE id = 'mine'", &[]).expect("the write after the purpose is handed back"), 1);
    tx.rollback().expect("rollback");
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_require_of_the_written_row_may_read_what_the_write_leaves() {
    let (_alone, mut db) = connected();
    let cases = [
        ("a device that is on is switched off", ANN, "UPDATE devices SET is_on = false WHERE id = 'on'", Some(1)),
        ("a device that is on is moved to another session", ANN, "UPDATE devices SET session_id = 's2' WHERE id = 'on'", None),
        ("a device that is off is switched on", ANN, "UPDATE devices SET is_on = true WHERE id = 'off'", None),
        ("a device that is off is moved", ANN, "UPDATE devices SET session_id = 's2' WHERE id = 'off'", Some(1)),
        ("a device is registered", ANN_REGISTERING, "UPDATE devices SET session_id = 's2', is_on = true", Some(2)),
        ("a device is given away while registering", ANN_REGISTERING, "UPDATE devices SET owner_id = 'bob' WHERE id = 'on'", None),
        ("a borrow of the write says yes while the device is on", ANN, "SELECT id FROM messages", Some(1)),
    ];
    let negated = [
        ("a borrow says yes to the author alone, though the stored row is final", ANN_LOCKING, "SELECT id FROM remarks", Some(1)),
        ("a final draft is left final under the purpose", ANN_LOCKING, "UPDATE drafts SET state = 'final' WHERE id = 'done'", None),
        ("a final draft is left open under the purpose", ANN_LOCKING, "UPDATE drafts SET state = 'open' WHERE id = 'done'", Some(1)),
        ("a final draft is left final under none", ANN, "UPDATE drafts SET state = 'final' WHERE id = 'done'", Some(1)),
    ];
    for (what, who, statement, expected) in cases.into_iter().chain(negated) {
        assert_eq!(done(&mut db, who, statement), expected, "{what}");
    }
}
