use postgres::{Client, NoTls};

const ROWS: &str = "demesne_lent_rows";
const AUTH: &str = "demesne_lent_auth";
const CALLER: &str = "demesne_lent_caller";

const SPEC: &str = r#"topology { level platform virtual level estate parent platform level space parent estate }
subject root { anchor platform; reach descendants; identifies sub via membership ops_users(user_ref, is_ops) active state = "ON"; roles none }
subject member { anchor space; reach self; identifies sub; roles none }
closure paths(anc, des) base spaces(id, parent_id)
object space {
  table spaces
  level space
  scoped estate > space
  marker made_by from claim job_id confines insert, update, delete through closure paths
  permission view = @scoped @rls maps select
}
object event {
  table events
  scoped estate > space
  permission view = @scoped @rls maps select
  permission record = @scoped @rls maps insert
  permission edit = @scoped @rls maps update
  permission remove = @scoped @rls maps delete
  permission closing = @scoped and @row(kind, "closed") and @claim("act", "close") @rls predicate
  lend markers for insert to closing
  require record = @row(state, "whole")
}
object note {
  table notes
  scoped estate > space
  permission view = @scoped @rls maps select
  permission add = @scoped @rls maps insert
}
"#;

fn connect() -> Client {
    let url =
        std::env::var("DEMESNE_PG_URL").ok().filter(|v| !v.is_empty()).expect("set $DEMESNE_PG_URL to run the lent marker checks against a live Postgres");
    let mut db = Client::connect(&url, NoTls).expect("connect to $DEMESNE_PG_URL");
    let s = demesne_syntax::parse(&format!("definers schema \"{AUTH}\"\ntables schema \"{ROWS}\"\n{SPEC}")).expect("the spec parses");
    demesne_emit_sql::validate(&s).expect("the spec validates");
    let sql = demesne_emit_sql::Sql::new(&s);
    let (defs, rls) = (sql.emit_definers().expect("the definers compile"), sql.emit_rls().expect("the policies compile"));
    db.batch_execute(&format!(
        "DROP SCHEMA IF EXISTS {ROWS} CASCADE; DROP SCHEMA IF EXISTS {AUTH} CASCADE; CREATE SCHEMA {ROWS}; CREATE SCHEMA {AUTH};
         DO $$ BEGIN CREATE ROLE {CALLER} NOLOGIN; EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$;
         CREATE TABLE {ROWS}.spaces (id text PRIMARY KEY, estate_id text, parent_id text, made_by bigint);
         CREATE TABLE {ROWS}.ops_users (user_ref text, is_ops boolean, state text);
         CREATE TABLE {ROWS}.paths (anc text, des text);
         CREATE TABLE {ROWS}.events (id text PRIMARY KEY, estate_id text, space_id text, kind text, state text);
         CREATE TABLE {ROWS}.notes (id text PRIMARY KEY, estate_id text, space_id text);"
    ))
    .expect("fresh schemas and tables");
    for stmt in [demesne_emit_sql::definers_sql(&defs), rls.enablement_sql(), rls.policy_sql(CALLER)] {
        db.batch_execute(&stmt).unwrap_or_else(|e| panic!("apply: {e:?}\n{stmt}"));
    }
    db.batch_execute(&format!(
        "GRANT USAGE ON SCHEMA {ROWS}, {AUTH} TO {CALLER};
         GRANT SELECT, INSERT, UPDATE, DELETE ON {ROWS}.events, {ROWS}.notes TO {CALLER};
         GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA {AUTH} TO {CALLER};
         INSERT INTO {ROWS}.spaces VALUES ('plain', 'e1', NULL, NULL), ('job', 'e1', NULL, 101);
         INSERT INTO {ROWS}.ops_users VALUES ('op', true, 'ON');
         INSERT INTO {ROWS}.paths VALUES ('plain', 'plain'), ('job', 'job');
         INSERT INTO {ROWS}.events VALUES ('kept_plain', 'e1', 'plain', 'closed', 'whole'), ('kept_job', 'e1', 'job', 'closed', 'whole');"
    ))
    .expect("grants and rows");
    db
}

fn affected(db: &mut Client, space: &str, extra: &str, statement: &str) -> u64 {
    affected_as(db, &format!(r#"{{"sub":"ann","estate_id":"e1","space_id":"{space}"{extra}}}"#), statement)
}

fn affected_as(db: &mut Client, claims: &str, statement: &str) -> u64 {
    let mut tx = db.transaction().expect("a transaction");
    tx.batch_execute(&format!("SET LOCAL ROLE {CALLER}")).expect("the caller role");
    tx.execute("SELECT set_config('request.jwt.claims', $1, true)", &[&claims]).expect("the claims");
    let done = tx.execute(statement, &[]);
    let rows = match done {
        Ok(n) => n,
        Err(e) if e.code().is_some_and(|c| c.code() == "42501") => 0,
        Err(e) => panic!("{statement}: {e:?}"),
    };
    tx.rollback().expect("rollback");
    rows
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_lent_marker_passes_the_named_permission_alone_for_the_lent_operation_alone() {
    let mut db = connect();
    let event =
        |estate: &str, space: &str, kind: &str, state: &str| format!("INSERT INTO {ROWS}.events VALUES ('new', '{estate}', '{space}', '{kind}', '{state}')");
    let (nobody, job, closing) = ("", r#","job_id":"101""#, r#","act":"close""#);
    let cases = [
        ("an unmarked space takes a write", "plain", nobody, event("e1", "plain", "opened", "whole"), 1),
        ("a marked space refuses it", "job", nobody, event("e1", "job", "opened", "whole"), 0),
        ("the marker's own job writes", "job", job, event("e1", "job", "opened", "whole"), 1),
        ("the lent permission writes", "job", closing, event("e1", "job", "closed", "whole"), 1),
        ("another kind of row is not the lent permission's", "job", closing, event("e1", "job", "opened", "whole"), 0),
        ("the lent row without the act", "job", nobody, event("e1", "job", "closed", "whole"), 0),
        ("the object's require still stands", "job", closing, event("e1", "job", "closed", "part"), 0),
        ("another estate's row", "job", closing, event("e2", "job", "closed", "whole"), 0),
        ("another space's row", "plain", closing, event("e1", "job", "closed", "whole"), 0),
        ("an update is not lent", "job", closing, format!("UPDATE {ROWS}.events SET state = 'whole' WHERE id = 'kept_job'"), 0),
        ("a delete is not lent", "job", closing, format!("DELETE FROM {ROWS}.events WHERE id = 'kept_job'"), 0),
        ("an unmarked space still updates", "plain", nobody, format!("UPDATE {ROWS}.events SET state = 'whole' WHERE id = 'kept_plain'"), 1),
        ("another object lends nothing", "job", closing, format!("INSERT INTO {ROWS}.notes VALUES ('new', 'e1', 'job')"), 0),
        ("another object's job writes", "job", job, format!("INSERT INTO {ROWS}.notes VALUES ('new', 'e1', 'job')"), 1),
    ];
    for (what, space, extra, statement, want) in cases {
        assert_eq!(affected(&mut db, space, extra, &statement), want, "{what}: {statement}");
    }

    let from_the_top = [
        ("a subject from the top writes to an unmarked space", nobody, event("e1", "plain", "opened", "whole"), 1),
        ("and not to a marked one", nobody, event("e1", "job", "opened", "whole"), 0),
        ("nor by the act alone", closing, event("e1", "job", "opened", "whole"), 0),
        ("nor by the kind of row alone", nobody, event("e1", "job", "closed", "whole"), 0),
        ("only by all the lent permission asks", closing, event("e1", "job", "closed", "whole"), 1),
    ];
    for (what, extra, statement, want) in from_the_top {
        assert_eq!(affected_as(&mut db, &format!(r#"{{"sub":"op"{extra}}}"#), &statement), want, "{what}: {statement}");
    }
}
