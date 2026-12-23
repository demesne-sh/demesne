use postgres::{Client, NoTls, Transaction};

const ROWS: &str = "demesne_stops_rows";
const AUTH: &str = "demesne_stops_auth";
const CALLER: &str = "demesne_stops_caller";

const RULES: &str = r#"topology { level estate }
subject member { anchor estate; reach self; identifies sub; roles none }
object shelf {
  table shelves
  scoped estate
  permission view = @scoped @rls maps select
  permission lending = @within(estate) and @row(state, "open") @rls predicate
  permission moving = (@claim("act", "move") + @claim("act", "sort")) and @within(estate) @rls predicate
  permission unnamed = @within(estate) and @claim("act", null) @rls predicate
}
object room {
  table rooms
  scoped estate
  relation shelf: shelf via object shelf->moving on shelf_id
  permission view = @scoped @rls maps select
  permission clearing = @within(estate) and shelf @rls predicate
}
object at_the_top {
  table at_the_top
  scoped estate
  relation shelf: shelf via object shelf->lending on shelf_id
  permission view = @scoped and shelf and @claim("act", "read") @rls maps select
}
object in_an_arm {
  table in_an_arm
  scoped estate
  relation shelf: shelf via object shelf->moving on shelf_id
  permission view = @scoped and ((@within(estate) and @row(state, "shown")) + shelf) @rls maps select
}
object by_a_borrow {
  table by_a_borrow
  scoped estate
  relation room: room via object room->clearing on room_id
  permission view = @scoped and ((@within(estate) and @row(state, "shown")) + room) @rls maps select
}
object under_a_not {
  table under_a_not
  scoped estate
  relation shelf: shelf via object shelf->moving on shelf_id
  permission view = @scoped and not (shelf and @claim("act", "sort")) @rls maps select
}
object without_a_claim {
  table without_a_claim
  scoped estate
  relation shelf: shelf via object shelf->unnamed on shelf_id
  permission view = @scoped and ((@within(estate) and @row(state, "shown")) + shelf) @rls maps select
}
"#;

const HIDDEN: i64 = 50;

fn connect() -> Client {
    let url = std::env::var("DEMESNE_PG_URL").expect("DEMESNE_PG_URL names a scratch database");
    Client::connect(&url, NoTls).expect("connect")
}

fn install(db: &mut Client) {
    let s = demesne_syntax::parse(&format!("definers schema \"{AUTH}\"\ntables schema \"{ROWS}\"\n{RULES}")).expect("the spec parses");
    demesne_emit_sql::validate(&s).expect("the spec validates");
    let sql = demesne_emit_sql::Sql::new(&s);
    let (defs, rls) = (sql.emit_definers().expect("the definers compile"), sql.emit_rls().expect("the policies compile"));
    let tables: Vec<String> = ["at_the_top", "in_an_arm", "by_a_borrow", "under_a_not", "without_a_claim"]
        .iter()
        .map(|t| {
            format!(
                "CREATE TABLE {t} (id text PRIMARY KEY, estate_id text, state text, shelf_id text, room_id text);
                 INSERT INTO {t} SELECT 'r' || n, 'e1', 'hidden', 's1', 'm1' FROM generate_series(1, {HIDDEN}) n;
                 INSERT INTO {t} VALUES ('elsewhere', 'e2', 'hidden', 's1', 'm1');"
            )
        })
        .collect();
    db.batch_execute(&format!(
        "DROP SCHEMA IF EXISTS {ROWS} CASCADE; DROP SCHEMA IF EXISTS {AUTH} CASCADE; CREATE SCHEMA {ROWS}; CREATE SCHEMA {AUTH};
         DO $$ BEGIN CREATE ROLE {CALLER} NOLOGIN; EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$;
         SET search_path = {ROWS};
         CREATE TABLE shelves (id text PRIMARY KEY, estate_id text, state text);
         CREATE TABLE rooms (id text PRIMARY KEY, estate_id text, shelf_id text);
         INSERT INTO shelves VALUES ('s1', 'e1', 'open');
         INSERT INTO rooms VALUES ('m1', 'e1', 's1');
         {}",
        tables.concat()
    ))
    .expect("fresh schemas and tables");
    for stmt in [demesne_emit_sql::definers_sql(&defs), rls.enablement_sql(), rls.policy_sql(CALLER)] {
        db.batch_execute(&stmt).unwrap_or_else(|e| panic!("apply: {e}\n{stmt}"));
    }
    db.batch_execute(&format!("GRANT USAGE ON SCHEMA {ROWS}, {AUTH} TO {CALLER}; GRANT SELECT ON ALL TABLES IN SCHEMA {ROWS} TO {CALLER};")).expect("grants");
}

fn read(db: &mut Client, act: Option<&str>, table: &str) -> (i64, i64) {
    let mut tx = db.transaction().expect("a transaction");
    let act = act.map_or_else(String::new, |act| format!(r#","act":"{act}""#));
    tx.batch_execute(&format!("SET LOCAL track_functions = 'all'; SET LOCAL ROLE {CALLER};")).expect("the caller");
    tx.execute("SELECT set_config('request.jwt.claims', $1, true)", &[&format!(r#"{{"sub":"ann","estate_id":"e1"{act}}}"#)]).expect("its claims");
    let before = calls(&mut tx);
    let rows: i64 = tx.query_one(&format!("SELECT count(*) FROM {ROWS}.{table}"), &[]).expect("the read").get(0);
    let made = calls(&mut tx) - before;
    tx.rollback().expect("rollback");
    (rows, made)
}

fn calls(tx: &mut Transaction<'_>) -> i64 {
    tx.query_one(
        "SELECT coalesce(sum(pg_stat_get_xact_function_calls(p.oid)), 0)::bigint FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
             WHERE n.nspname = $1 AND p.proname ~ '_can_'",
        &[&AUTH],
    )
    .expect("the count of calls")
    .get(0)
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_refused_row_costs_no_call_that_the_request_cannot_pass_and_the_rows_are_the_same() {
    let mut db = connect();
    install(&mut db);
    for (table, act, rows, calls) in [
        ("at_the_top", None, 0, 0),
        ("at_the_top", Some("sort"), 0, 0),
        ("at_the_top", Some("read"), HIDDEN, HIDDEN),
        ("in_an_arm", None, 0, 0),
        ("in_an_arm", Some("read"), 0, 0),
        ("in_an_arm", Some("move"), HIDDEN, HIDDEN),
        ("in_an_arm", Some("sort"), HIDDEN, HIDDEN),
        ("by_a_borrow", None, 0, 0),
        ("by_a_borrow", Some("read"), 0, 0),
        ("by_a_borrow", Some("move"), HIDDEN, 2 * HIDDEN),
        ("without_a_claim", None, HIDDEN, HIDDEN),
        ("without_a_claim", Some("read"), 0, HIDDEN),
    ] {
        assert_eq!(read(&mut db, act, table), (rows, calls), "{table} as {act:?}: rows and calls");
    }
    for (act, rows) in [(None, HIDDEN), (Some("move"), HIDDEN), (Some("sort"), 0)] {
        assert_eq!(read(&mut db, act, "under_a_not").0, rows, "under_a_not as {act:?}");
    }
}
