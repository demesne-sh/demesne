use postgres::{Client, NoTls};
use std::time::Duration;

const CALLER: &str = "demesne_kept_caller";

const SPEC: &str = r#"definers schema "demesne_kept_auth"
tables schema "demesne_kept_rows"
topology { level estate }
subject member { anchor estate; reach self; identifies sub; roles none }
object badge {
  table badges
  scoped estate
  permission view = @scoped @rls maps select
  permission add = @scoped @rls maps insert
  permission edit = @scoped @rls maps update
  require written update = @kept(pool, grade) + (@claim("act", "promote") and @kept(pool) and @row(grade, "gold"))
}
"#;

fn connect() -> Client {
    let url = std::env::var("DEMESNE_PG_URL").expect("DEMESNE_PG_URL names a scratch database");
    Client::connect(&url, NoTls).expect("connect")
}

fn install(db: &mut Client) {
    let s = demesne_syntax::parse(SPEC).expect("the spec parses");
    demesne_emit_sql::validate(&s).expect("the spec validates");
    let sql = demesne_emit_sql::Sql::new(&s);
    let (defs, rls) = (sql.emit_definers().expect("the functions compile"), sql.emit_rls().expect("the policies compile"));
    db.batch_execute(&format!(
        "DROP SCHEMA IF EXISTS demesne_kept_rows CASCADE; DROP SCHEMA IF EXISTS demesne_kept_auth CASCADE;
         CREATE SCHEMA demesne_kept_rows; CREATE SCHEMA demesne_kept_auth;
         DO $$ BEGIN CREATE ROLE {CALLER} NOLOGIN; EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$;
         DO $$ BEGIN CREATE ROLE authenticated NOLOGIN; EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$;
         SET search_path = demesne_kept_rows;
         CREATE TYPE grade AS ENUM ('tin', 'gold');
         CREATE TABLE badges (id text PRIMARY KEY, estate_id text, pool text, grade grade, note text);
         INSERT INTO badges SELECT 'b' || n, 'e1', CASE WHEN n % 2 = 0 THEN 'north' END, 'tin', 'old' FROM generate_series(1, 200) n;"
    ))
    .expect("fresh schemas and tables");
    for stmt in [demesne_emit_sql::definers_sql(&defs), rls.enablement_sql(), rls.policy_sql(CALLER)] {
        db.batch_execute(&stmt).unwrap_or_else(|e| panic!("{e:?}\n{stmt}"));
    }
    db.batch_execute(&format!(
        "GRANT authenticated TO {CALLER}; GRANT USAGE ON SCHEMA demesne_kept_rows, demesne_kept_auth TO authenticated;
         GRANT SELECT, INSERT, UPDATE ON badges TO authenticated;"
    ))
    .expect("the caller's grants");
}

fn as_caller(db: &mut Client, act: &str) {
    db.batch_execute(&format!(
        "SET search_path = demesne_kept_rows; SET ROLE {CALLER};
         SELECT set_config('request.jwt.claims', '{{\"sub\":\"ann\",\"estate_id\":\"e1\",\"act\":\"{act}\"}}', false);"
    ))
    .expect("the caller stands");
}

/// The rows written, or `None` where the rule refused the statement.
fn write(db: &mut Client, sql: &str) -> Option<u64> {
    match db.execute(sql, &[]) {
        Ok(rows) => Some(rows),
        Err(e) => {
            let refused = e.as_db_error().is_some_and(|e| e.message().contains("row-level security"));
            assert!(refused, "{sql}: {e:?}");
            None
        }
    }
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_kept_column_stays_as_the_stored_row_has_it_also_where_the_write_waited_for_another() {
    let mut owner = connect();
    install(&mut owner);
    let mut db = connect();
    as_caller(&mut db, "edit");

    for (sql, want) in [
        ("UPDATE badges SET note = 'new'", Some(200)),
        ("UPDATE badges SET note = 'new', pool = pool, grade = grade", Some(200)),
        ("UPDATE badges SET grade = CASE id WHEN 'b7' THEN 'gold' ELSE grade::text END::grade", None),
        ("UPDATE badges SET pool = 'south' WHERE id = 'b1'", None),
        ("UPDATE badges SET pool = NULL WHERE id = 'b2'", None),
        ("UPDATE badges SET id = 'b900' WHERE id = 'b1'", None),
        ("INSERT INTO badges VALUES ('b900', 'e1', 'north', 'gold', 'made')", Some(1)),
        ("INSERT INTO badges VALUES ('b2', 'e1', 'north', 'tin', 'x') ON CONFLICT (id) DO UPDATE SET note = excluded.note", Some(1)),
        ("INSERT INTO badges VALUES ('b2', 'e1', 'south', 'tin', 'x') ON CONFLICT (id) DO UPDATE SET pool = excluded.pool", None),
    ] {
        assert_eq!(write(&mut db, sql), want, "{sql}");
    }

    as_caller(&mut db, "promote");
    for (sql, want) in
        [("UPDATE badges SET grade = 'gold' WHERE id = 'b3'", Some(1)), ("UPDATE badges SET grade = 'gold', pool = 'south' WHERE id = 'b4'", None)]
    {
        assert_eq!(write(&mut db, sql), want, "{sql}");
    }

    let mut watch = connect();
    for (ours, want, grade) in
        [("UPDATE badges SET note = 'ours' WHERE id = 'b5'", Some(1), "gold"), ("UPDATE badges SET note = 'ours', grade = 'tin' WHERE id = 'b5'", None, "gold")]
    {
        owner.batch_execute("UPDATE badges SET grade = 'tin' WHERE id = 'b5'").expect("the row as it was");
        owner.batch_execute("BEGIN; UPDATE badges SET grade = 'gold' WHERE id = 'b5'").expect("theirs");
        let waiting = std::thread::spawn(move || {
            let mut other = connect();
            as_caller(&mut other, "edit");
            write(&mut other, ours)
        });
        while !waiting.is_finished()
            && watch
                .query_one("SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock' AND query = $1", &[&ours])
                .expect("the activity")
                .get::<_, i64>(0)
                == 0
        {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(!waiting.is_finished(), "ours waits for theirs: {ours}: {:?}", waiting.join());
        owner.batch_execute("COMMIT").expect("theirs is written");
        assert_eq!(waiting.join().expect("ours ends"), want, "{ours}");
        let left: String = owner.query_one("SELECT grade::text FROM badges WHERE id = 'b5'", &[]).expect("the row").get(0);
        assert_eq!(left, grade, "theirs stands: {ours}");
    }
}
