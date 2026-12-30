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
object pass {
  table passes
  scoped estate
  permission view = @scoped @rls maps select
  permission add = @scoped @rls maps insert
  permission edit = @scoped @rls maps update
  require written update = not @claim("act", "stamp") + @kept(all except stamped, note)
}
object spot {
  table spots pk (rack_id, seq)
  scoped estate
  permission view = @scoped @rls maps select
  permission edit = @scoped @rls maps update
  require written update = @kept(all except note)
}
object route {
  table routes pk (rack_id, lane, variant)
  scoped estate
  permission view = @scoped @rls maps select
  permission edit = @scoped @rls maps update
  require written update = (not @claim("act", "stamp") + @kept(all except note)) and (not @claim("act", "edit") + @kept(pool))
}
object slot {
  table slots pk (rack_id, seq)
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
        "SELECT pg_advisory_lock(hashtext('demesne_kept_rows')); DROP SCHEMA IF EXISTS demesne_kept_rows CASCADE; DROP SCHEMA IF EXISTS demesne_kept_auth CASCADE;
         CREATE SCHEMA demesne_kept_rows; CREATE SCHEMA demesne_kept_auth;
         DO $$ BEGIN CREATE ROLE {CALLER} NOLOGIN; EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$;
         DO $$ BEGIN CREATE ROLE authenticated NOLOGIN; EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$;
         SET search_path = demesne_kept_rows;
         CREATE TYPE grade AS ENUM ('tin', 'gold');
         CREATE TABLE badges (id text PRIMARY KEY, estate_id text, pool text, grade grade, note text);
         INSERT INTO badges SELECT 'b' || n, 'e1', CASE WHEN n % 2 = 0 THEN 'north' END, 'tin', 'old' FROM generate_series(1, 200) n;
         CREATE TABLE slots (seq bigint, estate_id text, rack_id uuid, pool text, grade grade, note text, PRIMARY KEY (rack_id, seq));
         INSERT INTO slots SELECT n, 'e1', md5((n % 3)::text)::uuid, CASE WHEN n % 2 = 0 THEN 'north' END, 'tin', 'old' FROM generate_series(1, 200) n;
         CREATE TABLE passes (gone text, id text PRIMARY KEY, estate_id text, holder text, stamped timestamptz, note text, big jsonb, also_gone int);
         INSERT INTO passes SELECT 'g', 'p' || n, 'e1', CASE WHEN n % 2 = 0 THEN 'ann' END, NULL, 'old', jsonb_build_object('t', repeat(md5(n::text), 200)), n
           FROM generate_series(1, 200) n;
         ALTER TABLE passes DROP COLUMN gone; ALTER TABLE passes DROP COLUMN also_gone;
         CREATE TABLE routes (rack_id text NOT NULL, lane text, variant uuid, estate_id text, pool text, note text, UNIQUE NULLS NOT DISTINCT (rack_id, lane, variant));
         INSERT INTO routes SELECT 'r' || n, CASE WHEN n % 2 = 0 THEN 'fast' END, CASE WHEN n % 3 = 0 THEN md5(n::text)::uuid END, 'e1', 'north', 'old'
           FROM generate_series(1, 60) n;
         INSERT INTO routes VALUES ('r1', 'fast', NULL, 'e1', 'south', 'the lane beside the one of none');
         CREATE TABLE spots (seq bigint, estate_id text, rack_id uuid, pool text, note text, PRIMARY KEY (rack_id, seq));
         INSERT INTO spots SELECT n, 'e1', md5((n % 3)::text)::uuid, 'north', 'old' FROM generate_series(1, 20) n;"
    ))
    .expect("fresh schemas and tables");
    for stmt in [demesne_emit_sql::definers_sql(&defs), rls.enablement_sql(), rls.policy_sql(CALLER)] {
        db.batch_execute(&stmt).unwrap_or_else(|e| panic!("{e:?}\n{stmt}"));
    }
    db.batch_execute(&format!(
        "GRANT authenticated TO {CALLER}; GRANT USAGE ON SCHEMA demesne_kept_rows, demesne_kept_auth TO authenticated;
         GRANT SELECT, INSERT, UPDATE ON badges, slots, passes, spots, routes TO authenticated;"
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

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_key_of_several_columns_finds_the_stored_row_and_none_of_them_may_change() {
    let mut db = connect();
    install(&mut db);
    as_caller(&mut db, "edit");
    for (sql, want) in [
        ("UPDATE slots SET note = 'new'", Some(200)),
        ("UPDATE slots SET note = 'new', pool = pool, grade = grade, seq = seq, rack_id = rack_id", Some(200)),
        ("UPDATE slots SET grade = 'gold' WHERE seq = 7", None),
        ("UPDATE slots SET pool = 'south' WHERE seq = 1", None),
        ("UPDATE slots SET pool = NULL WHERE seq = 2", None),
        ("UPDATE slots SET seq = 900 WHERE seq = 1", None),
        ("UPDATE slots SET rack_id = md5('9')::uuid WHERE seq = 1", None),
        ("INSERT INTO slots VALUES (900, 'e1', md5('0')::uuid, 'north', 'gold', 'made')", Some(1)),
        ("INSERT INTO slots VALUES (3, 'e1', md5('0')::uuid, 'x', 'gold', 'x') ON CONFLICT (rack_id, seq) DO UPDATE SET note = excluded.note", Some(1)),
        ("INSERT INTO slots VALUES (3, 'e1', md5('0')::uuid, 'x', 'gold', 'x') ON CONFLICT (rack_id, seq) DO UPDATE SET pool = excluded.pool", None),
    ] {
        assert_eq!(write(&mut db, sql), want, "{sql}");
    }
    as_caller(&mut db, "promote");
    for (sql, want) in [("UPDATE slots SET grade = 'gold' WHERE seq = 3", Some(1)), ("UPDATE slots SET grade = 'gold', pool = 'south' WHERE seq = 4", None)] {
        assert_eq!(write(&mut db, sql), want, "{sql}");
    }
}

fn asked(db: &mut Client, writes: &[(&str, Option<u64>)]) {
    for (sql, want) in writes {
        assert_eq!(write(db, sql), *want, "{sql}");
    }
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_purpose_writes_the_columns_it_names_and_no_other_whatever_the_table_gains_or_its_triggers_set() {
    let mut owner = connect();
    install(&mut owner);
    let mut db = connect();
    as_caller(&mut db, "stamp");
    asked(
        &mut db,
        &[
            ("UPDATE passes SET stamped = now()", Some(200)),
            ("UPDATE passes SET stamped = NULL, note = 'new' WHERE id = 'p1'", Some(1)),
            ("UPDATE passes SET stamped = now(), holder = holder, big = big WHERE id = 'p1'", Some(1)),
            ("UPDATE passes SET stamped = now(), holder = 'bob' WHERE id = 'p1'", None),
            ("UPDATE passes SET holder = NULL WHERE id = 'p2'", None),
            ("UPDATE passes SET big = big || '{\"x\":1}' WHERE id = 'p2'", None),
            ("UPDATE passes SET holder = CASE id WHEN 'p7' THEN 'bob' ELSE holder END", None),
            ("UPDATE passes SET id = 'p900' WHERE id = 'p1'", None),
            ("INSERT INTO passes (id, estate_id, holder) VALUES ('p900', 'e1', 'bob')", Some(1)),
            ("INSERT INTO passes (id, estate_id) VALUES ('p2', 'e1') ON CONFLICT (id) DO UPDATE SET note = 'again'", Some(1)),
            ("INSERT INTO passes (id, estate_id, holder) VALUES ('p2', 'e1', 'bob') ON CONFLICT (id) DO UPDATE SET holder = excluded.holder", None),
        ],
    );
    owner.batch_execute("ALTER TABLE passes ADD COLUMN later text").expect("a column gained");
    asked(&mut db, &[("UPDATE passes SET note = 'x' WHERE id = 'p3'", Some(1)), ("UPDATE passes SET later = 'x' WHERE id = 'p3'", None)]);
    as_caller(&mut db, "other");
    asked(&mut db, &[("UPDATE passes SET later = 'y', holder = 'eve' WHERE id = 'p3'", Some(1))]);
    as_caller(&mut db, "stamp");
    owner
        .batch_execute(
            "CREATE FUNCTION sets_the_holder() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN NEW.holder := 'by a trigger'; RETURN NEW; END $$;
             CREATE TRIGGER sets BEFORE UPDATE ON passes FOR EACH ROW EXECUTE FUNCTION sets_the_holder();",
        )
        .expect("a trigger that sets another column");
    asked(&mut db, &[("UPDATE passes SET note = 'z' WHERE id = 'p4'", None)]);
    owner.batch_execute("DROP TRIGGER sets ON passes").expect("no trigger");
    asked(
        &mut db,
        &[
            ("UPDATE passes SET note = 'z' WHERE id = 'p4'", Some(1)),
            ("UPDATE spots SET note = 'new'", Some(20)),
            ("UPDATE spots SET pool = 'south' WHERE seq = 1", None),
            ("UPDATE spots SET seq = 900 WHERE seq = 1", None),
        ],
    );
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_generated_column_made_from_a_free_one_is_named_and_its_write_refused() {
    let mut owner = connect();
    install(&mut owner);
    let free = |columns: &[&str]| [("demesne_kept_rows.passes".to_string(), columns.iter().map(ToString::to_string).collect::<Vec<_>>())];
    let warned = |db: &mut Client, columns: &[&str]| demesne_postgres::generated_from_free_columns(db, &free(columns)).expect("the catalog is read");
    assert!(warned(&mut owner, &["stamped", "note"]).is_empty(), "no column is generated yet");
    owner
        .batch_execute(
            "ALTER TABLE passes ADD COLUMN label text GENERATED ALWAYS AS (id || ':' || coalesce(note, '-')) STORED;
             ALTER TABLE passes ADD COLUMN whose text GENERATED ALWAYS AS (coalesce(holder, '-')) STORED;",
        )
        .expect("two generated columns");
    let found = warned(&mut owner, &["stamped", "note"]);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(
        found[0].message.starts_with("demesne_kept_rows.passes.label is generated from note, which `@kept(all except stamped, note)` leaves free"),
        "{found:?}"
    );
    assert!(warned(&mut owner, &["stamped", "note", "label"]).is_empty(), "a generated column that is named is free too");
    let mut db = connect();
    as_caller(&mut db, "stamp");
    asked(&mut db, &[("UPDATE passes SET note = 'x' WHERE id = 'p5'", None), ("UPDATE passes SET stamped = now() WHERE id = 'p5'", Some(1))]);
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_stored_row_is_found_by_a_key_whose_column_is_empty_and_only_that_row() {
    let mut db = connect();
    install(&mut db);
    for act in ["edit", "stamp"] {
        as_caller(&mut db, act);
        asked(
            &mut db,
            &[
                ("UPDATE routes SET note = 'new'", Some(61)),
                ("UPDATE routes SET note = 'one' WHERE rack_id = 'r1' AND lane IS NULL AND variant IS NULL", Some(1)),
                ("UPDATE routes SET pool = 'south' WHERE rack_id = 'r1' AND lane IS NULL", None),
                ("UPDATE routes SET pool = 'north' WHERE rack_id = 'r1' AND lane = 'fast'", None),
                ("UPDATE routes SET pool = NULL WHERE rack_id = 'r5'", None),
                ("UPDATE routes SET lane = 'slow' WHERE rack_id = 'r5'", None),
                ("UPDATE routes SET lane = NULL WHERE rack_id = 'r2'", None),
                ("UPDATE routes SET variant = md5('x')::uuid WHERE rack_id = 'r1' AND lane IS NULL", None),
            ],
        );
    }
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_key_that_several_rows_may_share_is_named() {
    let mut owner = connect();
    install(&mut owner);
    let warned = |db: &mut Client, table: &str, columns: &[&str]| {
        let key = [(format!("demesne_kept_rows.{table}"), columns.iter().map(ToString::to_string).collect::<Vec<_>>())];
        demesne_postgres::keys_of_several_rows(db, &key).expect("the catalog is read").len()
    };
    assert_eq!(warned(&mut owner, "badges", &["id"]), 0);
    assert_eq!(warned(&mut owner, "badges", &["pool"]), 1, "no index");
    assert_eq!(warned(&mut owner, "slots", &["rack_id"]), 1, "half of a key");
    assert_eq!(warned(&mut owner, "slots", &["rack_id", "seq", "pool"]), 0, "a key and more");
    assert_eq!(warned(&mut owner, "routes", &["rack_id", "lane", "variant"]), 0, "an empty column counts as a value there");
    owner
        .batch_execute("CREATE UNIQUE INDEX ON badges (pool, note) INCLUDE (id); CREATE UNIQUE INDEX ON spots (note) WHERE pool = 'north' AND seq = 1")
        .expect_err("rows that share a pool and a note");
    owner
        .batch_execute(
            "UPDATE badges SET note = id; CREATE UNIQUE INDEX ON badges (pool, note) INCLUDE (grade); CREATE UNIQUE INDEX ON spots (note) WHERE seq = 1 AND pool = 'x'",
        )
        .expect("two indexes");
    assert_eq!(warned(&mut owner, "badges", &["pool", "note"]), 1, "rows of an empty pool may share it");
    assert_eq!(warned(&mut owner, "spots", &["note"]), 1, "an index over some rows says nothing of the others");
    owner.batch_execute("DELETE FROM badges WHERE pool IS NULL; ALTER TABLE badges ALTER pool SET NOT NULL, ALTER note SET NOT NULL").expect("no empty ones");
    assert_eq!(warned(&mut owner, "badges", &["pool", "note"]), 0, "what an index only includes is no part of its key");
}
