use postgres::{Client, NoTls};
use std::fmt::Write as _;

const CALLER: &str = "demesne_outline_caller";

const RULES: &str = r#"topology { level estate }
subject member { anchor estate; reach self; identifies sub; roles none }
object room {
  table rooms
  scoped estate
  permission view = @scoped and @claim("desk", "front") @rls maps select
  permission clearing = @claim("act", "clear") and @within(estate) and @row(state, "open") @rls predicate
}
object shelf {
  table shelves
  scoped estate
  relation keeper: member via keeper_id
  relation room: room via object room->clearing on room_id
  permission view = @scoped and (keeper + (@claim("act", "plain") and @row(state, "open")) + room + (@claim("act", "sort") and @claim("desk", "front") and @row(state, "open")) + (@claim("act", "move") and @claim("desk", "back")) + (@claim("act", "move") and @row(claims, "all")) + (@claim("act", "tidy") and @claim("desk", null))) @rls maps select
  permission add = @scoped and ((keeper and @claim("act", "plain")) + (@claim("act", "sort") and @claim("desk", "front") and @row(state, "open")) + (@claim("act", "move") and @claim("desk", "back")) + (@claim("act", "move") and @row(claims, "all")) + (@claim("act", "tidy") and @claim("desk", null))) @rls maps insert
  permission edit = @scoped and ((keeper and @claim("act", "plain")) + (@claim("act", "sort") and @claim("desk", "front") and @row(state, "open")) + (@claim("act", "move") and @claim("desk", "back")) + (@claim("act", "move") and @row(claims, "all")) + (@claim("act", "tidy") and @claim("desk", null))) @rls maps update
  permission drop = @scoped and ((keeper and @claim("act", "plain")) + (@claim("act", "sort") and @claim("desk", "front") and @row(state, "open")) + (@claim("act", "move") and @claim("desk", "back")) + (@claim("act", "move") and @row(claims, "all")) + (@claim("act", "tidy") and @claim("desk", null))) @rls maps delete
}
"#;

fn connect() -> Client {
    let url = std::env::var("DEMESNE_PG_URL").expect("DEMESNE_PG_URL names a scratch database");
    Client::connect(&url, NoTls).expect("connect")
}

fn schemas(side: &str) -> (String, String) {
    (format!("demesne_outline_{side}_rows"), format!("demesne_outline_{side}_auth"))
}

const SHELVES: &str = "CREATE TABLE shelves (id text PRIMARY KEY, estate_id text, keeper_id text, room_id text, state text, claims text);";
const SHELVES_IN_PARTS: &str =
    "CREATE TABLE shelves (id text, estate_id text, keeper_id text, room_id text, state text, claims text) PARTITION BY LIST (estate_id);
     CREATE TABLE shelves_e1 (state text, gone int, claims text, id text, room_id text, estate_id text, keeper_id text);
     ALTER TABLE shelves_e1 DROP COLUMN gone; ALTER TABLE shelves ATTACH PARTITION shelves_e1 FOR VALUES IN ('e1');
     CREATE TABLE shelves_rest PARTITION OF shelves DEFAULT;";

fn install(db: &mut Client, side: &str, line: &str, shelves: &str) -> String {
    let (rows, auth) = schemas(side);
    let s = demesne_syntax::parse(&format!("definers schema \"{auth}\"\ntables schema \"{rows}\"\n{line}{RULES}")).expect("the spec parses");
    demesne_emit_sql::validate(&s).expect("the spec validates");
    let sql = demesne_emit_sql::Sql::new(&s);
    let (defs, rls) = (sql.emit_definers().expect("the functions compile"), sql.emit_rls().expect("the policies compile"));
    db.batch_execute(&format!(
        "DROP SCHEMA IF EXISTS {rows} CASCADE; DROP SCHEMA IF EXISTS {auth} CASCADE; CREATE SCHEMA {rows}; CREATE SCHEMA {auth};
         DO $$ BEGIN CREATE ROLE {CALLER} NOLOGIN; EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$;
         SET search_path = {rows};
         CREATE TABLE rooms (id text PRIMARY KEY, estate_id text, state text);
         {shelves}
         INSERT INTO rooms VALUES ('r1', 'e1', 'open'), ('r2', 'e1', 'shut'), ('r3', 'e2', 'open');
         INSERT INTO shelves SELECT concat_ws('/', e, k, r, s, c), e, k, r, s, c
           FROM unnest(ARRAY['e1', 'e2', NULL]) e, unnest(ARRAY['ann', NULL]) k, unnest(ARRAY['r1', 'r2', 'r3', NULL]) r,
                unnest(ARRAY['open', 'shut', NULL]) s, unnest(ARRAY['all', NULL]) c
           ON CONFLICT DO NOTHING;"
    ))
    .expect("fresh schemas and tables");
    for stmt in [demesne_emit_sql::definers_sql(&defs), rls.enablement_sql(), rls.policy_sql(CALLER)] {
        db.batch_execute(&stmt).unwrap_or_else(|e| panic!("apply: {e}\n{stmt}"));
    }
    db.batch_execute(&format!("GRANT USAGE ON SCHEMA {rows}, {auth} TO {CALLER}; GRANT ALL ON ALL TABLES IN SCHEMA {rows} TO {CALLER};")).expect("grants");
    rls.policy_sql(CALLER)
}

fn asked(db: &mut Client, side: &str, claims: &str) -> String {
    let (rows, _) = schemas(side);
    let mut out = String::new();
    for statement in [
        "SELECT id FROM {rows}.shelves ORDER BY id",
        "UPDATE {rows}.shelves SET room_id = room_id RETURNING id",
        "DELETE FROM {rows}.shelves RETURNING id",
        "INSERT INTO {rows}.shelves VALUES ('n1', 'e1', 'ann', 'r1', 'open', NULL)",
        "INSERT INTO {rows}.shelves VALUES ('n2', 'e1', NULL, 'r1', 'shut', 'all')",
        "INSERT INTO {rows}.shelves VALUES ('n3', 'e2', 'ann', 'r1', 'open', 'all')",
        "UPDATE {rows}.shelves SET state = 'shut'",
        "UPDATE {rows}.shelves SET estate_id = 'e2'",
    ] {
        let mut tx = db.transaction().expect("a transaction");
        tx.batch_execute(&format!("SET LOCAL ROLE {CALLER};")).expect("the caller");
        tx.execute("SELECT set_config('request.jwt.claims', $1, true)", &[&claims]).expect("its claims");
        let mut ids: Vec<String> = Vec::new();
        let answer = if statement.contains(" id") && !statement.starts_with("INSERT") {
            tx.query(&statement.replace("{rows}", &rows), &[]).map(|rows| {
                ids.extend(rows.iter().map(|r| r.get::<_, String>(0)));
                rows.len() as u64
            })
        } else {
            tx.execute(&statement.replace("{rows}", &rows), &[])
        };
        ids.sort();
        let answer = answer.map_err(|e| e.code().map_or_else(|| e.to_string(), |c| c.code().to_owned()));
        writeln!(out, "{statement}: {answer:?} {ids:?}").expect("a string takes it");
        tx.rollback().expect("rollback");
    }
    out
}

fn the_same_rows(kind: &str, shelves: &str) {
    let mut db = connect();
    let (whole_side, apart_side) = (format!("{kind}_whole"), format!("{kind}_apart"));
    let whole = install(&mut db, &whole_side, "", shelves);
    let apart = install(&mut db, &apart_side, "outline claim act except \"plain\"\n", shelves);
    assert!(!whole.contains("_apart_1(") && apart.matches("_apart_1(").count() >= 4, "{apart}");
    let (mut callers, mut admitted) = (0, 0);
    for act in [
        "",
        r#","act":"plain""#,
        r#","act":"sort""#,
        r#","act":"move""#,
        r#","act":"tidy""#,
        r#","act":"clear""#,
        r#","act":"""#,
        r#","act":null"#,
        r#","act":"else""#,
    ] {
        for desk in ["", r#","desk":"front""#, r#","desk":"back""#, r#","desk":null"#] {
            for who in [r#""sub":"ann","estate_id":"e1""#, r#""sub":"bob","estate_id":"e1""#, r#""sub":"ann""#, r#""estate_id":"e2""#] {
                let claims = format!("{{{who}{act}{desk}}}");
                let (before, after) = (asked(&mut db, &whole_side, &claims), asked(&mut db, &apart_side, &claims));
                assert_eq!(before, after, "{claims}");
                callers += 1;
                admitted += i32::from(before.contains("Ok(1)"));
            }
        }
    }
    assert!(callers == 144 && admitted > 20, "{admitted} of {callers} callers were let in somewhere");
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn every_caller_reads_and_writes_the_same_rows_with_the_ways_in_kept_apart() {
    the_same_rows("table", SHELVES);
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_table_in_parts_answers_the_same_where_a_part_orders_its_columns_otherwise() {
    the_same_rows("parts", SHELVES_IN_PARTS);
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_function_called_by_hand_says_no_to_a_caller_without_one_of_its_values() {
    let mut db = connect();
    install(&mut db, "hand", "outline claim act except \"plain\"\n", SHELVES);
    let (rows, auth) = schemas("hand");
    let mut say = |claims: &str| -> Option<bool> {
        let mut tx = db.transaction().expect("a transaction");
        tx.batch_execute(&format!("SET LOCAL ROLE {CALLER};")).expect("the caller");
        tx.execute("SELECT set_config('request.jwt.claims', $1, true)", &[&claims]).expect("its claims");
        let row = format!("ROW('x', 'e1', NULL, 'r1', 'open', 'all')::{rows}.shelves");
        let said = tx.query_one(&format!("SELECT {auth}.shelves_select_apart_1({row})"), &[]).expect("the call").get(0);
        tx.rollback().expect("rollback");
        said
    };
    for claims in ["", "{}", r#"{"act":null}"#, r#"{"act":""}"#, r#"{"act":"plain"}"#, r#"{"act":"else","desk":"front"}"#, r#"{"desk":"front"}"#] {
        assert_ne!(say(claims), Some(true), "{claims}");
    }
    for claims in [r#"{"act":"sort","desk":"front"}"#, r#"{"act":"move"}"#, r#"{"act":"tidy"}"#] {
        assert_eq!(say(claims), Some(true), "{claims}");
    }
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_row_of_another_table_raises_and_is_never_answered() {
    let mut db = connect();
    install(&mut db, "twin", "outline claim act except \"plain\"\n", SHELVES);
    let (rows, auth) = schemas("twin");
    let values = "'x', 'e1', 'ann', 'r1', 'open', 'all'";
    db.batch_execute(&format!("CREATE TABLE {rows}.twin (LIKE {rows}.shelves); SELECT set_config('request.jwt.claims', '{{\"act\":\"tidy\"}}', false)"))
        .expect("a table of the same columns");
    let own = format!("ROW({values})::{rows}.shelves");
    for (what, row) in [("another table's", format!("ROW({values})::{rows}.twin")), ("no table's", format!("ROW({values})"))] {
        for after in ["before a row of its own", "after one"] {
            let said = db.query_one(&format!("SELECT {auth}.shelves_select_apart_1({row})"), &[]).expect_err(what);
            assert_eq!(said.code().map(postgres::error::SqlState::code), Some("42846"), "{what}, {after}: {said:?}");
            let of_its_own: Option<bool> = db.query_one(&format!("SELECT {auth}.shelves_select_apart_1({own})"), &[]).expect("its own row").get(0);
            assert_eq!(of_its_own, Some(true));
        }
    }
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_table_whose_ways_in_are_kept_apart_can_be_dropped_and_nothing_else_goes_with_it() {
    let mut db = connect();
    for (side, shelves) in [("drop", SHELVES), ("drop_parts", SHELVES_IN_PARTS)] {
        install(&mut db, side, "outline claim act except \"plain\"\n", shelves);
        let (rows, auth) = schemas(side);
        let standing = format!(
            "SELECT (SELECT count(*) FROM pg_proc WHERE pronamespace = '{auth}'::regnamespace), (SELECT count(*) FROM pg_policies WHERE schemaname = '{rows}' AND tablename <> 'shelves')"
        );
        let count = |db: &mut Client| -> (i64, i64) {
            let row = db.query_one(&standing, &[]).expect("what stands");
            (row.get(0), row.get(1))
        };
        let before = count(&mut db);
        db.batch_execute(&format!("ALTER TABLE {rows}.shelves ADD COLUMN note text; DROP TABLE {rows}.shelves")).expect("the table is dropped without CASCADE");
        assert!(count(&mut db) == before && before.0 > 0 && before.1 > 0, "{before:?}");
    }
}
