use postgres::{Client, NoTls};
use std::fmt::Write as _;

const APART: &str = "outline claim act except \"plain\"\n";
const WHOLE: &str = "outline whole claim act except \"plain\"\n";
const CALLER: &str = "demesne_outline_caller";

const RULES: &str = r#"topology { level estate }
subject member { anchor estate; reach self; identifies sub; roles none }
subject signer { anchor estate; reach self; identifies signed_by; roles none; transient }
exclusion barred { table bars scoped estate covers what what_id principal who who_id access read stops person member kind "member" named }
exclusion unsigned { table bars scoped estate covers what what_id principal who who_id access read stops person signer kind "member" named }
object room {
  table rooms
  scoped estate
  permission view = @scoped and @claim("desk", "front") @rls maps select
  permission clearing = @within(estate) and ((@claim("act", "clear") and @row(state, "open")) + (@claim("act", "clear") and @claim("desk", "front")) + (@claim("act", "plain") and @claim("desk", "back") and @row(state, null)) + (@claim("act", "sort") and @claim("desk", "back") and @row(state, "shut")) + (@claim("act", "else") and @claim("desk", null) and not @row(state, null)) + (@claim("act", "tidy") and @claim("desk", "front")) + some r in marks clear of cleared (@claim("desk", "back") and @element prefix "a")) @rls predicate
}
object shelf {
  table shelves
  scoped estate
  relation keeper: member via keeper_id
  relation room: room via object room->clearing on room_id
  excluded by barred covers "shelf" id
  excluded by unsigned covers "shelf" id
  permission view = @scoped and (keeper + (@claim("act", "plain") and @row(state, "open")) + room + (@claim("act", "sort") and @claim("desk", "front") and @row(state, "open")) + (@claim("act", "move") and @claim("desk", "back")) + (@claim("act", "move") and @row(claims, "all")) + (@claim("act", "tidy") and @claim("desk", null)) + (@claim("act", "tidy") and @claim("desk", "back") and @row(claims, null))) @rls maps select
  permission add = @scoped and ((keeper and @claim("act", "plain")) + (@claim("act", "sort") and @claim("desk", "front") and @row(state, "open")) + (@claim("act", "move") and @claim("desk", "back")) + (@claim("act", "move") and @row(claims, "all")) + (@claim("act", "tidy") and @claim("desk", null)) + (@claim("act", "tidy") and @claim("desk", "back") and @row(claims, null))) @rls maps insert
  permission edit = @scoped and ((keeper and @claim("act", "plain")) + (@claim("act", "sort") and @claim("desk", "front") and @row(state, "open")) + (@claim("act", "move") and @claim("desk", "back")) + (@claim("act", "move") and @row(claims, "all")) + (@claim("act", "tidy") and @claim("desk", null)) + (@claim("act", "tidy") and @claim("desk", "back") and @row(claims, null))) @rls maps update
  permission drop = @scoped and ((keeper and @claim("act", "plain")) + (@claim("act", "sort") and @claim("desk", "front") and @row(state, "open")) + (@claim("act", "move") and @claim("desk", "back")) + (@claim("act", "move") and @row(claims, "all")) + (@claim("act", "tidy") and @claim("desk", null)) + (@claim("act", "tidy") and @claim("desk", "back") and @row(claims, null))) and not (room + (@claim("act", "move") and @claim("desk", "back") and @row(state, "shut"))) @rls maps delete
  require view = (not @excluded(barred, read) and not @excluded(unsigned, read)) + (@claim("act", "sort") and @claim("desk", "front") and @row(state, "open") and @unexcluded(barred, "a desk at work") and @unexcluded(unsigned, "a desk at work")) + (@claim("act", "move") and @claim("desk", "back") and @unexcluded(barred, "a desk at work") and @unexcluded(unsigned, "a desk at work")) + (@claim("act", "tidy") and @claim("desk", null) and @unexcluded(barred, "a desk at work") and @unexcluded(unsigned, "a desk at work")) + (@claim("act", "clear") and @claim("desk", "front") and @unexcluded(barred, "a desk at work") and @unexcluded(unsigned, "a desk at work")) + (@claim("act", "else") and @claim("desk", "front") and @unexcluded(barred, "a desk at work") and @unexcluded(unsigned, "a desk at work"))
  require edit = (not @excluded(barred, read) and not @excluded(unsigned, read)) + (@claim("act", "sort") and @claim("desk", "front") and @row(state, "open") and @unexcluded(barred, "a desk at work") and @unexcluded(unsigned, "a desk at work")) + (@claim("act", "move") and @claim("desk", "back") and @unexcluded(barred, "a desk at work") and @unexcluded(unsigned, "a desk at work")) + (@claim("act", "tidy") and @claim("desk", null) and @unexcluded(barred, "a desk at work") and @unexcluded(unsigned, "a desk at work")) + (@claim("act", "clear") and @claim("desk", "front") and @unexcluded(barred, "a desk at work") and @unexcluded(unsigned, "a desk at work")) + (@claim("act", "else") and @claim("desk", "front") and @unexcluded(barred, "a desk at work") and @unexcluded(unsigned, "a desk at work"))
  require drop = (not @excluded(barred, read) and not @excluded(unsigned, read)) + (@claim("act", "sort") and @claim("desk", "front") and @row(state, "open") and @unexcluded(barred, "a desk at work") and @unexcluded(unsigned, "a desk at work")) + (@claim("act", "move") and @claim("desk", "back") and @unexcluded(barred, "a desk at work") and @unexcluded(unsigned, "a desk at work")) + (@claim("act", "tidy") and @claim("desk", null) and @unexcluded(barred, "a desk at work") and @unexcluded(unsigned, "a desk at work")) + (@claim("act", "clear") and @claim("desk", "front") and @unexcluded(barred, "a desk at work") and @unexcluded(unsigned, "a desk at work")) + (@claim("act", "else") and @claim("desk", "front") and @unexcluded(barred, "a desk at work") and @unexcluded(unsigned, "a desk at work"))
}
object tag {
  table tags
  scoped estate
  relation on_shelf: shelf via object shelf->edit on shelf_id
  permission view = @scoped and on_shelf @rls maps select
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
    install_rules(db, side, line, shelves, RULES)
}

fn install_rules(db: &mut Client, side: &str, line: &str, shelves: &str, rules: &str) -> String {
    let (rows, auth) = schemas(side);
    let s = demesne_syntax::parse(&format!("definers schema \"{auth}\"\ntables schema \"{rows}\"\n{line}{rules}")).expect("the spec parses");
    demesne_emit_sql::validate(&s).expect("the spec validates");
    let sql = demesne_emit_sql::Sql::new(&s);
    let (defs, rls) = (sql.emit_definers().expect("the functions compile"), sql.emit_rls().expect("the policies compile"));
    db.batch_execute(&format!(
        "DROP SCHEMA IF EXISTS {rows} CASCADE; DROP SCHEMA IF EXISTS {auth} CASCADE; CREATE SCHEMA {rows}; CREATE SCHEMA {auth};
         DO $$ BEGIN CREATE ROLE {CALLER} NOLOGIN; EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$;
         SET search_path = {rows};
         CREATE TABLE rooms (id text, estate_id text, state text, marks text[]);
         CREATE TABLE tags (id text, estate_id text, shelf_id text);
         CREATE TABLE bars (what text, what_id text, who text, who_id text, estate_id text, stops boolean);
         INSERT INTO bars VALUES ('shelf', 'e1/ann/r1/open/all', 'member', 'cat', 'e1', true), ('shelf', 'e1/ann/r1/open', 'member', 'dee', 'e1', true);
         {shelves}
         INSERT INTO rooms VALUES ('r1', 'e1', 'open', ARRAY['a1','b1']), ('r2', 'e1', 'shut', NULL), ('r2', 'e1', 'open', ARRAY['a2']), ('r3', 'e2', 'open', ARRAY['a1']);
         INSERT INTO shelves SELECT concat_ws('/', e, k, r, s, c), e, k, r, s, c
           FROM unnest(ARRAY['e1', 'e2', NULL]) e, unnest(ARRAY['ann', NULL]) k, unnest(ARRAY['r1', 'r2', 'r3', NULL]) r,
                unnest(ARRAY['open', 'shut', NULL]) s, unnest(ARRAY['all', NULL]) c
           ON CONFLICT DO NOTHING;
         INSERT INTO tags SELECT DISTINCT id, 'e1', id FROM shelves;"
    ))
    .expect("fresh schemas and tables");
    let functions = demesne_emit_sql::definers_sql(&defs).replace(&format!(" TO {};", demesne_emit_sql::POLICY_ROLE), &format!(" TO {CALLER};"));
    for stmt in [functions, rls.enablement_sql(), rls.policy_sql(CALLER)] {
        db.batch_execute(&stmt).unwrap_or_else(|e| panic!("apply: {e}\n{stmt}"));
    }
    db.batch_execute(&format!("GRANT USAGE ON SCHEMA {rows}, {auth} TO {CALLER}; GRANT ALL ON ALL TABLES IN SCHEMA {rows} TO {CALLER};")).expect("grants");
    let warming = rls.warming_sql();
    assert_eq!(warming.matches("\n-- shelves | ").count(), 7, "each condition of the table's policies once: {warming}");
    db.batch_execute(&format!("BEGIN; SET LOCAL ROLE {CALLER}; SET LOCAL search_path = {rows}; SET LOCAL request.jwt.claims = '{{}}'; {warming} ROLLBACK;"))
        .unwrap_or_else(|e| panic!("warm: {e}\n{warming}"));
    let calls = demesne_emit_sql::warming_calls_sql(&defs);
    for by_a_row in ["shelf_can_edit", "room_can_clearing"] {
        assert!(calls.contains(&format!("-- function | {auth}.{by_a_row}\nSELECT * FROM {auth}.{by_a_row}(''::text);")), "{by_a_row}: {calls}");
        let made = defs.iter().find(|f| f.name == by_a_row).expect("the function");
        assert!(line != WHOLE || rules.contains('$') || !made.body.contains("demesne_present"), "asked in parts, a question is there once: {}", made.body);
    }
    db.batch_execute(&format!("BEGIN; SET LOCAL ROLE {CALLER}; SET LOCAL search_path = {rows}; SET LOCAL request.jwt.claims = '{{}}'; {calls} ROLLBACK;"))
        .unwrap_or_else(|e| panic!("warm by a row: {e}\n{calls}"));
    rls.policy_sql(CALLER)
}

fn asked(db: &mut Client, side: &str, claims: &str) -> String {
    let (rows, _) = schemas(side);
    let mut out = String::new();
    for statement in [
        "SELECT id FROM {rows}.shelves ORDER BY id",
        "SELECT id FROM {rows}.tags ORDER BY id",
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

fn the_same_rows(kind: &str, line: &str, made: &str, shelves: &str) {
    let mut db = connect();
    let (whole_side, apart_side) = (format!("{kind}_whole"), format!("{kind}_apart"));
    let whole = install(&mut db, &whole_side, "", shelves);
    let apart = install(&mut db, &apart_side, line, shelves);
    assert!(!whole.contains(made) && apart.matches(made).count() >= 4, "{apart}");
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
        r#","cleared":["a1"]"#,
        r#","cleared":[]"#,
        r#","cleared":"a1""#,
    ] {
        for desk in ["", r#","desk":"front""#, r#","desk":"back""#, r#","desk":null"#] {
            for who in [
                r#""sub":"ann","estate_id":"e1""#,
                r#""sub":"bob","estate_id":"e1""#,
                r#""sub":"ann""#,
                r#""estate_id":"e2""#,
                r#""sub":"ann","estate_id":"e1","signed_by":"cat""#,
                r#""sub":"dee","estate_id":"e1","signed_by":"dee""#,
                r#""sub":"ann","estate_id":"e1","signed_by":"""#,
            ] {
                let claims = format!("{{{who}{act}{desk}}}");
                let (before, after) = (asked(&mut db, &whole_side, &claims), asked(&mut db, &apart_side, &claims));
                assert_eq!(before, after, "{claims}");
                callers += 1;
                admitted += i32::from(before.contains("Ok(1)"));
            }
        }
    }
    assert!(callers == 336 && admitted > 20, "{admitted} of {callers} callers were let in somewhere");
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn every_caller_reads_and_writes_the_same_rows_with_the_ways_in_kept_apart() {
    the_same_rows("table", APART, "_apart_1(", SHELVES);
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_table_in_parts_answers_the_same_where_a_part_orders_its_columns_otherwise() {
    the_same_rows("parts", APART, "_apart_1(", SHELVES_IN_PARTS);
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn every_caller_reads_and_writes_the_same_rows_with_each_large_rule_kept_whole() {
    the_same_rows("kept", WHOLE, "_kept(", SHELVES);
    let lent = "SELECT pg_get_functiondef('demesne_outline_kept_whole_auth.room_can_clearing'::regproc), pg_get_functiondef('demesne_outline_kept_apart_auth.room_can_clearing'::regproc)";
    let row = connect().query_one(lent, &[]).expect("the lent rule");
    let (whole, parts): (String, String) = (row.get(0), row.get(1));
    assert!(!whole.contains("demesne_row") && parts.contains("FOR demesne_row IN SELECT rooms."), "the lent rule is asked in parts on one side: {parts}");
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_table_in_parts_answers_the_same_with_each_large_rule_kept_whole() {
    the_same_rows("kept_parts", WHOLE, "_kept(", SHELVES_IN_PARTS);
}

/// A value that reads like SQL, names the rule's own table or holds the quote a body is written in is compared as it stands.
#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn whatever_a_value_holds_the_rows_are_those_of_a_plain_one() {
    let mut db = connect();
    install(&mut db, "worded_plain", "", SHELVES);
    let mut admitted = 0;
    for (side, value) in [("worded_named", "my shelves.state /rooms.v1 a) OR (b"), ("worded_quote", "a $$ b $demesne$ c $demesne_1$")] {
        let rules = RULES.replace("\"back\"", &format!("\"{value}\""));
        for (kind, line) in [("", ""), ("_kept", WHOLE)] {
            let side = format!("{side}{kind}");
            install_rules(&mut db, &side, line, SHELVES, &rules);
            for act in ["plain", "sort", "move", "tidy", "else"] {
                let claims = |desk: &str| format!(r#"{{"sub":"bob","estate_id":"e1","act":"{act}","desk":"{desk}","cleared":["a1"]}}"#);
                let plain = asked(&mut db, "worded_plain", &claims("back"));
                assert_eq!(asked(&mut db, &side, &claims(value)), plain, "{side}, {act}");
                admitted += i32::from(plain.contains("Ok(1)"));
            }
        }
    }
    assert!(admitted > 4, "{admitted} were let in somewhere");
}

/// What a statement asks once, here the rooms beneath the caller's own, is asked only where a row needs it. A rule that waits for
/// it answers as one that has it, in what lets a caller in and in what keeps one out.
#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_rule_that_waits_for_an_answer_of_the_statement_answers_as_one_that_has_it() {
    let mut db = connect();
    let mut rules = RULES.to_owned();
    for (from, to) in [
        ("object room {", "closure paths(anc, des)\nobject room {"),
        ("  excluded by barred", "  relation beneath: member via closure paths(anc, des) on room_id from claim room_id missing deny\n  excluded by barred"),
        ("permission view = @scoped and (keeper", "permission view = @scoped and (beneath + keeper"),
        (
            "permission add = @scoped and (",
            "permission add = @scoped and ((beneath and ((@claim(\"act\", \"sort\") and @row(state, \"open\")) + (@claim(\"act\", \"else\") and @row(state, \"open\")))) + (beneath and ((@claim(\"act\", \"clear\") and @row(state, \"open\")) + (@claim(\"act\", \"tidy\") and @row(state, \"open\")))) + ",
        ),
        ("and not (room + (", "and not (beneath + (room and @claim(\"act\", \"clear\")) + ("),
    ] {
        assert_eq!(rules.matches(from).count(), 1, "{from}");
        rules = rules.replace(from, to);
    }
    let shelves =
        format!("{SHELVES} CREATE TABLE paths (anc text, des text); INSERT INTO paths VALUES ('r1', 'r1'), ('r1', 'r2'), ('r2', 'r2'), ('r3', 'r3');");
    install_rules(&mut db, "waits_plain", "", &shelves, &rules);
    install_rules(&mut db, "waits_kept", WHOLE, &shelves, &rules);
    let (_, auth) = schemas("waits_kept");
    let told = format!(
        "SELECT count(*) FROM pg_proc WHERE pronamespace = '{auth}'::regnamespace AND proname IN ('shelves_select_kept_told', 'shelves_insert_check_kept_told', 'shelves_delete_kept_told')"
    );
    assert_eq!(db.query_one(&told, &[]).expect("the functions").get::<_, i64>(0), 3, "each rule asks something once a statement");
    let mut answers = std::collections::BTreeSet::new();
    for act in ["plain", "sort", "move", "tidy", "clear", "else"] {
        for who in ["ann", "bob"] {
            for room in ["", r#","room_id":"r1""#, r#","room_id":"r2""#, r#","room_id":"r4""#, r#","room_id":null"#] {
                let claims = format!(r#"{{"sub":"{who}","estate_id":"e1","act":"{act}","desk":"back"{room}}}"#);
                let plain = asked(&mut db, "waits_plain", &claims);
                assert_eq!(asked(&mut db, "waits_kept", &claims), plain, "{claims}");
                answers.insert(plain);
            }
        }
    }
    assert!(answers.len() > 9, "the room a caller stands in changes the answer: {}", answers.len());
}

/// One connection keeps a function's plans and its parsed body from caller to caller and across a rollback, so every caller is asked
/// twice, in one transaction, with the others between.
#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_connection_that_has_answered_one_caller_answers_the_next_as_itself() {
    let mut db = connect();
    install(&mut db, "turns", WHOLE, SHELVES);
    let (rows, _) = schemas("turns");
    let callers = [
        r#"{"sub":"ann","estate_id":"e1","act":"plain"}"#,
        r#"{"sub":"bob","estate_id":"e1","act":"sort","desk":"front"}"#,
        r#"{"sub":"bob","estate_id":"e1","act":"else"}"#,
        r#"{"sub":"ann","estate_id":"e2","act":"move"}"#,
        r#"{"sub":"ann","estate_id":"e1"}"#,
    ];
    let mut tx = db.transaction().expect("a transaction");
    let seen = |tx: &mut postgres::Transaction<'_>, claims: &str| -> Vec<String> {
        tx.batch_execute(&format!("SET LOCAL ROLE {CALLER};")).expect("the caller");
        tx.execute("SELECT set_config('request.jwt.claims', $1, true)", &[&claims]).expect("its claims");
        tx.query(&format!("SELECT id FROM {rows}.shelves ORDER BY id"), &[]).expect("a read").iter().map(|r| r.get(0)).collect()
    };
    let first: Vec<Vec<String>> = callers
        .iter()
        .map(|claims| {
            let mut inner = tx.transaction().expect("a savepoint");
            let rows = seen(&mut inner, claims);
            inner.rollback().expect("rolled back");
            rows
        })
        .collect();
    assert!(first.iter().collect::<std::collections::BTreeSet<_>>().len() > 3, "the callers differ: {first:?}");
    for (claims, before) in callers.iter().zip(&first).rev() {
        assert_eq!(&seen(&mut tx, claims), before, "{claims}");
    }
}

/// Two rules can ask each other by way of a chain, so one of their functions is made before the other whatever the order.
#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_function_may_be_made_before_the_ones_it_asks_and_a_wrong_name_in_it_is_still_refused() {
    let mut db = connect();
    install(&mut db, "late", WHOLE, SHELVES);
    let (rows, auth) = schemas("late");
    let s = demesne_syntax::parse(&format!("definers schema \"{auth}\"\ntables schema \"{rows}\"\n{WHOLE}{RULES}")).expect("the spec parses");
    let mut defs = demesne_emit_sql::Sql::new(&s).emit_definers().expect("the functions compile");
    defs.sort_by_key(|f| f.read_first.is_none());
    let place = |name: &str| defs.iter().position(|f| f.name == name).unwrap_or_else(|| panic!("no {name}"));
    let asked = defs.iter().position(|f| f.read_first.as_ref().is_some_and(|read| read.contains(&format!("{auth}.barred_"))));
    let made = defs.iter().position(|f| f.name.starts_with("barred_")).expect("what the rules ask");
    assert!(asked.expect("a rule that asks it") < made && place("shelf_can_edit") < made, "the rules come first");
    let empty = format!("DROP SCHEMA {auth} CASCADE; CREATE SCHEMA {auth};");
    db.batch_execute(&empty).expect("no function stands");
    db.batch_execute(&demesne_emit_sql::definers_sql(&defs)).unwrap_or_else(|e| panic!("laid on a database without them: {e}"));

    defs[0].read_first = Some(format!("SELECT 1 WHERE {auth}.nobody()"));
    db.batch_execute(&empty).expect("no function stands");
    let refused = db.batch_execute(&demesne_emit_sql::definers_sql(&defs)).expect_err("no function has that name");
    assert_eq!(refused.code(), Some(&postgres::error::SqlState::UNDEFINED_FUNCTION), "{refused}");
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_function_called_by_hand_says_no_to_a_caller_without_one_of_its_values() {
    let mut db = connect();
    install(&mut db, "hand", APART, SHELVES);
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
    install(&mut db, "twin", APART, SHELVES);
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
    for (side, line, shelves) in [("drop", APART, SHELVES), ("drop_parts", APART, SHELVES_IN_PARTS), ("drop_kept", WHOLE, SHELVES)] {
        install(&mut db, side, line, shelves);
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

/// The questions of a statement are asked once, as it began: every row of it is judged by the same answers, also where its first row
/// changes them. The next statement asks again.
#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_statement_that_shuts_its_caller_out_ends_as_it_began_and_the_next_one_is_refused() {
    for (side, line) in [("shut_whole", ""), ("shut_kept", WHOLE)] {
        let mut db = connect();
        install(&mut db, side, line, SHELVES);
        let (rows, _) = schemas(side);
        for named in ["cat", "ann"] {
            let person = if named == "cat" { r#""sub":"ann","signed_by":"cat""# } else { r#""sub":"ann""# };
            let mut tx = db.transaction().expect("a transaction");
            tx.batch_execute(&format!(
                "SET LOCAL search_path = {rows}; DELETE FROM bars;
                 CREATE FUNCTION shut() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
                   INSERT INTO {rows}.bars SELECT 'shelf', id, 'member', '{named}', 'e1', true FROM {rows}.shelves; RETURN NEW; END $$;
                 CREATE TRIGGER shut BEFORE UPDATE ON shelves FOR EACH ROW EXECUTE FUNCTION shut();
                 SET LOCAL ROLE {CALLER};"
            ))
            .expect("a trigger that shuts them out");
            let claims = format!(r#"{{{person},"estate_id":"e1","act":"plain"}}"#);
            tx.execute("SELECT set_config('request.jwt.claims', $1, true)", &[&claims]).expect("its claims");
            let mut changed = || tx.execute("UPDATE shelves SET room_id = room_id", &[]).expect("a change");
            let (first, next) = (changed(), changed());
            assert!(first > 1 && next == 0, "{side}, {named}: {first} rows and then {next}");
            assert_eq!(tx.query("SELECT id FROM shelves", &[]).expect("a read").len(), 0, "{side}, {named}: nothing is read either");
            tx.rollback().expect("rollback");
        }
    }
}
