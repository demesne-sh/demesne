//! A relation `asked once at claim` in a rule that is kept whole: the row the claims name is asked about once a statement, however
//! many rows it has, and every caller reads and writes what they did.

use postgres::{Client, NoTls, Transaction};
use std::collections::BTreeSet;
use std::fmt::Write as _;

const CALLER: &str = "demesne_kept_once_caller";
const WAYS: &str = r#"(@claim("act", "sort") and @claim("desk", "front") and @row(state, "open")) + (@claim("act", "move") and @claim("desk", "front") and @row(state, "shut")) + (@claim("act", "tidy") and @claim("desk", "back") and @row(state, "open")) + (@claim("act", "fold") and @claim("desk", "back") and @row(state, "shut")) + (@claim("act", "stack") and @claim("desk", "side") and @row(state, "open"))"#;

const RULES: &str = r#"topology { level estate }
subject member { anchor estate; reach self; identifies sub; roles none }
object shelf {
  table shelves
  scoped estate
  relation keeper: member via keeper_id
  permission view = @scoped @rls maps select
  permission edit = @within(estate) and keeper @rls predicate
  permission drop = @within(estate) and @row(state, "open") @rls predicate
}
object tag {
  table tags
  scoped estate
  relation edits: shelf via object shelf->edit on shelf_id asked once at claim written
  relation drops: shelf via object shelf->drop on shelf_id asked once at claim written
  relation spare: shelf via object shelf->drop on spare_id asked once at claim written
  permission view = @scoped and (edits + drops + spare + {ways}) @rls maps select
  permission add = @scoped and (edits + drops + {ways}) @rls maps insert
  permission change = @scoped and ((edits and not drops) + (drops and spare) + {ways}) @rls maps update
  permission remove = @scoped and (edits + spare + {ways}) @rls maps delete
}
"#;

fn connect() -> Client {
    let url = std::env::var("DEMESNE_PG_URL").expect("DEMESNE_PG_URL names a scratch database");
    Client::connect(&url, NoTls).expect("connect")
}

fn schemas(side: &str) -> (String, String) {
    (format!("demesne_kept_once_{side}_rows"), format!("demesne_kept_once_{side}_auth"))
}

fn install(db: &mut Client, side: &str, line: &str) -> String {
    let (rows, auth) = schemas(side);
    let rules = RULES.replace("{ways}", WAYS);
    let s = demesne_syntax::parse(&format!("definers schema \"{auth}\"\ntables schema \"{rows}\"\n{line}{rules}")).expect("the spec parses");
    demesne_emit_sql::validate(&s).expect("the spec validates");
    let sql = demesne_emit_sql::Sql::new(&s);
    let (defs, rls) = (sql.emit_definers().expect("the functions compile"), sql.emit_rls().expect("the policies compile"));
    db.batch_execute(&format!(
        "DROP SCHEMA IF EXISTS {rows} CASCADE; DROP SCHEMA IF EXISTS {auth} CASCADE; CREATE SCHEMA {rows}; CREATE SCHEMA {auth};
         DO $$ BEGIN CREATE ROLE {CALLER} NOLOGIN; EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$;
         SET search_path = {rows}; SET track_functions = 'all';
         CREATE TABLE shelves (id text PRIMARY KEY, estate_id text, keeper_id text, state text);
         CREATE TABLE tags (id text, estate_id text, shelf_id text, spare_id text, state text);
         INSERT INTO shelves VALUES ('anns', 'e1', 'ann', 'shut'), ('open', 'e1', NULL, 'open'), ('both', 'e1', 'ann', 'open'), ('shut', 'e1', NULL, 'shut'), ('far', 'e2', 'ann', 'open');
         INSERT INTO tags SELECT concat_ws('/', a, b, s, n), 'e1', a, b, s FROM unnest(ARRAY['anns','open','both','shut','far',NULL]) a, unnest(ARRAY['anns','open','both','shut',NULL]) b,
             unnest(ARRAY['open','shut']) s, generate_series(1, 2) n;"
    ))
    .expect("fresh schemas and tables");
    let functions = demesne_emit_sql::definers_sql(&defs).replace(&format!(" TO {};", demesne_emit_sql::POLICY_ROLE), &format!(" TO {CALLER};"));
    for stmt in [functions, rls.enablement_sql(), rls.policy_sql(CALLER)] {
        db.batch_execute(&stmt).unwrap_or_else(|e| panic!("apply: {e}\n{stmt}"));
    }
    db.batch_execute(&format!("GRANT USAGE ON SCHEMA {rows}, {auth} TO {CALLER}; GRANT ALL ON ALL TABLES IN SCHEMA {rows} TO {CALLER};")).expect("grants");
    rls.policy_sql(CALLER)
}

fn as_caller<'c>(db: &'c mut Client, rows: &str, claims: &str) -> Transaction<'c> {
    let mut tx = db.transaction().expect("a transaction");
    tx.batch_execute(&format!("SET LOCAL search_path = {rows}; SET LOCAL ROLE {CALLER};")).expect("the caller");
    tx.execute("SELECT set_config('request.jwt.claims', $1, true)", &[&claims]).expect("its claims");
    tx
}

fn answers(db: &mut Client, side: &str, claims: &str) -> String {
    let mut out = String::new();
    let inserted = ["anns", "open", "both", "shut", "far"].map(|shelf| format!("INSERT INTO tags VALUES ('new', 'e1', '{shelf}', 'open', 'open')"));
    let read = ["SELECT id FROM tags", "UPDATE tags SET state = state RETURNING id", "DELETE FROM tags RETURNING id"].map(String::from);
    let moved = ["UPDATE tags SET shelf_id = 'shut', spare_id = NULL".to_owned()];
    for statement in inserted.iter().chain(&read).chain(&moved) {
        let mut tx = as_caller(db, &schemas(side).0, claims);
        let answer = tx.query(statement, &[]).map_err(|e| e.code().map_or_else(|| e.to_string(), |c| c.code().to_owned()));
        let mut ids: Vec<String> = answer.as_ref().map_or_else(|_| Vec::new(), |rows| rows.iter().map(|row| row.get(0)).collect());
        ids.sort();
        writeln!(out, "{statement}: {:?} {ids:?}", answer.map(|rows| rows.len())).expect("a string takes it");
        tx.rollback().expect("rollback");
    }
    out
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn every_caller_reads_and_writes_the_same_whichever_row_the_claims_name() {
    let mut db = connect();
    let plain = install(&mut db, "plain", "");
    let kept = install(&mut db, "kept", "outline whole claim act except \"plain\"\n");
    assert!(!plain.contains("tags_select_kept") && kept.matches("_kept_once(").count() == 4, "each of the four rules: {kept}");
    let (mut read, mut refused) = (0, 0);
    for who in ["ann", "bob", ""] {
        for act in ["", r#","act":"plain""#, r#","act":"sort","desk":"front""#, r#","act":"fold","desk":"back""#] {
            for named in ["", "anns", "open", "both", "shut", "far", "nowhere"] {
                let claims = format!(r#"{{"estate_id":"e1","sub":"{who}","written":"{named}"{act}}}"#);
                let (before, after) = (answers(&mut db, "plain", &claims), answers(&mut db, "kept", &claims));
                assert_eq!(before, after, "{claims}");
                read += i32::from(before.contains("SELECT id FROM tags: Ok(") && !before.contains("SELECT id FROM tags: Ok(0)"));
                refused += i32::from(before.contains("42501"));
            }
        }
    }
    assert!(read > 40 && refused > 40, "{read} read something and {refused} were refused something");
}

fn calls(tx: &mut Transaction<'_>, auth: &str) -> [i64; 2] {
    ["shelf_can_edit", "shelf_can_drop"].map(|function| {
        let calls = "SELECT coalesce(sum(calls), 0)::bigint FROM pg_stat_xact_user_functions WHERE schemaname = $1 AND funcname = $2";
        tx.query_one(calls, &[&auth, &function]).expect("the calls").get(0)
    })
}

/// The gate: a print that asks about the named row again for every row it judges shows here, whatever its answers are.
#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn thirty_rows_of_the_named_shelf_ask_about_it_once_a_rule() {
    let mut db = connect();
    install(&mut db, "calls", "outline whole claim act except \"plain\"\n");
    let (rows, auth) = schemas("calls");
    db.batch_execute(&format!("DELETE FROM {rows}.tags; INSERT INTO {rows}.tags SELECT 't' || n, 'e1', 'anns', NULL, 'open' FROM generate_series(1, 30) n;"))
        .expect("thirty rows");
    let insert = "INSERT INTO tags SELECT 'n' || n, 'e1', 'anns', NULL, 'open' FROM generate_series(1, 30) n";
    // A delete is judged by the rule to read and by its own. `drops` is vain beside a yes to `edits` and isn't asked, but where
    // `spare` asks the same of another column.
    for (statement, named, edits, drops) in [
        ("SELECT id FROM tags", "anns", 1, 1),
        (insert, "anns", 1, 0),
        ("DELETE FROM tags WHERE id <> ''", "anns", 2, 2),
        ("SELECT id FROM tags", "both", 30, 0),
        (insert, "", 30, 0),
    ] {
        let mut tx = as_caller(&mut db, &rows, &format!(r#"{{"estate_id":"e1","sub":"ann","written":"{named}"}}"#));
        // The connection's counts go on from one transaction to the next.
        let before = calls(&mut tx, &auth);
        let done = tx.query(statement, &[]).unwrap_or_else(|e| panic!("{statement}: {e}"));
        assert!(!statement.starts_with("SELECT") || done.len() == 30, "{statement}: {} rows", done.len());
        let after = calls(&mut tx, &auth);
        let called = [after[0] - before[0], after[1] - before[1]];
        assert_eq!(called, [edits, drops], "{statement}, with {named:?} named");
        tx.rollback().expect("rollback");
    }
}

/// The answers are the statement's own and name the row they are of: a second save, a claim that names another row, and claims
/// that change while a statement runs let nobody in whom the plain rules keep out.
#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn an_answer_is_never_taken_for_another_row_or_another_statement() {
    let mut db = connect();
    install(&mut db, "named", "outline whole claim act except \"plain\"\n");
    let (rows, _) = schemas("named");
    let claims = |who: &str, named: &str| format!(r#"{{"estate_id":"e1","sub":"{who}","written":"{named}"}}"#);
    db.batch_execute(&format!(
        "DELETE FROM {rows}.tags; INSERT INTO {rows}.tags SELECT s || n, 'e1', s, NULL, 'open' FROM unnest(ARRAY['anns', 'shut']) s, generate_series(1, 3) n;
         CREATE FUNCTION {rows}.named(claims text) RETURNS boolean LANGUAGE sql VOLATILE AS $$ SELECT set_config('request.jwt.claims', claims, true) IS NOT NULL $$;"
    ))
    .expect("three rows of a shelf that is Ann's and three of one that isn't");
    let read = |tx: &mut Transaction<'_>, statement: &str| -> Vec<String> {
        let mut ids: Vec<String> = tx.query(statement, &[]).unwrap_or_else(|e| panic!("{statement}: {e}")).iter().map(|row| row.get(0)).collect();
        ids.sort();
        ids
    };
    let anns = ["anns1", "anns2", "anns3"];
    let mut tx = as_caller(&mut db, &rows, &claims("ann", "anns"));
    assert_eq!(read(&mut tx, "SELECT id FROM tags"), anns, "her shelf is named");
    for (who, named, seen) in [("ann", "shut", &anns[..]), ("ann", "nowhere", &anns[..]), ("bob", "anns", &[]), ("ann", "anns", &anns[..])] {
        tx.execute("SELECT set_config('request.jwt.claims', $1, true)", &[&claims(who, named)]).expect("the next claims");
        assert_eq!(read(&mut tx, "SELECT id FROM tags"), seen, "{who} next, with {named:?} named, in the same transaction");
        assert_eq!(read(&mut tx, "UPDATE tags SET state = state RETURNING id"), seen, "{who} writes, with {named:?} named");
    }
    let refused = tx.execute("UPDATE tags SET shelf_id = 'shut' WHERE id = 'anns1'", &[]).expect_err("a row can't be moved to a shelf that isn't hers");
    assert_eq!(refused.code().map(postgres::error::SqlState::code), Some("42501"));
    tx.rollback().expect("rollback");
    // A row that is shown turns the claim to a shelf that is hers, before the rows of the one named at first are judged.
    let mut tx = as_caller(&mut db, &rows, &claims("ann", "shut"));
    let turning = format!("SELECT id FROM tags WHERE {rows}.named('{}')", claims("ann", "anns"));
    assert_eq!(read(&mut tx, &turning), anns, "the claims change while the rows are read");
    tx.rollback().expect("rollback");
}

/// Ends a savepoint, keeping what was done in it or not.
fn end(own: Transaction<'_>, kept: bool) {
    let ended = if kept { own.commit() } else { own.rollback() };
    ended.expect("the savepoint ends");
}

/// A statement that changes what the answer rests on, before, between and after the rows it judges, is judged as by the plain
/// rules, and so is the one after it.
#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn what_a_statement_changes_beneath_an_answer_counts_as_by_the_plain_rules() {
    let mut db = connect();
    for (side, line) in [("before", ""), ("beneath", "outline whole claim act except \"plain\"\n")] {
        install(&mut db, side, line);
        let (rows, _) = schemas(side);
        db.batch_execute(&format!(
            "CREATE FUNCTION {rows}.give(shelf text, who text, how text) RETURNS text LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = {rows} AS
                 $$ BEGIN UPDATE shelves SET keeper_id = nullif(who, ''), state = how WHERE id = shelf; RETURN shelf; END $$;
             CREATE FUNCTION {rows}.turned() RETURNS trigger LANGUAGE plpgsql VOLATILE AS $$ BEGIN
                 IF NEW.id = 'mine' THEN PERFORM {rows}.give(NEW.shelf_id, 'ann', 'open'); ELSIF NEW.id = 'his' THEN PERFORM {rows}.give(NEW.shelf_id, 'bob', 'shut'); END IF;
                 RETURN NEW; END $$;
             CREATE TRIGGER turned BEFORE INSERT OR UPDATE ON {rows}.tags FOR EACH ROW EXECUTE FUNCTION {rows}.turned();"
        ))
        .expect("what gives a shelf away, by hand and as a row is written");
    }
    let (mut seen, mut turned) = (BTreeSet::new(), 0);
    for (shelf, who, how) in [("shut", "ann", "open"), ("anns", "bob", "shut"), ("open", "bob", "shut"), ("both", "", "shut")] {
        let statements = [
            format!(
                "WITH given AS MATERIALIZED (SELECT give('{shelf}', '{who}', '{how}') s) INSERT INTO tags SELECT 'n' || n, 'e1', s, NULL, 'open' FROM given, generate_series(1, 3) n"
            ),
            format!(
                "INSERT INTO tags SELECT 'n' || n, 'e1', CASE WHEN n = 2 THEN give('{shelf}', '{who}', '{how}') ELSE '{shelf}' END, NULL, 'open' FROM generate_series(1, 3) n"
            ),
            format!(
                "INSERT INTO tags SELECT i, 'e1', '{shelf}', NULL, 'open' FROM unnest(ARRAY['one', '{}', 'two']) i",
                if who == "ann" { "mine" } else { "his" }
            ),
            format!("UPDATE tags SET spare_id = give('{shelf}', '{who}', '{how}') WHERE shelf_id = '{shelf}'"),
            format!("UPDATE tags SET shelf_id = give('{shelf}', '{who}', '{how}'), spare_id = NULL WHERE shelf_id IN ('anns', 'both')"),
            format!("DELETE FROM tags WHERE give('{shelf}', '{who}', '{how}') IS NOT NULL AND shelf_id = '{shelf}'"),
            format!("SELECT id FROM tags WHERE give('{shelf}', '{who}', '{how}') IS NOT NULL"),
        ];
        for (statement, named, sub) in
            statements.iter().flat_map(|s| ["", "shut", "anns", "open", "both"].into_iter().flat_map(move |n| ["ann", "bob"].map(|c| (s, n, c))))
        {
            let [plain, kept] = ["before", "beneath"].map(|side| {
                let mut tx = as_caller(&mut db, &schemas(side).0, &format!(r#"{{"estate_id":"e1","sub":"{sub}","written":"{named}"}}"#));
                let read = |tx: &mut Transaction<'_>| tx.query("SELECT id FROM tags", &[]).expect("a read").len();
                let before = read(&mut tx);
                let mut own = tx.transaction().expect("a savepoint");
                let done = own.execute(statement, &[]).map_err(|e| e.code().map_or_else(|| e.to_string(), |c| c.code().to_owned()));
                end(own, done.is_ok());
                let after = read(&mut tx);
                tx.rollback().expect("rollback");
                (done, before, after)
            });
            assert_eq!(plain, kept, "{statement}, by {sub} with {named:?} named");
            turned += i32::from(plain.0.is_ok() && plain.1 != plain.2);
            seen.insert(format!("{:?}", plain.0));
        }
    }
    assert!(turned > 20 && seen.len() > 4, "{turned} statements turned what the next one reads: {seen:?}");
}
