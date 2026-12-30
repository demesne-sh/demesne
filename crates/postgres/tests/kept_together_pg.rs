//! A relation `asked together in setting` beside a line that keeps large rules whole: the rows a request names are asked about once a
//! statement, however many rows are judged, and every caller reads and writes what they did.

use postgres::{Client, NoTls, Transaction};

const CALLER: &str = "demesne_kept_together_caller";
const LINE: &str = "outline whole claim act except \"plain\"\n";
const TOGETHER: &str = "shelf_can_edit_named_in_shelves_named";
const WAYS: &str = r#"(@claim("act", "sort") and @claim("desk", "front") and @row(state, "open")) + (@claim("act", "move") and @claim("desk", "front") and @row(state, "shut")) + (@claim("act", "tidy") and @claim("desk", "back") and @row(state, "open")) + (@claim("act", "fold") and @claim("desk", "back") and @row(state, "shut")) + (@claim("act", "stack") and @claim("desk", "side") and @row(state, "open"))"#;

const RULES: &str = r"topology { level estate }
subject member { anchor estate; reach self; identifies sub; roles none }
object shelf {
  table shelves
  scoped estate
  relation keeper: member via keeper_id
  permission view = @scoped @rls maps select
  permission edit = @within(estate) and keeper @rls predicate
}
object tag {
  table tags
  scoped estate
  relation edits: shelf via object shelf->edit on shelf_id asked together in setting shelves_named
  permission view = @scoped and (edits + {ways}) @rls maps select
  permission add = @scoped and (edits + {ways}) @rls maps insert
  permission change = @scoped and (edits + {ways}) @rls maps update
  permission remove = @scoped and (edits + {ways}) @rls maps delete
}
object label {
  table labels
  scoped estate
  relation edits: shelf via object shelf->edit on shelf_id
  permission view = @scoped and (edits + {ways}) @rls maps select
}
";

fn connect() -> Client {
    let url = std::env::var("DEMESNE_PG_URL").expect("DEMESNE_PG_URL names a scratch database");
    Client::connect(&url, NoTls).expect("connect")
}

fn schemas(side: &str) -> (String, String) {
    (format!("demesne_kept_together_{side}_rows"), format!("demesne_kept_together_{side}_auth"))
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
         CREATE TABLE shelves (id text PRIMARY KEY, estate_id text, keeper_id text);
         CREATE TABLE tags (id text, estate_id text, shelf_id text, state text);
         CREATE TABLE labels (id text, estate_id text, shelf_id text, state text);
         INSERT INTO shelves VALUES ('anns', 'e1', 'ann'), ('hers', 'e1', 'ann'), ('bobs', 'e1', 'bob'), ('far', 'e2', 'ann');
         INSERT INTO tags SELECT concat_ws('/', a, s, n), 'e1', a, s FROM unnest(ARRAY['anns','hers','bobs','far',NULL]) a, unnest(ARRAY['open','shut']) s, generate_series(1, 2) n;"
    ))
    .expect("fresh schemas and tables");
    let functions = demesne_emit_sql::definers_sql(&defs).replace(&format!(" TO {};", demesne_emit_sql::POLICY_ROLE), &format!(" TO {CALLER};"));
    for stmt in [functions, rls.enablement_sql(), rls.policy_sql(CALLER)] {
        db.batch_execute(&stmt).unwrap_or_else(|e| panic!("apply: {e}\n{stmt}"));
    }
    db.batch_execute(&format!("GRANT USAGE ON SCHEMA {rows}, {auth} TO {CALLER}; GRANT ALL ON ALL TABLES IN SCHEMA {rows} TO {CALLER};")).expect("grants");
    rls.policy_sql(CALLER)
}

fn as_caller<'c>(db: &'c mut Client, rows: &str, claims: &str, named: &str) -> Transaction<'c> {
    let mut tx = db.transaction().expect("a transaction");
    tx.batch_execute(&format!("SET LOCAL search_path = {rows}; SET LOCAL ROLE {CALLER};")).expect("the caller");
    tx.execute("SELECT set_config('request.jwt.claims', $1, true), set_config('request.shelves_named', $2, true)", &[&claims, &named]).expect("the settings");
    tx
}

fn answers(db: &mut Client, side: &str, claims: &str, named: &str) -> Vec<Result<Vec<String>, String>> {
    let inserted = ["anns", "bobs", "far"].map(|shelf| format!("INSERT INTO tags VALUES ('new', 'e1', '{shelf}', 'open') RETURNING id"));
    let read = ["SELECT id FROM tags", "UPDATE tags SET state = state RETURNING id", "DELETE FROM tags RETURNING id"].map(String::from);
    let moved = ["UPDATE tags SET shelf_id = 'bobs' RETURNING id".to_owned()];
    let mut out = Vec::new();
    for statement in inserted.iter().chain(&read).chain(&moved) {
        let mut tx = as_caller(db, &schemas(side).0, claims, named);
        out.push(match tx.query(statement, &[]) {
            Ok(rows) => {
                let mut ids: Vec<String> = rows.iter().map(|row| row.get(0)).collect();
                ids.sort();
                Ok(ids)
            }
            Err(e) => Err(e.code().map_or_else(|| e.to_string(), |c| c.code().to_owned())),
        });
        tx.rollback().expect("rollback");
    }
    out
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn every_caller_reads_and_writes_the_same_whatever_rows_are_named() {
    let mut db = connect();
    install(&mut db, "plain", "");
    let kept = install(&mut db, "kept", LINE);
    assert!(kept.contains("labels_select_kept(") && !kept.contains("tags_select_kept("), "the line moves the rule that asks nothing together: {kept}");
    let (mut read, mut refused) = (0, 0);
    for who in ["ann", "bob", ""] {
        for act in ["", r#","act":"plain""#, r#","act":"sort","desk":"front""#, r#","act":"fold","desk":"back""#] {
            let claims = format!(r#"{{"estate_id":"e1","sub":"{who}"{act}}}"#);
            let before = answers(&mut db, "plain", &claims, "");
            for named in ["", "[]", r#"["anns"]"#, r#"["anns","bobs","far"]"#, r#"["nowhere"]"#] {
                assert_eq!(answers(&mut db, "kept", &claims, named), before, "{claims} naming {named:?}");
            }
            read += usize::from(before[3].as_ref().is_ok_and(|ids| !ids.is_empty()));
            refused += before.iter().filter(|answer| answer.as_ref().is_err_and(|code| code == "42501")).count();
        }
    }
    assert!(read > 6 && refused > 6, "{read} read something and {refused} were refused something");
}

/// The gate: a print that asks about every named row again for each row it judges shows here, whatever its answers are.
#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn thirty_rows_of_the_named_shelves_ask_about_them_once_a_statement() {
    let mut db = connect();
    install(&mut db, "calls", LINE);
    let (rows, auth) = schemas("calls");
    db.batch_execute(&format!(
        "DELETE FROM {rows}.tags; INSERT INTO {rows}.tags SELECT 't' || n, 'e1', (ARRAY['anns', 'hers', 'bobs'])[1 + n % 3], 'open' FROM generate_series(1, 30) n;"
    ))
    .expect("thirty rows of three shelves");
    let insert = "INSERT INTO tags SELECT 'n' || n, 'e1', (ARRAY['anns', 'hers'])[1 + n % 2], 'open' FROM generate_series(1, 30) n";
    for (statement, named, seen, together, alone) in [
        ("SELECT id FROM tags", r#"["anns","hers","bobs"]"#, 20, 1, 0),
        ("SELECT id FROM tags", r#"["anns","bobs"]"#, 20, 1, 10),
        ("SELECT id FROM tags", "", 20, 0, 30),
        (insert, r#"["anns","hers"]"#, 0, 1, 0),
    ] {
        let calls = |tx: &mut Transaction<'_>| -> [i64; 2] {
            [TOGETHER, "shelf_can_edit"].map(|function| {
                let calls = "SELECT coalesce(sum(calls), 0)::bigint FROM pg_stat_xact_user_functions WHERE schemaname = $1 AND funcname = $2";
                tx.query_one(calls, &[&auth, &function]).expect("the calls").get(0)
            })
        };
        let mut tx = as_caller(&mut db, &rows, r#"{"estate_id":"e1","sub":"ann"}"#, named);
        // The connection's counts go on from one transaction to the next.
        let before = calls(&mut tx);
        let done = tx.query(statement, &[]).unwrap_or_else(|e| panic!("{statement}: {e}"));
        assert_eq!(done.len(), seen, "{statement}, naming {named:?}");
        let after = calls(&mut tx);
        assert_eq!([after[0] - before[0], after[1] - before[1]], [together, alone], "{statement}, naming {named:?}");
        tx.rollback().expect("rollback");
    }
}
