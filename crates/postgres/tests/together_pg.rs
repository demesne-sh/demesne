use postgres::{Client, NoTls, Transaction};
use std::collections::BTreeSet;
use std::sync::{Mutex, MutexGuard, PoisonError};

const ROWS: &str = "demesne_together_rows";
const AUTH: &str = "demesne_together_auth";
const CALLER: &str = "demesne_together_caller";
const ASKED: &str = " asked together in setting shelves_named";
const NAMED: &str = "shelf_can_keeping_named_in_shelves_named";

const SPEC: &str = "topology { level estate }
subject member { anchor estate; reach self; identifies sub; roles none; binds owner }
object shelf {
  table shelves
  scoped estate
  relation keeper: member via keeper_id
  permission view = @scoped @rls maps select
  permission keeping = (@scoped and keeper) or (@scoped and @row(state, \"open\")) or (@scoped and @row(state, \"sealed\") and @claim(\"purpose\", \"read\")) or (@scoped and some r in tags prefix \"a.\" held tags_held (@row(state, \"tagged\") and @claim(\"purpose\", \"read\"))) @rls predicate
}
object page {
  table pages
  scoped estate
  relation shelf: member via object shelf->keeping on shelf_id ASKED
  permission view = @scoped and shelf @rls maps select
  permission add = @scoped and shelf @rls maps insert
  permission edit = @scoped and shelf @rls maps update
}
object loose {
  table loose_pages
  scoped estate
  relation shelf: member via object shelf->keeping on shelf_id ASKED
  permission view = @scoped and not shelf @rls maps select
}
";

static SCHEMA: Mutex<()> = Mutex::new(());

const CALLERS: [&str; 7] = [
    r#"{"sub":"ann","estate_id":"e1"}"#,
    r#"{"sub":"bob","estate_id":"e1"}"#,
    r#"{"sub":"ann","estate_id":"e2"}"#,
    r#"{"sub":"cat","estate_id":"e1","purpose":"read"}"#,
    r#"{"sub":"cat","estate_id":"e1","purpose":"read","tags_held":["a.1"]}"#,
    r#"{"estate_id":"e1"}"#,
    "{}",
];

const NAMINGS: [&str; 9] = [
    "",
    "[]",
    r#"["anns"]"#,
    r#"["anns","bobs","open","sealed","far"]"#,
    r#"["bobs","bobs"]"#,
    r#"["nobody's"]"#,
    r#"[null,"open"]"#,
    r#"["far","open"]"#,
    r#"["gone","anns","tagged","crossed"]"#,
];

const READS: [&str; 4] =
    ["SELECT id FROM pages", "SELECT id FROM loose_pages", "UPDATE pages SET id = id RETURNING id", "SELECT id FROM pages WHERE shelf_id = 'bobs'"];

const SHELVES: [&str; 8] = ["anns", "bobs", "open", "sealed", "far", "gone", "tagged", "crossed"];

fn install(db: &mut Client, words: &str) {
    let s =
        demesne_syntax::parse(&format!("definers schema \"{AUTH}\"\ntables schema \"{ROWS}\"\n{}", SPEC.replace(" ASKED", words))).expect("the spec parses");
    demesne_emit_sql::validate(&s).expect("the spec validates");
    let sql = demesne_emit_sql::Sql::new(&s);
    let (defs, rls) = (sql.emit_definers().expect("the definers compile"), sql.emit_rls().expect("the policies compile"));
    assert_eq!(rls.unsupported, [] as [String; 0]);
    let one = defs.iter().find(|f| f.name == "shelf_can_keeping").expect("the question of one shelf");
    assert!(one.body.contains("CASE demesne_present"), "one shelf is asked by the tags it has, and the named ones by the whole rule: {}", one.body);
    db.batch_execute(&format!(
        "DROP SCHEMA IF EXISTS {ROWS} CASCADE; DROP SCHEMA IF EXISTS {AUTH} CASCADE; CREATE SCHEMA {ROWS}; CREATE SCHEMA {AUTH};
         DO $$ BEGIN CREATE ROLE {CALLER} NOLOGIN; EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$;
         SET search_path = {ROWS};
         CREATE TABLE shelves (id text PRIMARY KEY, estate_id text, keeper_id text, state text, tags text[]);
         CREATE TABLE pages (id text PRIMARY KEY, estate_id text, shelf_id text);
         CREATE TABLE loose_pages (id text PRIMARY KEY, estate_id text, shelf_id text);
         INSERT INTO shelves VALUES ('anns', 'e1', 'ann', 'shut', NULL), ('bobs', 'e1', 'bob', 'shut', '{{b.1}}'), ('open', 'e1', NULL, 'open', '{{}}'),
           ('sealed', 'e1', 'dan', 'sealed', NULL), ('far', 'e2', 'bob', 'open', NULL),
           ('tagged', 'e1', NULL, 'tagged', '{{a.1}}'), ('crossed', 'e1', NULL, 'tagged', '{{b.1,a.2,a.1}}');
         INSERT INTO pages SELECT concat(s, n, 'e', e), 'e' || e, s FROM unnest(ARRAY['anns', 'bobs', 'open', 'sealed', 'far', 'gone', 'tagged', 'crossed', NULL]) s, generate_series(1, 2) n, generate_series(1, 2) e;
         INSERT INTO loose_pages SELECT * FROM pages;
         RESET search_path;"
    ))
    .expect("fresh schemas, tables and rows");
    for stmt in [demesne_emit_sql::definers_sql(&defs), rls.enablement_sql(), rls.policy_sql(CALLER)] {
        db.batch_execute(&stmt).unwrap_or_else(|e| panic!("apply: {e}\n{stmt}"));
    }
    db.batch_execute(&format!("GRANT USAGE ON SCHEMA {ROWS}, {AUTH} TO {CALLER}; GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA {ROWS} TO {CALLER}"))
        .expect("grants");
}

fn as_caller<'a>(db: &'a mut Client, claims: &str, named: &str) -> Transaction<'a> {
    let mut tx = db.transaction().expect("a transaction");
    tx.batch_execute(&format!("SET LOCAL ROLE {CALLER}; SET LOCAL search_path = {ROWS}")).expect("the caller role");
    tx.execute("SELECT set_config('request.jwt.claims', $1, true), set_config('request.shelves_named', $2, true)", &[&claims, &named]).expect("the settings");
    tx
}

fn read(tx: &mut Transaction<'_>, sql: &str) -> BTreeSet<String> {
    tx.query(sql, &[]).unwrap_or_else(|e| panic!("{sql}: {e}")).iter().map(|row| row.get(0)).collect()
}

fn answers(db: &mut Client, claims: &str, named: &str) -> Vec<BTreeSet<String>> {
    let mut out = Vec::new();
    for sql in READS {
        let mut tx = as_caller(db, claims, named);
        out.push(read(&mut tx, sql));
        tx.rollback().expect("rollback");
    }
    for shelf in SHELVES {
        let mut tx = as_caller(db, claims, named);
        let added = tx.execute("INSERT INTO pages VALUES ('new', 'e1', $1)", &[&shelf]).is_ok();
        tx.rollback().expect("rollback");
        out.push(added.then(|| shelf.to_string()).into_iter().collect());
    }
    out
}

fn connected(words: &str) -> (MutexGuard<'static, ()>, Client) {
    let alone = SCHEMA.lock().unwrap_or_else(PoisonError::into_inner);
    let url = std::env::var("DEMESNE_PG_URL").ok().filter(|v| !v.is_empty()).expect("set $DEMESNE_PG_URL to run the named-row checks against a live Postgres");
    let mut db = Client::connect(&url, NoTls).expect("connect to $DEMESNE_PG_URL");
    install(&mut db, words);
    (alone, db)
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn every_answer_is_the_one_given_without_the_words() {
    let (_alone, mut db) = connected("");
    let plain: Vec<_> = CALLERS.iter().map(|who| answers(&mut db, who, "")).collect();
    let (open, refused): (Vec<usize>, Vec<usize>) = (0..plain[0].len()).partition(|&question| plain.iter().any(|caller| !caller[question].is_empty()));
    assert_eq!(refused, [READS.len() + 4, READS.len() + 5], "nobody adds a page to another estate's shelf or to one that isn't there: {plain:#?}");
    for question in open {
        assert!(plain.iter().any(|caller| caller[question] != plain[0][question]), "question {question} tells no caller from another: {plain:#?}");
    }
    install(&mut db, ASKED);
    for (who, before) in CALLERS.iter().zip(&plain) {
        for named in NAMINGS {
            assert_eq!(&answers(&mut db, who, named), before, "{who} naming {named:?}");
        }
    }
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn the_named_rows_are_asked_once_a_statement_and_follow_the_claims() {
    let (_alone, mut db) = connected(ASKED);
    db.batch_execute(&format!(
        "DELETE FROM {ROWS}.pages; INSERT INTO {ROWS}.pages SELECT 'many' || n, 'e1', CASE WHEN n % 2 = 0 THEN 'anns' ELSE 'bobs' END FROM generate_series(1, 200) n; SET track_functions = 'all'"
    ))
    .expect("many rows, and calls counted");
    let calls = |tx: &mut Transaction<'_>, function: &str| -> i64 {
        tx.query_one("SELECT coalesce(sum(calls), 0)::bigint FROM pg_stat_xact_user_functions WHERE schemaname = $1 AND funcname = $2", &[&AUTH, &function])
            .expect("the calls")
            .get(0)
    };
    let count = "SELECT id FROM pages";
    let mut tx = as_caller(&mut db, CALLERS[0], r#"["anns","bobs"]"#);
    assert_eq!(read(&mut tx, count).len(), 100, "ann keeps one of the two shelves");
    assert_eq!((calls(&mut tx, NAMED), calls(&mut tx, "shelf_can_keeping")), (1, 0), "both shelves are named");
    assert_eq!(read(&mut tx, &format!("SELECT {AUTH}.{NAMED}()")), BTreeSet::from(["anns".to_string()]), "ann may read the open shelf too, and didn't name it");
    tx.execute("SELECT set_config('request.jwt.claims', $1, true)", &[&CALLERS[2]]).expect("other claims");
    assert_eq!(read(&mut tx, count).len(), 0, "the same ids named by a caller of another estate");
    tx.execute("SELECT set_config('request.jwt.claims', $1, true), set_config('request.shelves_named', '[\"anns\"]', true)", &[&CALLERS[0]])
        .expect("one named");
    let (together, alone) = (calls(&mut tx, NAMED), calls(&mut tx, "shelf_can_keeping"));
    assert_eq!(read(&mut tx, count).len(), 100, "the shelf that isn't named is asked row by row");
    assert_eq!((calls(&mut tx, NAMED) - together, calls(&mut tx, "shelf_can_keeping") - alone), (1, 100));
    tx.rollback().expect("rollback");
}
