use postgres::{Client, NoTls, Transaction};
use std::collections::BTreeSet;
use std::sync::{Mutex, MutexGuard, PoisonError};

const ROWS: &str = "demesne_together_rows";
const AUTH: &str = "demesne_together_auth";
const CALLER: &str = "demesne_together_caller";
const ASKED: &str = " asked together in setting shelves_named";
const BOTH: &str = " asked once at claim shelf_written and together in setting shelves_named";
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
object shelf_key {
  table shelf_keys
  pk (shelf_id, field_id)
  scoped estate
  relation shelf: member via object shelf->keeping on shelf_id
  permission view = @scoped and shelf @rls maps select
  projection by_key(shelf_id text) given (field text) where field_id = field through shelf window by key bytea, shelf_id text = @within(estate)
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
        "SELECT pg_advisory_lock(hashtext('{ROWS}')); DROP SCHEMA IF EXISTS {ROWS} CASCADE; DROP SCHEMA IF EXISTS {AUTH} CASCADE; CREATE SCHEMA {ROWS}; CREATE SCHEMA {AUTH};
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
         CREATE TABLE shelf_keys (shelf_id text, field_id text, estate_id text, key bytea, PRIMARY KEY (shelf_id, field_id));
         INSERT INTO shelf_keys SELECT s, f, CASE WHEN s = 'far' THEN 'e2' ELSE 'e1' END, convert_to(substr(md5(s || f), 1, 1), 'UTF8') FROM unnest(ARRAY['anns', 'bobs', 'open', 'sealed', 'far', 'gone', 'tagged', 'crossed']) s, unnest(ARRAY['size', 'name']) f;
         UPDATE shelf_keys SET key = 'same' WHERE field_id = 'size' AND shelf_id IN ('anns', 'open', 'tagged');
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
    install(&mut db, BOTH);
    for (who, before) in CALLERS.iter().zip(&plain) {
        for written in ["", "anns", "bobs", "far", "gone"] {
            let claims = who.replacen('{', &format!(r#"{{"shelf_written":"{written}"{}"#, if *who == "{}" { "" } else { "," }), 1);
            for named in NAMINGS {
                assert_eq!(&answers(&mut db, &claims, named), before, "{claims} naming {named:?}");
            }
        }
    }
}

fn told(db: &mut Client, claims: &str, named: &str, mode: &str) -> Vec<Option<BTreeSet<String>>> {
    let mut out = Vec::new();
    let mut tx = as_caller(db, claims, named);
    tx.batch_execute(&format!("SET LOCAL plan_cache_mode = {mode}")).expect("the plan mode");
    let kept = tx.prepare("SELECT id FROM pages").expect("a statement kept");
    let ask = |tx: &mut Transaction<'_>, who: &str| -> Option<BTreeSet<String>> {
        tx.execute("SELECT set_config('request.jwt.claims', $1, true)", &[&who]).expect("the claims");
        Some(tx.query(&kept, &[]).expect("the kept statement").iter().map(|row| row.get(0)).collect())
    };
    for _ in 0..4 {
        out.push(ask(&mut tx, claims));
        out.push(ask(&mut tx, CALLERS[1]));
    }
    tx.batch_execute("RESET ROLE; UPDATE shelves SET keeper_id = 'bob', state = 'shut' WHERE id IN ('anns', 'open')").expect("two shelves withdrawn");
    tx.batch_execute(&format!("SET LOCAL ROLE {CALLER}")).expect("the caller role");
    out.push(ask(&mut tx, CALLERS[1]));
    out.push(ask(&mut tx, claims));
    for sql in [
        "SELECT id FROM pages FOR UPDATE",
        "UPDATE pages SET shelf_id = 'bobs' WHERE shelf_id = 'sealed' RETURNING id",
        "UPDATE pages SET shelf_id = 'sealed' WHERE shelf_id = 'bobs' RETURNING id",
        "INSERT INTO pages VALUES ('mine', 'e1', 'anns') RETURNING id",
    ] {
        let mut one = tx.transaction().expect("a savepoint");
        let rows = one.query(sql, &[]).ok().map(|rows| rows.iter().map(|row| row.get(0)).collect());
        if rows.is_some() {
            one.commit().expect("kept for the next question");
        } else {
            one.rollback().expect("refused");
        }
        out.push(rows);
        out.push(ask(&mut tx, claims));
    }
    tx.rollback().expect("rollback");
    out
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_kept_statement_and_a_shelf_withdrawn_or_written_in_the_same_transaction_are_told_as_without_the_words() {
    let (_alone, mut db) = connected("");
    let modes = ["auto", "force_generic_plan"];
    let plain: Vec<_> = CALLERS.iter().map(|who| told(&mut db, who, "", "auto")).collect();
    assert_ne!(plain[0][6], plain[0][9], "ann loses the shelves withdrawn");
    assert_ne!(plain[1][7], plain[1][8], "bob is given them");
    for question in [10, 12, 14, 16] {
        assert!(plain.iter().any(|caller| caller[question] != plain[0][question]), "question {question} tells no caller from another: {plain:#?}");
    }
    for words in [ASKED, BOTH] {
        install(&mut db, words);
        for (who, before) in CALLERS.iter().zip(&plain) {
            for (named, mode) in NAMINGS.into_iter().flat_map(|named| modes.map(|mode| (named, mode))) {
                assert_eq!(&told(&mut db, who, named, mode), before, "{who} naming {named:?}, {mode}, with{words}");
            }
        }
    }
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_borrow_asked_both_ways_asks_the_claim_s_row_once_and_the_named_together() {
    let (_alone, mut db) = connected(BOTH);
    db.batch_execute(&format!(
        "DELETE FROM {ROWS}.pages; INSERT INTO {ROWS}.pages SELECT 'many' || n, 'e1', (ARRAY['anns', 'bobs', 'open'])[1 + n % 3] FROM generate_series(1, 300) n; SET track_functions = 'all'"
    ))
    .expect("many rows, and calls counted");
    for (written, named, together, alone) in
        [("anns", r#"["bobs","open"]"#, 1, 1), ("anns", "", 0, 201), ("", r#"["anns","bobs","open"]"#, 1, 0), ("", "", 0, 300)]
    {
        let calls = |tx: &mut Transaction<'_>| -> [i64; 2] {
            [NAMED, "shelf_can_keeping"].map(|function| {
                tx.query_one(
                    "SELECT coalesce(sum(calls), 0)::bigint FROM pg_stat_xact_user_functions WHERE schemaname = $1 AND funcname = $2",
                    &[&AUTH, &function],
                )
                .expect("the calls")
                .get(0)
            })
        };
        let mut tx = as_caller(&mut db, &format!(r#"{{"sub":"ann","estate_id":"e1","shelf_written":"{written}"}}"#), named);
        let before = calls(&mut tx);
        assert_eq!(read(&mut tx, "SELECT id FROM pages").len(), 200, "ann keeps one shelf and one is open, with {written:?} written and {named:?} named");
        let after = calls(&mut tx);
        assert_eq!([after[0] - before[0], after[1] - before[1]], [together, alone], "with {written:?} written and {named:?} named");
        tx.rollback().expect("rollback");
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

type Place = (Option<Vec<u8>>, Option<String>);

fn window(tx: &mut Transaction<'_>, function: &str, field: &str, (key, id): &Place, most: i32) -> (Vec<String>, bool, Place) {
    let row = tx
        .query_one(&format!("SELECT ids, ended, stopped_key, stopped_shelf_id FROM {AUTH}.{function}($1, $2, $3, $4)"), &[&field, key, id, &most])
        .unwrap_or_else(|e| panic!("{function}: {e}"));
    (row.get(0), row.get(1), (row.get(2), row.get(3)))
}

fn walked(tx: &mut Transaction<'_>, function: &str, field: &str, most: i32) -> Vec<String> {
    let (mut found, mut from) = (Vec::new(), (None, None));
    for _ in 0..20 {
        let (ids, ended, stopped) = window(tx, function, field, &from, most);
        assert_eq!(ended, stopped == (None, None), "a window says where it stopped or that it ended");
        found.extend(ids);
        if ended {
            return found;
        }
        from = stopped;
    }
    panic!("{function} of {field}, {most} at a time, never ends");
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_window_through_a_borrow_answers_in_order_what_the_rows_own_rule_lets_in() {
    let (_alone, mut db) = connected("");
    let mut seen = BTreeSet::new();
    for who in CALLERS {
        for (field, function, order) in [
            ("size", "by_key", "key, shelf_id"),
            ("size", "by_key_back", "key DESC, shelf_id DESC"),
            ("name", "by_key", "key, shelf_id"),
            ("none", "by_key", "key, shelf_id"),
        ] {
            let mut tx = as_caller(&mut db, who, "");
            let want: Vec<String> = tx
                .query(&format!("SELECT shelf_id FROM shelf_keys WHERE field_id = $1 ORDER BY {order}"), &[&field])
                .expect("the rows' own rule")
                .iter()
                .map(|row| row.get(0))
                .collect();
            seen.insert(want.len());
            for most in [1, 2, 3, 50] {
                assert_eq!(walked(&mut tx, function, field, most), want, "{who} {field} {function} {most} at a time");
            }
            tx.rollback().expect("rollback");
        }
    }
    assert!(seen.len() > 2, "the callers read different numbers of shelves: {seen:?}");
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_window_through_a_borrow_stops_after_the_rows_asked_for_though_none_is_shown() {
    let (_alone, mut db) = connected("");
    db.batch_execute(&format!(
        "INSERT INTO {ROWS}.shelves SELECT 'shut' || lpad(n::text, 4, '0'), 'e1', 'dan', 'shut', NULL FROM generate_series(1, 3000) n;
         INSERT INTO {ROWS}.shelf_keys SELECT id, 'many', 'e1', convert_to(id, 'UTF8') FROM {ROWS}.shelves WHERE id LIKE 'shut%';
         INSERT INTO {ROWS}.shelf_keys VALUES ('anns', 'many', 'e1', 'zz')"
    ))
    .expect("shelves nobody but their keeper reads");
    let mut tx = as_caller(&mut db, CALLERS[0], "");
    let first = window(&mut tx, "by_key", "many", &(None, None), 1000);
    assert_eq!(first, (vec![], false, (Some(b"shut1000".to_vec()), Some("shut1000".into()))), "it looked at a thousand and says where it stopped");
    let last = window(&mut tx, "by_key", "many", &(Some(b"shut3000".to_vec()), Some("shut3000".into())), 1000);
    assert_eq!(last, (vec!["anns".into()], true, (None, None)));
    tx.rollback().expect("rollback");
}
