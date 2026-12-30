use postgres::{Client, NoTls};

const ROWS: &str = "demesne_text_rows";
const AUTH: &str = "demesne_text_auth";
const CALLER: &str = "demesne_text_caller";

const SPEC: &str = r#"topology { level estate }
subject member { anchor estate; reach self; identifies sub; roles none }
object doc {
  table docs
  scoped estate
  permission view = @scoped and @row(state, "open") @rls maps select
  projection starting(id text) given (word text, lang text) where words starts word in lang = @within(estate) and @claim("act", "search")
  projection starting_plain(id text) given (word text) where words starts word in "simple" = @within(estate) and @claim("act", "search")
  projection close_to(id text) given (word text) where body near word = @within(estate) and @claim("act", "search")
  projection either(id text) given (word text, title text) where (words starts word in "simple" or body near word or name = title) = @within(estate) and @claim("act", "search")
}
"#;

const SEARCHING: &str = r#"{"sub":"ann","estate_id":"e1","act":"search"}"#;

fn connect() -> Client {
    let url = std::env::var("DEMESNE_PG_URL").ok().filter(|v| !v.is_empty()).expect("set $DEMESNE_PG_URL to run the text checks against a live Postgres");
    let mut db = Client::connect(&url, NoTls).expect("connect to $DEMESNE_PG_URL");
    db.batch_execute("CREATE EXTENSION IF NOT EXISTS pg_trgm").expect("the database $DEMESNE_PG_URL names must have pg_trgm available");
    let trigrams: String =
        db.query_one("SELECT extnamespace::regnamespace::text FROM pg_extension WHERE extname = 'pg_trgm'", &[]).expect("the extension's schema").get(0);
    let header = format!("definers schema \"{AUTH}\"\ntables schema \"{ROWS}\"\nextension pg_trgm schema \"{trigrams}\"\n");
    let s = demesne_syntax::parse(&format!("{header}{SPEC}")).expect("the spec parses");
    demesne_emit_sql::validate(&s).expect("the spec validates");
    let sql = demesne_emit_sql::Sql::new(&s);
    let (defs, rls) = (sql.emit_definers().expect("the definers compile"), sql.emit_rls().expect("the policies compile"));
    db.batch_execute(&format!(
        "SELECT pg_advisory_lock(hashtext('{ROWS}')); DROP SCHEMA IF EXISTS {ROWS} CASCADE; DROP SCHEMA IF EXISTS {AUTH} CASCADE; CREATE SCHEMA {ROWS}; CREATE SCHEMA {AUTH};
         DO $$ BEGIN CREATE ROLE {CALLER} NOLOGIN; EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$;
         CREATE TABLE {ROWS}.docs (id text PRIMARY KEY, estate_id text, state text, name text, body text, words tsvector);"
    ))
    .expect("fresh schemas and a table");
    for stmt in [demesne_emit_sql::definers_sql(&defs), rls.enablement_sql(), rls.policy_sql(CALLER)] {
        db.batch_execute(&stmt).unwrap_or_else(|e| panic!("apply: {e}\n{stmt}"));
    }
    db.batch_execute(&format!(
        "GRANT USAGE ON SCHEMA {ROWS}, {AUTH} TO {CALLER};
         INSERT INTO {ROWS}.docs SELECT 'x' || i, 'e1', 'open', 'n' || i, md5(i::text), to_tsvector('simple', md5(i::text)) FROM generate_series(1, 20000) i;
         INSERT INTO {ROWS}.docs SELECT v.id, v.estate, v.state, v.id, v.body, to_tsvector('simple', v.body)
           FROM (VALUES ('a', 'e1', 'open', 'zebra running'), ('b', 'e1', 'shut', 'two zebras'), ('c', 'e2', 'open', 'zebra'), ('d', 'e1', 'open', NULL),
                        ('q', 'e1', 'open', 'it''s o''clock')) v(id, estate, state, body);
         CREATE INDEX docs_words ON {ROWS}.docs USING gin (words); CREATE INDEX docs_body ON {ROWS}.docs USING gin (body {trigrams}.gin_trgm_ops);
         CREATE INDEX docs_name ON {ROWS}.docs (name); ANALYZE {ROWS}.docs;"
    ))
    .expect("grants and rows");
    db
}

type Case<'a> = (&'a str, &'a str, &'a str, &'a [Option<&'a str>], &'a [&'a str]);

fn answers(db: &mut Client, claims: &str, projection: &str, values: &[Option<&str>]) -> Vec<String> {
    let mut tx = db.transaction().expect("a transaction");
    tx.batch_execute(&format!("SET LOCAL ROLE {CALLER}")).expect("the caller role");
    tx.execute("SELECT set_config('request.jwt.claims', $1, true)", &[&claims]).expect("the claims");
    let slots: Vec<String> = (1..=values.len()).map(|i| format!("${i}")).collect();
    let params: Vec<&(dyn postgres::types::ToSql + Sync)> = values.iter().map(|v| v as &(dyn postgres::types::ToSql + Sync)).collect();
    let rows = tx
        .query(&format!("SELECT id FROM {AUTH}.{projection}({}) ORDER BY id", slots.join(", ")), &params)
        .unwrap_or_else(|e| panic!("{projection} {values:?}: {e:?}"));
    tx.rollback().expect("rollback");
    rows.iter().map(|r| r.get(0)).collect()
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_text_test_finds_words_by_their_beginning_or_nearness_and_the_rule_still_decides() {
    let mut db = connect();
    let elsewhere = r#"{"sub":"ann","estate_id":"e2","act":"search"}"#;
    let refused = r#"{"sub":"ann","estate_id":"e1","act":"count"}"#;
    let cases: [Case; 15] = [
        ("a word's beginning, hidden rows too", SEARCHING, "starting", &[Some("zeb"), Some("simple")], &["a", "b"]),
        ("a language that stems", SEARCHING, "starting", &[Some("running"), Some("english")], &["a"]),
        ("the same word unstemmed misses", SEARCHING, "starting", &[Some("runs"), Some("simple")], &[]),
        ("a language named in the spec", SEARCHING, "starting_plain", &[Some("zeb")], &["a", "b"]),
        ("words in their order", SEARCHING, "starting_plain", &[Some("two zeb")], &["b"]),
        ("another estate's request", elsewhere, "starting_plain", &[Some("zeb")], &["c"]),
        ("a request the rule refuses", refused, "starting_plain", &[Some("zeb")], &[]),
        ("a misspelt word", SEARCHING, "close_to", &[Some("zebbra")], &["a"]),
        ("a word near another, hidden rows too", SEARCHING, "close_to", &[Some("zebra")], &["a", "b"]),
        ("a misspelt word the rule refuses", refused, "close_to", &[Some("zebbra")], &[]),
        ("no word", SEARCHING, "close_to", &[None], &[]),
        ("either test, by the first", SEARCHING, "either", &[Some("zebr"), Some("none")], &["a", "b"]),
        ("either test, by the last alone", SEARCHING, "either", &[None, Some("d")], &["d"]),
        ("either test, by none", SEARCHING, "either", &[Some("qqqq"), None], &[]),
        ("either test, the rule refusing", refused, "either", &[Some("zebr"), Some("d")], &[]),
    ];
    for (what, claims, projection, values, want) in cases {
        assert_eq!(answers(&mut db, claims, projection, values), want, "{what}: {projection} {values:?}");
    }
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_sign_of_the_query_language_in_a_word_is_only_a_character() {
    let mut db = connect();
    for word in ["", " ", "'", "''", "\\", "\\'", "zeb'", "zeb\\", "&", "|", "!", "!qqqq", "(", ")", ":*", ":", "<->", "zeb & | qqqq", "zeb | qqqq", "qqqq:*A"]
    {
        let got = answers(&mut db, SEARCHING, "starting_plain", &[Some(word)]);
        let want: &[&str] = if ["zeb'", "zeb\\"].contains(&word) { &["a", "b"] } else { &[] };
        assert_eq!(got, want, "{word:?}");
    }
    assert_eq!(answers(&mut db, SEARCHING, "starting_plain", &[None]), Vec::<String>::new(), "no word");
    assert_eq!(answers(&mut db, SEARCHING, "starting_plain", &[Some("it's")]), ["q"], "an apostrophe inside a word");
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn an_index_finds_the_rows_of_a_text_test() {
    let mut db = connect();
    for (projection, values, indexes) in [
        ("starting", vec![Some("zeb"), Some("simple")], vec!["docs_words"]),
        ("starting_plain", vec![Some("zeb")], vec!["docs_words"]),
        ("close_to", vec![Some("zebbra")], vec!["docs_body"]),
        ("either", vec![Some("zebra"), Some("d")], vec!["docs_words", "docs_body", "docs_name"]),
    ] {
        let before: Vec<i64> = indexes.iter().map(|i| scans(&mut db, i)).collect();
        for _ in 0..3 {
            answers(&mut db, SEARCHING, projection, &values);
        }
        for (index, before) in indexes.iter().zip(before) {
            assert!(scans(&mut db, index) >= before + 3, "{projection} finds its rows by {index}");
        }
    }
}

fn scans(db: &mut Client, index: &str) -> i64 {
    db.batch_execute("SELECT pg_stat_force_next_flush()").expect("the statistics are written");
    db.query_one("SELECT COALESCE(pg_stat_get_numscans($1::text::regclass), 0)", &[&format!("{ROWS}.{index}")]).expect("the index's scans").get(0)
}
