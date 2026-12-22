use postgres::{Client, NoTls};

const ROWS: &str = "demesne_given_rows";
const AUTH: &str = "demesne_given_auth";
const CALLER: &str = "demesne_given_caller";

const SPEC: &str = r#"topology { level estate }
subject member { anchor estate; reach self; identifies sub; roles none }
external predicate words_match(tsvector, text)
object doc {
  table docs
  scoped estate
  permission view = @scoped and @row(state, "open") @rls maps select
  projection naming_topic(id text) given (topic text) where topic_ids holds topic = @within(estate) and @claim("act", "count")
  projection of_state(id text) given (topic text, state text) where topic_ids holds topic and state = state = @within(estate) and @claim("act", "count")
  projection found(id text) given (word text) where words_match(words, word) = @within(estate) and @claim("act", "search")
  projection in_my_topic(id text) = @within(estate) and @row(topic_ids holds claim topic)
}
"#;

fn connect() -> Client {
    let url = std::env::var("DEMESNE_PG_URL").ok().filter(|v| !v.is_empty()).expect("set $DEMESNE_PG_URL to run the value checks against a live Postgres");
    let mut db = Client::connect(&url, NoTls).expect("connect to $DEMESNE_PG_URL");
    let s = demesne_syntax::parse(&format!("definers schema \"{AUTH}\"\ntables schema \"{ROWS}\"\n{SPEC}")).expect("the spec parses");
    demesne_emit_sql::validate(&s).expect("the spec validates");
    let sql = demesne_emit_sql::Sql::new(&s);
    let (defs, rls) = (sql.emit_definers().expect("the definers compile"), sql.emit_rls().expect("the policies compile"));
    db.batch_execute(&format!(
        "DROP SCHEMA IF EXISTS {ROWS} CASCADE; DROP SCHEMA IF EXISTS {AUTH} CASCADE; CREATE SCHEMA {ROWS}; CREATE SCHEMA {AUTH};
         DO $$ BEGIN CREATE ROLE {CALLER} NOLOGIN; EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$;
         CREATE TABLE {ROWS}.docs (id text PRIMARY KEY, estate_id text, state text, topic_ids text[], words tsvector);
         CREATE FUNCTION {AUTH}.words_match(w tsvector, q text) RETURNS boolean LANGUAGE sql STABLE AS $$ SELECT w @@ to_tsquery('simple'::regconfig, q || ':*') $$;"
    ))
    .expect("fresh schemas and tables");
    for stmt in [demesne_emit_sql::definers_sql(&defs), rls.enablement_sql(), rls.policy_sql(CALLER)] {
        db.batch_execute(&stmt).unwrap_or_else(|e| panic!("apply: {e}\n{stmt}"));
    }
    db.batch_execute(&format!(
        "GRANT USAGE ON SCHEMA {ROWS}, {AUTH} TO {CALLER};
         INSERT INTO {ROWS}.docs SELECT 'x' || i, 'e1', 'open', ARRAY['t' || i % 500], to_tsvector('simple', 'filler' || i % 500) FROM generate_series(1, 20000) i;
         INSERT INTO {ROWS}.docs VALUES ('a', 'e1', 'open', '{{rare,other}}', 'zebra'), ('b', 'e1', 'shut', '{{rare}}', 'zebras'), ('c', 'e2', 'open', '{{rare}}', 'zebra'), ('d', 'e1', 'open', NULL, NULL);
         CREATE INDEX docs_topics ON {ROWS}.docs USING gin (topic_ids); CREATE INDEX docs_words ON {ROWS}.docs USING gin (words); ANALYZE {ROWS}.docs;"
    ))
    .expect("grants and rows");
    db
}

fn answers(db: &mut Client, claims: &str, call: &str) -> Vec<String> {
    let mut tx = db.transaction().expect("a transaction");
    tx.batch_execute(&format!("SET LOCAL ROLE {CALLER}")).expect("the caller role");
    tx.execute("SELECT set_config('request.jwt.claims', $1, true)", &[&claims]).expect("the claims");
    let rows = tx.query(&format!("SELECT id FROM {AUTH}.{call} ORDER BY id"), &[]).unwrap_or_else(|e| panic!("{call}: {e}"));
    tx.rollback().expect("rollback");
    rows.iter().map(|r| r.get(0)).collect()
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_value_narrows_a_projection_whose_rule_still_decides_and_an_index_finds_the_rows() {
    let mut db = connect();
    let counting = r#"{"sub":"ann","estate_id":"e1","act":"count"}"#;
    let searching = r#"{"sub":"ann","estate_id":"e1","act":"search"}"#;
    let cases: [(&str, &str, &str, &[&str]); 11] = [
        ("rows of the estate naming the value, hidden ones too", counting, "naming_topic('rare')", &["a", "b"]),
        ("a value no row names", counting, "naming_topic('none')", &[]),
        ("no value", counting, "naming_topic(NULL)", &[]),
        ("a request the rule refuses", searching, "naming_topic('rare')", &[]),
        ("another estate's request", r#"{"sub":"ann","estate_id":"e2","act":"count"}"#, "naming_topic('rare')", &["c"]),
        ("two values, both matched", counting, "of_state('rare', 'shut')", &["b"]),
        ("a value written as SQL", counting, "naming_topic('rare''] OR true --')", &[]),
        ("a declared predicate", searching, "found('zeb')", &["a", "b"]),
        ("a declared predicate the rule refuses", counting, "found('zeb')", &[]),
        ("an array that holds the claim", r#"{"sub":"ann","estate_id":"e1","topic":"rare"}"#, "in_my_topic()", &["a", "b"]),
        ("an array and no claim", counting, "in_my_topic()", &[]),
    ];
    for (what, claims, call, want) in cases {
        assert_eq!(answers(&mut db, claims, call), want, "{what}: {call}");
    }

    for (call, claims, index) in [
        ("naming_topic('rare')", counting, "docs_topics"),
        ("found('zeb')", searching, "docs_words"),
        ("in_my_topic()", r#"{"sub":"ann","estate_id":"e1","topic":"rare"}"#, "docs_topics"),
    ] {
        let before = scans(&mut db, index);
        for _ in 0..3 {
            answers(&mut db, claims, call);
        }
        assert!(scans(&mut db, index) >= before + 3, "{call} finds its rows by {index}");
    }
}

fn scans(db: &mut Client, index: &str) -> i64 {
    db.batch_execute("SELECT pg_stat_force_next_flush()").expect("the statistics are written");
    db.query_one("SELECT COALESCE(pg_stat_get_numscans($1::text::regclass), 0)", &[&format!("{ROWS}.{index}")]).expect("the index's scans").get(0)
}
