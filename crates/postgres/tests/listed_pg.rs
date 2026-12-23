use postgres::{Client, NoTls};

const CALLER: &str = "demesne_listed_caller";

const SPEC: &str = r#"definers schema "demesne_listed_auth"
tables schema "demesne_listed_rows"
topology { level estate }
subject member { anchor estate; reach self; identifies sub; roles none }
object person {
  table people
  scoped estate
  permission view = @scoped and @row(hidden, "no") @rls maps select
  projection people_here(id text) = @within(estate) and @row(hidden, "no")
}
object address {
  table addresses
  scoped estate
  permission view = @scoped @rls maps select
  require select = @listed(people_here, person_id)
  projection addresses_noting(id text) = @within(estate) and @row(note contains claim thing)
  projection addresses_here(id text) = @within(estate) and @listed(people_here, person_id)
}
"#;

/// Both tests make the same schemas, so each holds the lock until its connection ends.
fn connect() -> Client {
    let url = std::env::var("DEMESNE_PG_URL").expect("DEMESNE_PG_URL names a scratch database");
    let mut db = Client::connect(&url, NoTls).expect("connect");
    db.batch_execute("SELECT pg_advisory_lock(55941)").expect("one test at a time");
    db
}

fn install(db: &mut Client) {
    let s = demesne_syntax::parse(SPEC).expect("the spec parses");
    demesne_emit_sql::validate(&s).expect("the spec validates");
    let sql = demesne_emit_sql::Sql::new(&s);
    let (defs, rls) = (sql.emit_definers().expect("the functions compile"), sql.emit_rls().expect("the policies compile"));
    db.batch_execute(&format!(
        r#"DROP SCHEMA IF EXISTS demesne_listed_rows CASCADE; DROP SCHEMA IF EXISTS demesne_listed_auth CASCADE;
         CREATE SCHEMA demesne_listed_rows; CREATE SCHEMA demesne_listed_auth;
         DO $$ BEGIN CREATE ROLE {CALLER} NOLOGIN; EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$;
         DO $$ BEGIN CREATE ROLE authenticated NOLOGIN; EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$;
         SET search_path = demesne_listed_rows;
         CREATE TABLE people (id text PRIMARY KEY, estate_id text, hidden text);
         CREATE TABLE addresses (id text PRIMARY KEY, estate_id text, person_id text, note jsonb);
         INSERT INTO people VALUES ('ann', 'e1', 'no'), ('bob', 'e1', 'yes'), ('cid', 'e2', 'no');
         INSERT INTO addresses VALUES ('a1', 'e1', 'ann', '{{"in": [{{"of": "thing_1"}}]}}'), ('a2', 'e1', 'bob', '"%"'), ('a3', 'e1', 'cid', NULL), ('a4', 'e1', NULL, '"see thing_1 here"'), ('a5', 'e2', 'cid', '"thing_1"');"#
    ))
    .expect("fresh schemas and tables");
    for stmt in [demesne_emit_sql::definers_sql(&defs), rls.enablement_sql(), rls.policy_sql(CALLER)] {
        db.batch_execute(&stmt).unwrap_or_else(|e| panic!("{e:?}\n{stmt}"));
    }
    db.batch_execute(&format!(
        "GRANT authenticated TO {CALLER}; GRANT USAGE ON SCHEMA demesne_listed_rows, demesne_listed_auth TO authenticated;
         GRANT SELECT ON people, addresses TO authenticated;"
    ))
    .expect("the caller's grants");
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_row_is_shown_only_where_the_other_projection_lists_what_it_belongs_to() {
    let mut db = connect();
    install(&mut db);
    for (claims, want) in [(r#"{"sub":"ann","estate_id":"e1"}"#, vec!["a1"]), (r#"{"sub":"ann","estate_id":"e2"}"#, vec!["a5"]), (r#"{"sub":"ann"}"#, vec![])] {
        db.batch_execute(&format!(
            "RESET ROLE; SET search_path = demesne_listed_rows; SELECT set_config('request.jwt.claims', '{claims}', false); SET ROLE {CALLER};"
        ))
        .expect("the caller stands");
        for sql in ["SELECT id FROM demesne_listed_auth.addresses_here() ORDER BY id", "SELECT id FROM addresses ORDER BY id"] {
            let got: Vec<String> = db.query(sql, &[]).expect("the rows read").iter().map(|r| r.get(0)).collect();
            assert_eq!(got, want, "{claims}: {sql}");
        }
    }
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_column_is_searched_for_the_claim_and_an_empty_claim_finds_nothing() {
    let mut db = connect();
    install(&mut db);
    for (thing, want) in [
        (r#","thing":"thing_1""#, vec!["a1", "a4"]),
        (r#","thing":"%""#, vec!["a2"]),
        (r#","thing":"thing_2""#, vec![]),
        (r#","thing":"""#, vec![]),
        ("", vec![]),
    ] {
        db.batch_execute(&format!(
            "RESET ROLE; SELECT set_config('request.jwt.claims', '{{\"sub\":\"ann\",\"estate_id\":\"e1\"{thing}}}', false); SET ROLE {CALLER};"
        ))
        .expect("the caller stands");
        let rows = db.query("SELECT id FROM demesne_listed_auth.addresses_noting() ORDER BY id", &[]).expect("the rows read");
        let got: Vec<String> = rows.iter().map(|r| r.get(0)).collect();
        assert_eq!(got, want, "{thing}");
    }
}
