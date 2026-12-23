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
  projection addresses_here(id text) = @within(estate) and @listed(people_here, person_id)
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
        "DROP SCHEMA IF EXISTS demesne_listed_rows CASCADE; DROP SCHEMA IF EXISTS demesne_listed_auth CASCADE;
         CREATE SCHEMA demesne_listed_rows; CREATE SCHEMA demesne_listed_auth;
         DO $$ BEGIN CREATE ROLE {CALLER} NOLOGIN; EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$;
         DO $$ BEGIN CREATE ROLE authenticated NOLOGIN; EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$;
         SET search_path = demesne_listed_rows;
         CREATE TABLE people (id text PRIMARY KEY, estate_id text, hidden text);
         CREATE TABLE addresses (id text PRIMARY KEY, estate_id text, person_id text);
         INSERT INTO people VALUES ('ann', 'e1', 'no'), ('bob', 'e1', 'yes'), ('cid', 'e2', 'no');
         INSERT INTO addresses VALUES ('a1', 'e1', 'ann'), ('a2', 'e1', 'bob'), ('a3', 'e1', 'cid'), ('a4', 'e1', NULL), ('a5', 'e2', 'cid');"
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
