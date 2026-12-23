use postgres::{Client, NoTls};

const ROWS: &str = "demesne_two_parents_rows";
const AUTH: &str = "demesne_two_parents_auth";
const CALLER: &str = "demesne_two_parents_caller";

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_caller_under_either_parent_reads_only_the_rows_the_rule_admits() {
    let url = std::env::var("DEMESNE_PG_URL").ok().filter(|v| !v.is_empty()).expect("set $DEMESNE_PG_URL to run the checks against a live Postgres");
    let mut db = Client::connect(&url, NoTls).expect("connect to $DEMESNE_PG_URL");
    let src = format!(
        "definers schema \"{AUTH}\"\ntables schema \"{ROWS}\"\ntopology {{ level estate level crew parent estate level club parent estate level room parents crew, club }}\nsubject member {{ anchor estate; reach self; identifies sub; roles none; binds owner }}\nobject note {{\n  table notes\n  scoped estate > crew > club > room\n  relation owner: member via owner_id\n  permission view = owner @rls maps select\n}}\n"
    );
    let s = demesne_syntax::parse(&src).expect("the spec parses");
    demesne_emit_sql::validate(&s).expect("the spec validates");
    let sql = demesne_emit_sql::Sql::new(&s);
    let rls = sql.emit_rls().expect("the policies compile");
    db.batch_execute(&format!(
        "DROP SCHEMA IF EXISTS {ROWS} CASCADE; DROP SCHEMA IF EXISTS {AUTH} CASCADE; CREATE SCHEMA {ROWS}; CREATE SCHEMA {AUTH};
         DO $$ BEGIN CREATE ROLE {CALLER} NOLOGIN; EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$;
         CREATE TABLE {ROWS}.notes (id text PRIMARY KEY, estate_id text, crew_id text, club_id text, room_id text, owner_id text);
         INSERT INTO {ROWS}.notes VALUES ('own', 'e1', 'c1', 'k1', 'r1', 'ann'), ('other', 'e1', 'c1', 'k1', 'r1', 'bob');
         GRANT USAGE ON SCHEMA {ROWS}, {AUTH} TO {CALLER}; GRANT SELECT ON {ROWS}.notes TO {CALLER};"
    ))
    .expect("fresh schemas and rows");
    for stmt in [demesne_emit_sql::definers_sql(&sql.emit_definers().expect("the definers compile")), rls.enablement_sql(), rls.policy_sql(CALLER)] {
        db.batch_execute(&stmt).expect("apply");
    }
    for (parents, want) in
        [("\"crew_id\":\"c1\"", "own"), ("\"club_id\":\"k1\"", "own"), ("\"crew_id\":\"c1\",\"club_id\":\"k1\"", "own"), ("\"crew_id\":\"c2\"", "")]
    {
        let mut tx = db.transaction().expect("a transaction");
        tx.batch_execute(&format!("SET LOCAL ROLE {CALLER}")).expect("the caller role");
        let claims = format!("{{\"sub\":\"ann\",\"estate_id\":\"e1\",\"room_id\":\"r1\",{parents}}}");
        tx.execute("SELECT set_config('request.jwt.claims', $1, true)", &[&claims]).expect("the claims");
        let read = format!("SELECT coalesce(string_agg(id, ',' ORDER BY id), '') FROM {ROWS}.notes");
        let got: String = tx.query_one(&read, &[]).expect("the read").get(0);
        tx.rollback().expect("rollback");
        assert_eq!(got, want, "a caller with {parents}");
    }
    db.batch_execute(&format!("DROP SCHEMA {ROWS} CASCADE; DROP SCHEMA {AUTH} CASCADE;")).expect("drop the schemas");
}
