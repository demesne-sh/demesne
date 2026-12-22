use postgres::{Client, NoTls};

const ROWS: &str = "demesne_missing_list_rows";
const AUTH: &str = "demesne_missing_list_auth";
const CALLER: &str = "demesne_missing_list_caller";

const MISSING: [&str; 4] = [
    r#"{"sub":"bea","estate_id":"e1","kind":"member"}"#,
    r#"{"sub":"bea","estate_id":"e1","kind":"member","were":null}"#,
    r#"{"sub":"bea","estate_id":"e1","kind":"member","were":[null]}"#,
    r#"{"estate_id":"e1","kind":"member"}"#,
];
const NOBODY_BEFORE: &str = r#"{"sub":"bea","estate_id":"e1","kind":"member","were":[]}"#;
const ONCE_ANN: &str = r#"{"sub":"bea","estate_id":"e1","kind":"member","were":["ann"]}"#;

const WRITES: [&str; 3] = [
    "INSERT INTO {table} SELECT 'new_' || id, estate_id, keeper_id, person_id FROM {rows} WHERE id = '{id}'",
    "UPDATE {table} SET estate_id = estate_id WHERE id = '{id}'",
    "DELETE FROM {table} WHERE id = '{id}'",
];

fn object(name: &str, rule: &str) -> String {
    format!(
        "object {name} {{
  table {name}s
  scoped estate
  relation keeper: member via keeper_id
  relation person: past_self via person_id
  permission view = {rule} @rls maps select
  permission make = {rule} @rls maps insert
  permission edit = {rule} @rls maps update
  permission remove = {rule} @rls maps delete
}}
"
    )
}

fn spec() -> String {
    format!(
        "definers schema \"{AUTH}\"
tables schema \"{ROWS}\"
topology {{ level estate }}
subject member {{ anchor estate; reach self; identifies sub; roles none }}
subject past_self {{ anchor estate; reach self; identifies were; roles none; transient set }}
{}{}",
        object("lent_note", "person"),
        object("kept_note", "keeper and not person"),
    )
}

fn connect() -> Client {
    let url = std::env::var("DEMESNE_PG_URL").ok().filter(|v| !v.is_empty()).expect("set $DEMESNE_PG_URL to ask a live Postgres");
    let mut db = Client::connect(&url, NoTls).expect("connect to $DEMESNE_PG_URL");
    let s = demesne_syntax::parse(&spec()).expect("the spec parses");
    demesne_emit_sql::validate(&s).expect("the spec validates");
    let sql = demesne_emit_sql::Sql::new(&s);
    let (defs, rls) = (sql.emit_definers().expect("the definers compile"), sql.emit_rls().expect("the policies compile"));
    db.batch_execute(&format!(
        "DROP SCHEMA IF EXISTS {ROWS} CASCADE; DROP SCHEMA IF EXISTS {AUTH} CASCADE; CREATE SCHEMA {ROWS}; CREATE SCHEMA {AUTH};
         DO $$ BEGIN CREATE ROLE {CALLER} NOLOGIN; EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$;
         SET search_path = {ROWS};
         CREATE TABLE offered (id text PRIMARY KEY, estate_id text, keeper_id text, person_id text);
         INSERT INTO offered VALUES ('ann', 'e1', 'bea', 'ann'), ('dan', 'e1', 'bea', 'dan'), ('nobody', 'e1', 'bea', NULL);
         CREATE TABLE lent_notes (LIKE offered INCLUDING ALL);
         CREATE TABLE kept_notes (LIKE offered INCLUDING ALL);
         INSERT INTO lent_notes SELECT * FROM offered;
         INSERT INTO kept_notes SELECT * FROM offered;"
    ))
    .expect("fresh schemas and tables");
    for stmt in [demesne_emit_sql::definers_sql(&defs), rls.enablement_sql(), rls.policy_sql(CALLER)] {
        db.batch_execute(&stmt).unwrap_or_else(|e| panic!("apply: {e}\n{stmt}"));
    }
    db.batch_execute(&format!(
        "GRANT USAGE ON SCHEMA {ROWS}, {AUTH} TO {CALLER}; GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA {ROWS} TO {CALLER}"
    ))
    .expect("the caller's grants");
    db
}

fn may(db: &mut Client, table: &str, statement: &str, claims: &str) -> Vec<&'static str> {
    ["ann", "dan", "nobody"]
        .into_iter()
        .filter(|id| {
            let mut tx = db.transaction().expect("a transaction");
            tx.execute("SELECT set_config('request.jwt.claims', $1, true)", &[&claims]).expect("the claims");
            tx.batch_execute(&format!("SET LOCAL ROLE {CALLER}")).expect("the caller's role");
            let asked = statement.replace("{table}", &format!("{ROWS}.{table}")).replace("{rows}", &format!("{ROWS}.offered")).replace("{id}", id);
            let touched = match tx.execute(asked.as_str(), &[]) {
                Ok(rows) => rows > 0,
                Err(e) => {
                    let refused = e.code().map(postgres::error::SqlState::code);
                    assert_eq!(refused, Some("42501"), "{asked} for {claims}: {e}");
                    false
                }
            };
            tx.rollback().expect("rollback");
            touched
        })
        .collect()
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_missing_list_admits_nobody_to_read_or_write() {
    let mut db = connect();
    let read = "SELECT id FROM {table} WHERE id = '{id}'";
    for statement in WRITES.into_iter().chain([read]) {
        for claims in MISSING {
            for table in ["lent_notes", "kept_notes"] {
                assert_eq!(may(&mut db, table, statement, claims), [] as [&str; 0], "{table}: {statement} for {claims}");
            }
        }
        assert_eq!(may(&mut db, "lent_notes", statement, NOBODY_BEFORE), [] as [&str; 0], "an empty list is nobody: {statement}");
        assert_eq!(may(&mut db, "lent_notes", statement, ONCE_ANN), ["ann"], "a list lets in whom it names: {statement}");
        assert_eq!(may(&mut db, "kept_notes", statement, NOBODY_BEFORE), ["ann", "dan", "nobody"], "an empty list excludes nobody: {statement}");
        assert_eq!(may(&mut db, "kept_notes", statement, ONCE_ANN), ["dan", "nobody"], "a list excludes whom it names: {statement}");
    }
}
