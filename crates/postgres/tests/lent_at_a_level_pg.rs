use postgres::{Client, NoTls};

const ROWS: &str = "demesne_lent_at_rows";
const AUTH: &str = "demesne_lent_at_auth";
const CALLER: &str = "demesne_lent_at_caller";

const SPEC: &str = r#"topology { level estate level space parent estate }
subject member { anchor space; reach self; identifies sub; roles none }
object space {
  table spaces
  level space
  scoped estate
  marker made_by from claim job_id confines insert, update, delete
  relation keeper: member via keeper_id
  relation helper: member via helper_id
  permission view = @scoped @rls maps select
  permission keeps = keeper @rls predicate
  permission helps = helper @rls predicate
}
object leaflet {
  table leaflets
  scoped estate > space
  relation kept: member via object space->keeps on space_id
  relation helped: member via object space->helps on space_id
  permission view = @scoped @rls maps select
  permission add = @scoped @rls maps insert
  permission edit = @scoped @rls maps update
  permission remove = @scoped @rls maps delete
  permission sweeping = (kept and @claim("act", "sweep")) + (helped and @claim("act", "tidy")) @rls predicate
  permission closing = @scoped and @claim("act", "close") @rls predicate
  admit select, delete at space = (kept and @claim("act", "sweep")) + (helped and @claim("act", "tidy"))
  admit insert at space = kept and @claim("act", "sweep")
  admit update at space = kept and @claim("act", "sweep")
  lend markers for insert, delete to sweeping at space
  lend markers for delete to closing
}
"#;

fn connect() -> Client {
    let url = std::env::var("DEMESNE_PG_URL").ok().filter(|v| !v.is_empty()).expect("set $DEMESNE_PG_URL to lend markers at a level of a live Postgres");
    let mut db = Client::connect(&url, NoTls).expect("connect to $DEMESNE_PG_URL");
    let s = demesne_syntax::parse(&format!("definers schema \"{AUTH}\"\ntables schema \"{ROWS}\"\n{SPEC}")).expect("the spec parses");
    demesne_emit_sql::validate(&s).expect("the spec validates");
    let sql = demesne_emit_sql::Sql::new(&s);
    let (defs, rls) = (sql.emit_definers().expect("the definers compile"), sql.emit_rls().expect("the policies compile"));
    db.batch_execute(&format!(
        "DROP SCHEMA IF EXISTS {ROWS} CASCADE; DROP SCHEMA IF EXISTS {AUTH} CASCADE; CREATE SCHEMA {ROWS}; CREATE SCHEMA {AUTH};
         DO $$ BEGIN CREATE ROLE {CALLER} NOLOGIN; EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$;
         CREATE TABLE {ROWS}.spaces (id text PRIMARY KEY, estate_id text, made_by text, keeper_id text, helper_id text);
         CREATE TABLE {ROWS}.leaflets (id text PRIMARY KEY, estate_id text, space_id text);"
    ))
    .expect("fresh schemas and tables");
    for stmt in [demesne_emit_sql::definers_sql(&defs), rls.enablement_sql(), rls.policy_sql(CALLER)] {
        db.batch_execute(&stmt).unwrap_or_else(|e| panic!("apply: {e:?}\n{stmt}"));
    }
    db.batch_execute(&format!(
        "GRANT USAGE ON SCHEMA {ROWS}, {AUTH} TO {CALLER}; GRANT SELECT, INSERT, UPDATE, DELETE ON {ROWS}.leaflets TO {CALLER};
         INSERT INTO {ROWS}.spaces VALUES ('anns', 'e1', '101', 'ann', 'bob'), ('bobs', 'e1', '101', 'bob', 'ann'), ('cats', 'e1', '101', 'cat', 'cat'),
           ('far', 'e2', '101', 'ann', 'ann'), ('open', 'e1', NULL, 'cat', 'cat');
         INSERT INTO {ROWS}.leaflets SELECT 'in_' || id, estate_id, id FROM {ROWS}.spaces;
         INSERT INTO {ROWS}.leaflets VALUES ('nowhere', 'e1', NULL);"
    ))
    .expect("grants and rows");
    db
}

fn affected(db: &mut Client, extra: &str, statement: &str) -> u64 {
    let mut tx = db.transaction().expect("a transaction");
    tx.batch_execute(&format!("SET LOCAL ROLE {CALLER}")).expect("the caller role");
    tx.execute("SELECT set_config('request.jwt.claims', $1, true)", &[&format!(r#"{{"sub":"ann","estate_id":"e1"{extra}}}"#)]).expect("the claims");
    let rows = match tx.execute(statement, &[]) {
        Ok(n) => n,
        Err(e) if e.code().is_some_and(|c| c.code() == "42501") => 0,
        Err(e) => panic!("{statement}: {e:?}"),
    };
    tx.rollback().expect("rollback");
    rows
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn markers_lent_at_a_level_are_passed_from_above_it_only_where_a_term_binds_the_row() {
    let mut db = connect();
    let add = |estate: &str, space: &str| format!("INSERT INTO {ROWS}.leaflets VALUES ('new', '{estate}', {space})");
    let remove = |space: &str| format!("DELETE FROM {ROWS}.leaflets WHERE id = 'in_{space}'");
    let (sweep, tidy, close) = (r#","act":"sweep""#, r#","act":"tidy""#, r#","act":"close""#);
    let cases = [
        ("the keeper sweeps a marked space from the estate", sweep, remove("anns"), 1),
        ("the helper tidies another by the second term", tidy, remove("bobs"), 1),
        ("the keeper is not the helper", tidy, remove("anns"), 0),
        ("the helper does not sweep", sweep, remove("bobs"), 0),
        ("somebody else's space", sweep, remove("cats"), 0),
        ("another estate's space, though its keeper", sweep, remove("far"), 0),
        ("no act", "", remove("anns"), 0),
        ("a row in no space", sweep, format!("DELETE FROM {ROWS}.leaflets WHERE id = 'nowhere'"), 0),
        ("every row at once reaches the one", sweep, format!("DELETE FROM {ROWS}.leaflets"), 1),
        ("an insert at the level", sweep, add("e1", "'anns'"), 1),
        ("an insert the arm does not admit, though the lent permission holds", tidy, add("e1", "'bobs'"), 0),
        ("an insert into another estate", sweep, add("e2", "'far'"), 0),
        ("an insert into the kept space under another estate's name", sweep, add("e2", "'anns'"), 0),
        ("an insert under the caller's estate into another estate's space they keep", sweep, add("e1", "'far'"), 0),
        ("an insert into no space", sweep, add("e1", "NULL"), 0),
        ("an update is lent to nobody", sweep, format!("UPDATE {ROWS}.leaflets SET estate_id = 'e1' WHERE id = 'in_anns'"), 0),
        ("the plain lending asks for the caller's own space", close, remove("cats"), 0),
        ("and passes there", r#","act":"close","space_id":"cats""#, remove("cats"), 1),
        ("but lends no insert", r#","act":"close","space_id":"cats""#, add("e1", "'cats'"), 0),
        ("the marker's own job still writes", r#","job_id":"101","space_id":"cats""#, add("e1", "'cats'"), 1),
        ("an unmarked space is as it was", r#","space_id":"open""#, remove("open"), 1),
        ("a marked one too", r#","space_id":"cats""#, remove("cats"), 0),
    ];
    for (what, extra, statement, want) in cases {
        assert_eq!(affected(&mut db, extra, &statement), want, "{what}: {statement}");
    }
}
