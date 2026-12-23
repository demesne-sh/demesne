use postgres::{Client, NoTls};

const CALLER: &str = "demesne_two_parents_caller";
const HEAD: &str = "topology { level estate level crew parent estate level club parent estate level room parents crew, club }\nsubject member { anchor estate; reach self; identifies sub; roles none; binds owner }\nobject note {\n  table notes\n  scoped estate > crew > club > room\n  relation owner: member via owner_id\n";
const TABLE: &str = "CREATE TABLE notes (id text PRIMARY KEY, estate_id text, crew_id text, club_id text, room_id text, owner_id text, rules_live text[]);";
const PARENTS: [&str; 3] = ["\"crew_id\":\"c1\"", "\"club_id\":\"k1\"", "\"crew_id\":\"c1\",\"club_id\":\"k1\""];

struct Installed {
    db: Client,
    rows: String,
    auth: String,
}

fn install(tag: &str, rule: &str, seed: &str) -> Installed {
    let url = std::env::var("DEMESNE_PG_URL").ok().filter(|v| !v.is_empty()).expect("set $DEMESNE_PG_URL to run the checks against a live Postgres");
    let mut db = Client::connect(&url, NoTls).expect("connect to $DEMESNE_PG_URL");
    let (rows, auth) = (format!("demesne_two_parents_{tag}_rows"), format!("demesne_two_parents_{tag}_auth"));
    let src = format!("definers schema \"{auth}\"\ntables schema \"{rows}\"\n{HEAD}{rule}}}\n");
    let s = demesne_syntax::parse(&src).unwrap_or_else(|e| panic!("the spec parses: {e}\n{src}"));
    demesne_emit_sql::validate(&s).unwrap_or_else(|e| panic!("the spec validates: {e}\n{src}"));
    let sql = demesne_emit_sql::Sql::new(&s);
    let rls = sql.emit_rls().expect("the policies compile");
    db.batch_execute(&format!(
        "DROP SCHEMA IF EXISTS {rows} CASCADE; DROP SCHEMA IF EXISTS {auth} CASCADE; CREATE SCHEMA {rows}; CREATE SCHEMA {auth};
         DO $$ BEGIN CREATE ROLE {CALLER} NOLOGIN; EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$;
         SET search_path = {rows}; {TABLE} {seed} RESET search_path;"
    ))
    .expect("fresh schemas and rows");
    for stmt in [demesne_emit_sql::definers_sql(&sql.emit_definers().expect("the definers compile")), rls.enablement_sql(), rls.policy_sql(CALLER)] {
        db.batch_execute(&stmt).unwrap_or_else(|e| panic!("apply: {:?}", e.as_db_error().map(|d| d.message().to_string())));
    }
    db.batch_execute(&format!("GRANT USAGE ON SCHEMA {rows}, {auth} TO {CALLER}; GRANT SELECT ON {rows}.notes TO {CALLER};")).expect("grants");
    Installed { db, rows, auth }
}

impl Installed {
    fn read_by_ann(&mut self, parents: &str) -> String {
        let mut tx = self.db.transaction().expect("a transaction");
        tx.batch_execute(&format!("SET LOCAL ROLE {CALLER}")).expect("the caller role");
        let claims = format!("{{\"sub\":\"ann\",\"estate_id\":\"e1\",\"room_id\":\"r1\",\"rules_held\":[\"read.own\",\"read.lend\"],{parents}}}");
        tx.execute("SELECT set_config('request.jwt.claims', $1, true)", &[&claims]).expect("the claims");
        let read = format!("SELECT coalesce(string_agg(id, ',' ORDER BY id), '') FROM {}.notes", self.rows);
        let got = tx.query_one(&read, &[]).expect("the read").get(0);
        tx.rollback().expect("rollback");
        got
    }

    fn remove(mut self) {
        self.db.batch_execute(&format!("DROP SCHEMA {} CASCADE; DROP SCHEMA {} CASCADE;", self.rows, self.auth)).expect("drop the schemas");
    }
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_caller_under_either_parent_reads_only_the_rows_the_rule_admits() {
    let seed = "INSERT INTO notes VALUES ('own', 'e1', 'c1', 'k1', 'r1', 'ann'), ('other', 'e1', 'c1', 'k1', 'r1', 'bob');";
    let mut at = install("policy", "  permission view = owner @rls maps select\n", seed);
    let read = PARENTS.map(|parents| at.read_by_ann(parents));
    let elsewhere = at.read_by_ann("\"crew_id\":\"c2\"");
    at.remove();
    assert_eq!(read, ["own"; 3], "by crew, by club and by both");
    assert_eq!(elsewhere, "", "a caller of another crew");
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_route_asks_the_record_it_names_and_no_other_under_either_parent() {
    let rule = "  nested 0\n  relation lent: member via composition note_lends(borrower_id, lender_id) path trail along (every h in trail_hops(trail) (@slot(kind, \"live\") and @holds_at(note_id, rule)))\n  permission view = some r in rules_live prefix \"read.\" held rules_held (every s in rule_slots(rule) where role = \"require\" ((@slot(kind, \"owner\") and owner) + (@slot(kind, \"lend\") and lent))) @rls maps select\n";
    let seed = "CREATE TABLE note_lends (borrower_id text, lender_id text, trail text);
         CREATE TABLE trail_hops (trail text, note_id text, kind text, rule text);
         CREATE TABLE rule_slots (rule text, role text, kind text);
         INSERT INTO rule_slots VALUES ('read.own', 'require', 'owner'), ('read.lend', 'require', 'lend');
         INSERT INTO notes SELECT v.id, 'e1', 'c1', 'k1', 'r1', v.owner, ARRAY[v.rule] FROM (VALUES
           ('top', 'ann', 'read.own'), ('hers', 'ann', 'read.own'), ('his', 'bob', 'read.own'),
           ('by_hers', 'zed', 'read.lend'), ('by_his', 'zed', 'read.lend')) v(id, owner, rule);
         INSERT INTO note_lends VALUES ('by_hers', 'top', 'through_hers'), ('by_his', 'top', 'through_his');
         INSERT INTO trail_hops VALUES ('through_hers', 'hers', 'live', 'read.own'), ('through_his', 'his', 'live', 'read.own');";
    let mut at = install("route", rule, seed);
    let read = PARENTS.map(|parents| at.read_by_ann(parents));
    at.remove();
    assert_eq!(read, ["by_hers,hers,top"; 3], "by crew, by club and by both: a route through his row ends there");
}
