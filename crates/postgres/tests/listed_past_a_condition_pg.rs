//! A read whose one part names its readers and whose other, a condition through another row, names nobody.

use postgres::{Client, NoTls};

const CALLER: &str = "demesne_past_a_condition_caller";

const SPEC: &str = r#"definers schema "demesne_past_auth"
tables schema "demesne_past_rows"
topology { level estate }
subject member { anchor estate; reach self; identifies sub; roles none }
object draft {
  table drafts
  pk shelf_id
  scoped estate
  permission waits = @within(estate) and not @row(state, "done") @rls predicate
}
object opening {
  table openings
  pk shelf_id
  scoped estate
  relation holder: member via holder_id
  permission held = @claim("has_openings", "true") and @within(estate) and holder @rls predicate
}
object shelf {
  table shelves
  scoped estate
  relation keeper: member via grant shelf_acl(shelf_id, principal_kind, principal_id, access)
  relation waiting: draft via object draft->waits on id
  relation opened: opening via object opening->held on id never passed on
  permission view = (@within(estate) and keeper:read and ((@within(estate) and (@row(kind, "open") + @row(kind, "glass")) and not waiting) + (@row(kind, "locked") and waiting)))
    + (@claim("has_openings", "true") and ((@within(estate) and not waiting) + (@row(kind, "open") and waiting)) and ((@row(kind, "open") and opened) + (@row(kind, "glass") and opened))) @rls maps select
}
object label {
  table labels
  scoped estate
  relation on_shelf: shelf via object shelf->view on shelf_id
  permission view = @within(estate) and on_shelf @rls maps select
}
"#;

fn install(db: &mut Client) {
    let s = demesne_syntax::parse(SPEC).expect("the spec parses");
    demesne_emit_sql::validate(&s).expect("a condition that names nobody doesn't stop the list");
    let unsaid = SPEC.replace(r#"(@claim("has_openings", "true") and ((@within"#, "(((@within");
    let refused = demesne_emit_sql::validate(&demesne_syntax::parse(&unsaid).expect("parses")).expect_err("no claim says whom the opening lets in").to_string();
    assert!(unsaid != SPEC && refused.contains("cannot soundly enumerate accessors"), "{refused}");
    let sql = demesne_emit_sql::Sql::new(&s);
    let (defs, rls) = (sql.emit_definers().expect("the functions compile"), sql.emit_rls().expect("the policies compile"));
    db.batch_execute(&format!(
        "DROP SCHEMA IF EXISTS demesne_past_rows CASCADE; DROP SCHEMA IF EXISTS demesne_past_auth CASCADE;
         CREATE SCHEMA demesne_past_rows; CREATE SCHEMA demesne_past_auth;
         DO $$ BEGIN CREATE ROLE {CALLER} NOLOGIN; EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$;
         DO $$ BEGIN CREATE ROLE authenticated NOLOGIN; EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$;
         SET search_path = demesne_past_rows;
         CREATE TABLE drafts (shelf_id text, estate_id text, state text);
         CREATE TABLE shelves (id text PRIMARY KEY, estate_id text, kind text);
         CREATE TABLE shelf_acl (shelf_id text, principal_kind text, principal_id text, access text);
         CREATE TABLE openings (shelf_id text, estate_id text, holder_id text);
         CREATE TABLE labels (id text PRIMARY KEY, estate_id text, shelf_id text);
         INSERT INTO shelves VALUES ('open', 'e1', 'open'), ('glass', 'e1', 'glass'), ('waits', 'e1', 'open'), ('locked', 'e1', 'locked');
         INSERT INTO shelf_acl VALUES ('open', 'member', 'ann', 'read'), ('waits', 'member', 'ann', 'read'), ('glass', 'member', 'bob', 'read'), ('locked', 'member', 'bob', 'read');
         INSERT INTO openings VALUES ('waits', 'e1', 'cid'), ('locked', 'e1', 'cid');
         INSERT INTO drafts VALUES ('waits', 'e1', 'new'), ('locked', 'e1', 'new'), ('open', 'e1', 'done');"
    ))
    .expect("fresh schemas and tables");
    for stmt in [demesne_emit_sql::definers_sql(&defs), rls.enablement_sql(), rls.policy_sql(CALLER)] {
        db.batch_execute(&stmt).unwrap_or_else(|e| panic!("{e:?}\n{stmt}"));
    }
    db.batch_execute(&format!(
        "GRANT authenticated TO {CALLER}; GRANT USAGE ON SCHEMA demesne_past_rows, demesne_past_auth TO authenticated; GRANT SELECT ON shelves TO authenticated;"
    ))
    .expect("the caller's grants");
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn whoever_reads_a_row_past_a_condition_is_in_its_list() {
    let url = std::env::var("DEMESNE_PG_URL").expect("DEMESNE_PG_URL names a scratch database");
    let mut db = Client::connect(&url, NoTls).expect("connect");
    install(&mut db);
    let keepers = [("glass", "bob"), ("locked", "bob"), ("open", "ann"), ("waits", "ann")];
    let listed = db
        .query("SELECT s.id, a.principal_id FROM shelves s, demesne_past_auth.shelves_accessors_conditional(s.id) a WHERE a.principal_id IS NOT NULL ORDER BY 1, 2", &[])
        .expect("the list");
    let listed: Vec<(String, String)> = listed.iter().map(|r| (r.get(0), r.get(1))).collect();
    assert_eq!(listed, keepers.map(|(id, who)| (id.to_owned(), who.to_owned())), "the keeper of each, whatever the condition says of the row");
    let unnamed: i64 = db
        .query_one("SELECT count(*) FROM shelves s, demesne_past_auth.shelves_accessors_conditional(s.id) a WHERE a.principal_id IS NULL AND a.via_claim_keys = '{has_openings}' AND a.via_claim_values = '{true}'", &[])
        .expect("the rows that name nobody")
        .get(0);
    assert_eq!(unnamed, 4, "each row says that an opening may let somebody in, and by which claim");
    for (who, opens, want) in [
        ("ann", false, vec!["open"]),
        ("bob", false, vec!["glass", "locked"]),
        ("cid", false, vec![]),
        ("cid", true, vec!["waits"]),
        ("ann", true, vec!["open"]),
    ] {
        let claims = format!(r#"{{"sub":"{who}","estate_id":"e1","has_openings":"{opens}"}}"#);
        db.batch_execute(&format!("RESET ROLE; SELECT set_config('request.jwt.claims', '{claims}', false); SET ROLE {CALLER};")).expect("the caller stands");
        let read: Vec<String> = db.query("SELECT id FROM shelves ORDER BY id", &[]).expect("the rows read").iter().map(|r| r.get(0)).collect();
        assert_eq!(read, want, "{who}, {opens}");
        assert!(read.iter().all(|id| opens || listed.contains(&(id.clone(), who.to_owned()))), "{who} reads nothing the list doesn't say");
    }
}
