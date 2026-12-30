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

const BOTH_OPEN: &str = r#"definers schema "demesne_open_auth"
tables schema "demesne_open_rows"
topology { level estate }
subject member { anchor estate; reach self; identifies sub; roles none }
object note {
  table notes
  scoped estate
  relation writer: member via writer_id
  relation reader: member via grant note_acl(note_id, principal_kind, principal_id, access)
  relation checker: member via checker_id
  permission view = @within(estate) and (writer + reader:read + @claim("reads_all", "true"))
    and ((@within(estate) and not @row(kind, "draft")) + @claim("drafts_all", "true") + checker) @rls maps select
}
object kept {
  table kept
  scoped estate
  relation writer: member via writer_id
  relation reader: member via grant kept_acl(note_id, principal_kind, principal_id, access)
  permission view = @within(estate) and (writer + reader:read + @claim("reads_all", "true")) @rls maps select
  require view = @within(estate) and not @claim("sent_away", "true")
}
object plain {
  table plain
  scoped estate
  relation writer: member via writer_id
  relation reader: member via grant plain_acl(note_id, principal_kind, principal_id, access)
  permission view = @within(estate) and (writer + reader:read) + @claim("reads_all", "true") @rls maps select
}
"#;

type Row = (String, Option<String>, Option<Vec<String>>);

fn rows_of(db: &mut Client, table: &str, id: &str) -> Vec<Row> {
    let asked = format!("SELECT source, principal_id, via_claim_keys FROM demesne_open_auth.{table}_accessors_conditional($1) ORDER BY 1, 2, 3");
    db.query(&asked, &[&id]).expect("the list").iter().map(|r| (r.get(0), r.get(1), r.get(2))).collect()
}

fn named(rows: &[Row]) -> Vec<&str> {
    let mut who: Vec<&str> = rows.iter().filter_map(|(_, id, _)| id.as_deref()).collect();
    who.sort_unstable();
    who.dedup();
    who
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn whom_one_side_names_is_listed_where_the_row_opens_the_other() {
    let url = std::env::var("DEMESNE_PG_URL").expect("DEMESNE_PG_URL names a scratch database");
    let mut db = Client::connect(&url, NoTls).expect("connect");
    let s = demesne_syntax::parse(BOTH_OPEN).expect("the spec parses");
    demesne_emit_sql::validate(&s).expect("the spec is valid");
    let sql = demesne_emit_sql::Sql::new(&s);
    let (defs, rls) = (sql.emit_definers().expect("the functions compile"), sql.emit_rls().expect("the policies compile"));
    db.batch_execute(&format!(
        "DROP SCHEMA IF EXISTS demesne_open_rows CASCADE; DROP SCHEMA IF EXISTS demesne_open_auth CASCADE;
         CREATE SCHEMA demesne_open_rows; CREATE SCHEMA demesne_open_auth;
         DO $$ BEGIN CREATE ROLE {CALLER} NOLOGIN; EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$;
         DO $$ BEGIN CREATE ROLE authenticated NOLOGIN; EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$;
         SET search_path = demesne_open_rows;
         CREATE TABLE notes (id text PRIMARY KEY, estate_id text, writer_id text, checker_id text, kind text);
         CREATE TABLE kept (id text PRIMARY KEY, estate_id text, writer_id text);
         CREATE TABLE plain (id text PRIMARY KEY, estate_id text, writer_id text);
         CREATE TABLE note_acl (note_id text, principal_kind text, principal_id text, access text);
         CREATE TABLE kept_acl (LIKE note_acl); CREATE TABLE plain_acl (LIKE note_acl);
         INSERT INTO notes VALUES ('done', 'e1', 'ann', 'cid', 'note'), ('draft', 'e1', 'ann', 'cid', 'draft'), ('own', 'e1', 'cid', 'cid', 'draft');
         INSERT INTO kept VALUES ('k', 'e1', 'ann'); INSERT INTO plain VALUES ('p', 'e1', 'ann');
         INSERT INTO note_acl SELECT n, 'member', 'bob', 'read' FROM unnest('{{done,draft,own}}'::text[]) n;
         INSERT INTO kept_acl VALUES ('k', 'member', 'bob', 'read'); INSERT INTO plain_acl VALUES ('p', 'member', 'bob', 'read');"
    ))
    .expect("fresh schemas and tables");
    for stmt in [demesne_emit_sql::definers_sql(&defs), rls.enablement_sql(), rls.policy_sql(CALLER)] {
        db.batch_execute(&stmt).unwrap_or_else(|e| panic!("{e:?}\n{stmt}"));
    }
    db.batch_execute(&format!(
        "GRANT authenticated TO {CALLER}; GRANT USAGE ON SCHEMA demesne_open_rows, demesne_open_auth TO authenticated;
         GRANT SELECT ON ALL TABLES IN SCHEMA demesne_open_rows TO authenticated;"
    ))
    .expect("the caller's grants");

    for (table, id, want) in [
        ("notes", "done", vec!["ann", "bob"]),
        ("notes", "draft", vec![]),
        ("notes", "own", vec!["cid"]),
        ("kept", "k", vec!["ann", "bob"]),
        ("plain", "p", vec!["ann", "bob"]),
    ] {
        let rows = rows_of(&mut db, table, id);
        assert_eq!(named(&rows), want, "{table} {id}: {rows:?}");
        let sure = table == "plain";
        for (source, who, keys) in &rows {
            match who {
                Some(who) => assert_eq!(keys.is_none(), sure, "{table} {id}: {who} by {source} is sure: {sure}, and the list says {keys:?}"),
                None => assert!(
                    source != "unsaid" && keys.as_ref().is_some_and(|k| !k.is_empty()),
                    "{table} {id}: a road in with no name says its claims: {rows:?}"
                ),
            }
        }
        for who in ["ann", "bob", "cid", "dee"] {
            for more in ["", r#","reads_all":"true""#, r#","drafts_all":"true""#, r#","reads_all":"true","drafts_all":"true""#, r#","sent_away":"true""#] {
                let claims = format!(r#"{{"sub":"{who}","estate_id":"e1"{more}}}"#);
                db.batch_execute(&format!("RESET ROLE; SELECT set_config('request.jwt.claims', '{claims}', false); SET ROLE {CALLER};"))
                    .expect("the caller stands");
                let reads = db.query_one(&format!("SELECT count(*) FROM {table} WHERE id = $1"), &[&id]).expect("the row is asked for").get::<_, i64>(0) == 1;
                db.batch_execute("RESET ROLE").expect("the owner again");
                let said = more.is_empty() || more.contains("sent_away");
                assert!(!reads || !said || want.contains(&who), "{who} reads {table} {id} with {claims}, and the list says nothing of it");
                assert!(
                    reads || !want.contains(&who) || more.contains("sent_away") && !sure,
                    "{who} is listed for {table} {id} and doesn't read it with {claims}"
                );
            }
        }
    }
}
