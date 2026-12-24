use postgres::{Client, NoTls};

const AT: &str = "demesne_never_passed_on";

const SPEC: &str = r#"topology { level estate }
subject member { anchor estate; reach self; identifies sub; roles none }
object opening {
  table openings
  pk doc_id
  scoped estate
  relation holder: member via member_id
  permission held = holder @rls predicate
}
object doc {
  table docs
  scoped estate
  nested 0
  relation owner: member via owner_id
  relation opened: opening via object opening->held on id never passed on
  relation part: member via composition doc_parts(part_id, whole_id)
  relation slice: member via composition docs(id, root_id)
  relation lent: member via composition doc_routes(below_id, above_id) where chain = "lent" slot field from param
    path trail along (every h in trail_hops(trail) (@slot(kind, "live") and @holds_at(doc_id, rule slot field for select)))
    asks may_pass for select
  permission view = owner + (not @row(id, null) and opened) + part + slice
    + some r in rules_live prefix "read." held rules_held (every s in rule_slots(rule) where role = "require" nonempty (@slot(kind, "lend") and lent)) @rls maps select
  permission edit = owner + part @rls maps update
  require view = @within(estate)
  permission may_pass = @within(estate) @rls predicate
}
object page {
  table pages
  scoped estate
  relation on_doc: doc via object doc->view on doc_id asked together in setting docs_named
  permission view = @scoped and on_doc @rls maps select
}
object cover {
  table covers
  scoped estate
  relation on_doc: doc via object doc->view with the marked on doc_id asked together in setting docs_named
  permission view = @scoped and on_doc @rls maps select
}
"#;

fn install(db: &mut Client, spec: &str) {
    let src = format!("definers schema \"{AT}_auth\"\ntables schema \"{AT}_rows\"\n{spec}");
    let s = demesne_syntax::parse(&src).unwrap_or_else(|e| panic!("the spec parses: {e}\n{src}"));
    demesne_emit_sql::validate(&s).unwrap_or_else(|e| panic!("the spec validates: {e}\n{src}"));
    let sql = demesne_emit_sql::Sql::new(&s);
    let (defs, rls) = (sql.emit_definers().expect("the definers compile"), sql.emit_rls().expect("the policies compile"));
    assert_eq!(rls.unsupported, [] as [String; 0]);
    db.batch_execute(&format!(
        "DROP SCHEMA IF EXISTS {AT}_rows CASCADE; DROP SCHEMA IF EXISTS {AT}_auth CASCADE; CREATE SCHEMA {AT}_rows; CREATE SCHEMA {AT}_auth;
         DO $$ BEGIN CREATE ROLE {AT}_caller NOLOGIN; EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$;
         SET search_path = {AT}_rows;
         CREATE TABLE docs (id text PRIMARY KEY, estate_id text, owner_id text, root_id text, rules_live text[]);
         CREATE TABLE openings (doc_id text PRIMARY KEY, estate_id text, member_id text);
         CREATE TABLE doc_parts (part_id text, whole_id text);
         CREATE TABLE doc_routes (below_id text, above_id text, chain text, field text, trail text);
         CREATE TABLE trail_hops (trail text, doc_id text, rule text, kind text, field text);
         CREATE TABLE rule_slots (rule text, role text, kind text, param text);
         CREATE TABLE pages (id text PRIMARY KEY, estate_id text, doc_id text);
         CREATE TABLE covers (id text PRIMARY KEY, estate_id text, doc_id text);
         RESET search_path;"
    ))
    .expect("fresh schemas and tables");
    for stmt in [demesne_emit_sql::definers_sql(&defs), rls.enablement_sql(), rls.policy_sql(&format!("{AT}_caller"))] {
        db.batch_execute(&stmt).unwrap_or_else(|e| panic!("apply: {:?}", e.as_db_error().map(|d| (d.message(), d.where_()))));
    }
    db.batch_execute(&format!(
        "GRANT USAGE ON SCHEMA {AT}_rows, {AT}_auth TO {AT}_caller; GRANT SELECT ON {AT}_rows.docs, {AT}_rows.pages, {AT}_rows.covers TO {AT}_caller; SET search_path = {AT}_rows;
         INSERT INTO rule_slots VALUES ('read.lend', 'require', 'lend', 'team');
         INSERT INTO docs VALUES
           ('whole', 'e1', 'zed', NULL, '{{}}'), ('hers', 'e1', 'ann', NULL, '{{}}'),
           ('part', 'e1', NULL, NULL, '{{}}'), ('slice', 'e1', NULL, 'whole', '{{}}'), ('lent', 'e1', NULL, NULL, '{{read.lend}}'),
           ('part_of_both', 'e1', NULL, NULL, '{{}}'), ('lent_by_both', 'e1', NULL, NULL, '{{read.lend}}'),
           ('part_of_part', 'e1', NULL, NULL, '{{}}'), ('lent_by_part', 'e1', NULL, NULL, '{{read.lend}}');
         INSERT INTO doc_parts VALUES ('part', 'whole'), ('part_of_both', 'whole'), ('part_of_both', 'hers'), ('part_of_part', 'part');
         INSERT INTO doc_routes VALUES ('lent', 'whole', 'lent', 'team', 't'), ('lent_by_both', 'whole', 'lent', 'team', 't'),
           ('lent_by_both', 'hers', 'lent', 'team', 't'), ('lent_by_part', 'part', 'lent', 'team', 't');
         INSERT INTO pages SELECT 'on_' || id, 'e1', id FROM docs;
         INSERT INTO covers SELECT 'on_' || id, 'e1', id FROM docs;"
    ))
    .expect("the rows");
}

/// What the caller reads of `docs`, and of whose rows they read the pages, which don't pass an opening on.
///
/// The covers, which do, are checked to be read as the docs are. Both are asked by row and together.
fn reads(db: &mut Client, who: &str, opened: Option<&str>) -> (Vec<String>, Vec<String>) {
    let mut tx = db.transaction().expect("a transaction");
    if let Some(doc) = opened {
        tx.execute(&format!("INSERT INTO {AT}_rows.openings VALUES ($1, 'e1', $2)"), &[&doc, &who]).expect("the opening");
    }
    tx.batch_execute(&format!("SET LOCAL ROLE {AT}_caller; SET LOCAL search_path = {AT}_rows")).expect("the caller's role");
    let claims = format!(r#"{{"sub":"{who}","estate_id":"e1","rules_held":["read.lend"]}}"#);
    tx.execute("SELECT set_config('request.jwt.claims', $1, true)", &[&claims]).expect("the claims");
    let mut asked = |sql: &str| -> Vec<String> { tx.query(sql, &[]).unwrap_or_else(|e| panic!("{sql}: {e}")).iter().map(|r| r.get(0)).collect() };
    let docs = asked("SELECT id FROM docs ORDER BY id");
    let (of_pages, of_covers) = ("SELECT doc_id FROM pages ORDER BY doc_id", "SELECT doc_id FROM covers ORDER BY doc_id");
    let pages = asked(of_pages);
    assert_eq!(asked(of_covers), docs, "{who}, {opened:?}: each cover asks for its row");
    let every = "SELECT set_config('request.docs_named', (SELECT jsonb_agg(d) FROM unnest(ARRAY['whole','hers','part','slice','lent','part_of_both','lent_by_both','part_of_part','lent_by_part']) d)::text, true)";
    asked(every);
    assert_eq!(asked(of_pages), pages, "{who}, {opened:?}: the pages ask together");
    assert_eq!(asked(of_covers), docs, "{who}, {opened:?}: the covers ask together");
    tx.rollback().expect("rollback");
    (docs, pages)
}

fn listed(ids: &[&str]) -> Vec<String> {
    ids.iter().map(ToString::to_string).collect()
}

/// What is shown, who asks, the row opened to them, and the rows and the pages they then read.
type Case<'a> = (&'a str, &'a str, Option<&'a str>, &'a [&'a str], &'a [&'a str]);

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn whoever_opened_a_row_reads_that_row_and_nothing_that_borrows_from_it() {
    let url = std::env::var("DEMESNE_PG_URL").ok().filter(|v| !v.is_empty()).expect("set $DEMESNE_PG_URL to run the checks against a live Postgres");
    let mut db = Client::connect(&url, NoTls).expect("connect to $DEMESNE_PG_URL");
    let hers: &[&str] = &["hers", "lent_by_both", "part_of_both"];
    let under_whole: &[&str] = &["lent", "lent_by_both", "part", "part_of_both", "slice", "whole"];
    let cases: [Case<'_>; 7] = [
        ("somebody with nothing", "bob", None, &[], &[]),
        ("the owner reads what is lent, sliced and part of it, one step on", "zed", None, under_whole, under_whole),
        ("what borrows from a row of their own as well", "ann", None, hers, hers),
        ("the row opened, no hop from it, and no page on it", "bob", Some("whole"), &["whole"], &[]),
        ("nothing that a row of their own lends is lost", "ann", Some("whole"), &["hers", "lent_by_both", "part_of_both", "whole"], hers),
        ("a part opened by itself lends nothing on, by a slot or as a whole", "bob", Some("part"), &["part"], &[]),
        ("an opening takes nothing from who reads the row anyway, its pages included", "zed", Some("whole"), under_whole, under_whole),
    ];

    install(&mut db, SPEC);
    for (what, who, opened, docs, pages) in cases {
        assert_eq!(reads(&mut db, who, opened), (listed(docs), listed(pages)), "{what}");
    }

    let unmarked = SPEC.replace(" never passed on", "").replace(" with the marked", "");
    assert_ne!(unmarked, SPEC);
    install(&mut db, &unmarked);
    let through = |ids: &[&str]| (listed(ids), listed(ids));
    assert_eq!(reads(&mut db, "bob", Some("whole")), through(under_whole), "without the mark an opening is lent on along every composition");
    assert_eq!(reads(&mut db, "bob", Some("part")), through(&["lent_by_part", "part", "part_of_part"]));
    db.batch_execute(&format!("RESET search_path; DROP SCHEMA {AT}_rows CASCADE; DROP SCHEMA {AT}_auth CASCADE;")).expect("drop the schemas");
}
