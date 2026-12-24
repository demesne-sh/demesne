//! A chain `judged by` a permission: the row at its far end and each hop on the way are asked that permission, where a loan the
//! permission for the operation counts is not one of its ways in.

use postgres::{Client, NoTls};

const CALLER: &str = "demesne_judged_by_caller";
const RULES: &str = r#"topology { level estate }
subject member { anchor estate; reach self; identifies sub; roles none }
object doc {
  table docs
  scoped estate
  nested 1
  relation keeper: member via keeper_id
  relation lent: member via edge doc_shares(member_id, doc_id) key rule
  relation tree: doc via composition doc_routes(below_id, above_id) where chain = "tree"
      path route along ( every h in route_hops(route) ( @holds_at(doc_id, rule for update) and @required_at(doc_id, may_pass) ) )
  relation tree_ruled: doc via composition doc_routes(below_id, above_id) where chain = "tree"
      path route along ( every h in route_hops(route) ( @holds_at(doc_id, rule for update) and @required_at(doc_id, may_pass) ) )
      followed for update judged by ruled
  permission view = @scoped @rls maps select
  permission edit = @scoped and some r in rules_live prefix "write." held rules_held (every s in rule_slots(rule) where role = "require" nonempty (
      (@slot(kind, "keep") and keeper) + (@slot(kind, "lend") and lent) + (@slot(kind, "tree") and tree))) @rls maps update
  permission may_pass = @scoped and not @row(state, "barred") @rls predicate
  permission ruled = @scoped and some r in rules_live prefix "write." held rules_held (every s in rule_slots(rule) where role = "require" nonempty (
      (@slot(kind, "keep") and keeper) + (@slot(kind, "tree") and tree_ruled) + (@slot(kind, "pass") and @claim("pass", "open"))) and none s in rule_slots(rule) where role = "except" (
      @slot(kind, "tree") and tree_ruled)) @rls predicate
  require ruled = not @row(state, "stopped")
}
object copy {
  table copies
  scoped estate
  relation of: doc via object doc->ruled on doc_id
  permission view = @scoped @rls maps select
  permission add = @scoped and of @rls maps insert
}
object other {
  table others
  scoped estate
  relation of: doc via object doc->ruled on doc_id
  permission view = @scoped @rls maps select
  permission add = @scoped and not of @rls maps insert
}
"#;

/// Each line of rows, the lowest first: its state or the rule it is changed by; and whether Ann changes the lowest, and does so by the
/// rules alone.
const LINES: [(&str, [&str; 4], bool, bool); 15] = [
    ("all hers by the rules", ["tree", "tree", "tree", "keep"], true, true),
    ("a hop between that takes a loan beside the tree", ["tree", "both", "tree", "keep"], true, false),
    ("the hop nearest the far end takes one", ["tree", "tree", "both", "keep"], true, false),
    ("the far one by a loan", ["tree", "tree", "tree", "lend"], true, false),
    ("a hop that is barred", ["tree", "barred", "tree", "keep"], false, false),
    ("nobody's at the far end", ["tree", "tree", "tree", "tree"], false, false),
    ("the far one barred by the permission's own require", ["tree", "tree", "tree", "stopped"], true, false),
    ("a hop so barred, which only `@required_at` would ask", ["tree", "stopped", "tree", "keep"], true, true),
    ("the lowest by a loan beside the tree", ["both", "tree", "tree", "keep"], true, false),
    ("hers but for whoever changes the rows above, and she does", ["unless", "keep", "keep", "keep"], true, false),
    ("and she does along a chain", ["unless", "tree", "tree", "keep"], true, false),
    ("and she does by a loan alone", ["unless", "lend", "lend", "lend"], true, true),
    ("and nobody does", ["unless", "tree", "tree", "tree"], true, true),
    ("and she would but for a hop that is barred", ["unless", "barred", "tree", "keep"], true, true),
    ("and the row above says the same", ["unless", "unless", "tree", "tree"], true, false),
];

fn install(db: &mut Client) {
    let s =
        demesne_syntax::parse(&format!("definers schema \"demesne_judged_auth\"\ntables schema \"demesne_judged_rows\"\n{RULES}")).expect("the spec parses");
    demesne_emit_sql::validate(&s).expect("the spec validates");
    let sql = demesne_emit_sql::Sql::new(&s);
    let (defs, rls) = (sql.emit_definers().expect("the functions compile"), sql.emit_rls().expect("the policies compile"));
    db.batch_execute(&format!(
        "DROP SCHEMA IF EXISTS demesne_judged_rows CASCADE; DROP SCHEMA IF EXISTS demesne_judged_auth CASCADE; CREATE SCHEMA demesne_judged_rows; CREATE SCHEMA demesne_judged_auth;
         DO $$ BEGIN CREATE ROLE {CALLER} NOLOGIN; EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$;
         SET search_path = demesne_judged_rows;
         CREATE TABLE docs (id text PRIMARY KEY, estate_id text, keeper_id text, state text, rules_live text[]);
         CREATE TABLE doc_shares (member_id text, doc_id text, rule text);
         CREATE TABLE doc_routes (below_id text, above_id text, chain text, route text);
         CREATE TABLE route_hops (route text, doc_id text, rule text);
         CREATE TABLE rule_slots (rule text, role text, kind text);
         CREATE TABLE copies (id text, estate_id text, doc_id text);
         CREATE TABLE others (id text, estate_id text, doc_id text);
         INSERT INTO rule_slots VALUES ('write.keep', 'require', 'keep'), ('write.lend', 'require', 'lend'), ('write.tree', 'require', 'tree'),
             ('write.both', 'require', 'tree'), ('write.both', 'require', 'lend'),
             ('write.unless', 'require', 'keep'), ('write.unless', 'except', 'tree'),
             ('write.open', 'require', 'pass'), ('write.open', 'except', 'tree');"
    ))
    .expect("fresh schemas and tables");
    let functions = demesne_emit_sql::definers_sql(&defs).replace(&format!(" TO {};", demesne_emit_sql::POLICY_ROLE), &format!(" TO {CALLER};"));
    for stmt in [functions, rls.enablement_sql(), rls.policy_sql(CALLER)] {
        db.batch_execute(&stmt).unwrap_or_else(|e| panic!("apply: {e}\n{stmt}"));
    }
    db.batch_execute(&format!(
        "GRANT USAGE ON SCHEMA demesne_judged_rows, demesne_judged_auth TO {CALLER}; GRANT ALL ON ALL TABLES IN SCHEMA demesne_judged_rows TO {CALLER};"
    ))
    .expect("grants");
}

fn seed(db: &mut Client) {
    for (line, (_, kinds, _, _)) in LINES.iter().enumerate() {
        for (at, kind) in kinds.iter().enumerate() {
            let rule = held_by(kind);
            let (id, keeper) = (format!("{line}/{at}"), if ["keep", "stopped", "unless"].contains(kind) { "ann" } else { "bob" });
            db.execute("INSERT INTO docs VALUES ($1, 'e1', $2, $3, ARRAY['write.' || $4])", &[&id, &keeper, kind, &rule]).expect("a row");
            if ["both", "lend"].contains(kind) {
                db.execute("INSERT INTO doc_shares VALUES ('ann', $1, 'write.' || $2)", &[&id, &rule]).expect("a loan");
            }
            for above in at + 1..kinds.len() {
                let route = format!("{id}>{above}");
                db.execute("INSERT INTO doc_routes VALUES ($1, $2, 'tree', $3)", &[&id, &format!("{line}/{above}"), &route]).expect("a route");
            }
            for (above, hop) in (at + 1..kinds.len()).flat_map(|above| (at + 1..above).map(move |hop| (above, hop))) {
                let (route, passed) = (format!("{id}>{above}"), format!("{line}/{hop}"));
                db.execute("INSERT INTO route_hops VALUES ($1, $2, 'write.' || $3)", &[&route, &passed, &held_by(&kinds[hop])]).expect("a hop");
            }
        }
    }
    db.batch_execute(
        "INSERT INTO docs VALUES ('ring/0', 'e1', 'bob', 'tree', '{write.tree}'), ('ring/1', 'e1', 'bob', 'tree', '{write.tree}');
         INSERT INTO doc_routes VALUES ('ring/0', 'ring/1', 'tree', 'r01'), ('ring/1', 'ring/0', 'tree', 'r10'), ('ring/0', 'ring/0', 'tree', 'r00');
         INSERT INTO route_hops VALUES ('r00', 'ring/1', 'write.tree');",
    )
    .expect("two rows, each above the other");
}

/// The rule a row of the kind carries.
fn held_by<'k>(kind: &&'k str) -> &'k str {
    match *kind {
        "barred" => "tree",
        "stopped" => "keep",
        kind => kind,
    }
}

/// Whether `who` changes the row, and whether a copy of it, which asks for the rules alone, is let in.
fn asked(db: &mut Client, who: &str, id: &str) -> (bool, bool) {
    let mut tx = db.transaction().expect("a transaction");
    let claims = format!(r#"{{"estate_id":"e1","sub":"{who}","rules_held":["write.keep","write.lend","write.tree","write.both","write.unless"]}}"#);
    tx.batch_execute(&format!("SET LOCAL search_path = demesne_judged_rows; SET LOCAL ROLE {CALLER};")).expect("the caller");
    tx.execute("SELECT set_config('request.jwt.claims', $1, true)", &[&claims]).expect("its claims");
    let changed = tx.execute("UPDATE docs SET state = state WHERE id = $1", &[&id]).expect("an update") == 1;
    let copied = match tx.execute("INSERT INTO copies VALUES ('c', 'e1', $1)", &[&id]) {
        Ok(rows) => rows == 1,
        Err(e) if e.code().is_some_and(|c| c.code() == "42501") => false,
        Err(e) => panic!("{who}, {id}: {e}"),
    };
    tx.rollback().expect("rollback");
    (changed, copied)
}

/// Whether the caller adds a row to `copies`, which lets in whoever the rules let change the row, or to `others`, which keeps them out.
fn added(db: &mut Client, table: &str, claims: &str, id: &str) -> bool {
    let mut tx = db.transaction().expect("a transaction");
    tx.batch_execute(&format!("SET LOCAL search_path = demesne_judged_rows; SET LOCAL ROLE {CALLER};")).expect("the caller");
    tx.execute("SELECT set_config('request.jwt.claims', $1, true)", &[&claims]).expect("its claims");
    let added = match tx.execute(&format!("INSERT INTO {table} VALUES ('o', 'e1', $1)"), &[&id]) {
        Ok(rows) => rows == 1,
        Err(e) if e.code().is_some_and(|c| c.code() == "42501") => false,
        Err(e) => panic!("{claims}, {id}: {e}"),
    };
    tx.rollback().expect("rollback");
    added
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_chain_judged_by_a_permission_asks_it_of_the_far_end_and_of_every_hop() {
    let url = std::env::var("DEMESNE_PG_URL").expect("DEMESNE_PG_URL names a scratch database");
    let mut db = Client::connect(&url, NoTls).expect("connect");
    install(&mut db);
    seed(&mut db);
    for (line, (what, kinds, edits, ruled)) in LINES.iter().enumerate() {
        assert_eq!(asked(&mut db, "ann", &format!("{line}/0")), (*edits, *ruled), "{what}: changed, and changed by the rules alone");
        assert_eq!(asked(&mut db, "cat", &format!("{line}/0")), (false, false), "{what}: nobody else");
        let held = r#""estate_id":"e1","rules_held":["write.keep","write.lend","write.tree","write.both","write.unless"]"#;
        assert_eq!(added(&mut db, "others", &format!(r#"{{{held},"sub":"ann"}}"#), &format!("{line}/0")), !ruled, "{what}: under a `not`");
        assert!(added(&mut db, "others", &format!(r#"{{{held},"sub":"cat"}}"#), &format!("{line}/0")), "{what}: under a `not`, somebody else");
        if *ruled && kinds[0] == "tree" {
            assert!(!added(&mut db, "others", &format!("{{{held}}}"), &format!("{line}/0")), "{what}: under a `not`, whom the chain can't judge");
        }
    }
    assert_eq!(asked(&mut db, "ann", "ring/0"), (false, false), "a ring ends");
    db.execute("UPDATE docs SET keeper_id = 'ann', rules_live = '{write.keep}' WHERE id = 'ring/1'", &[]).expect("one of the ring is hers");
    assert_eq!(asked(&mut db, "ann", "ring/0"), (true, true), "a ring one of whose rows is hers");
    db.batch_execute(
        "INSERT INTO docs VALUES ('open/0', 'e1', 'bob', 'open', '{write.open}'), ('open/1', 'e1', 'ann', 'keep', '{write.keep}'), ('free/0', 'e1', 'bob', 'open', '{write.open}');
         INSERT INTO doc_routes VALUES ('open/0', 'open/1', 'tree', 'open');",
    )
    .expect("a row for whoever carries the pass, but for whoever changes the one above; and one with nothing above");
    for (who, sub, beneath) in
        [("she changes the one above", r#","sub":"ann""#, false), ("cat doesn't", r#","sub":"cat""#, true), ("nobody is named", "", false)]
    {
        let claims = format!(r#"{{"estate_id":"e1","pass":"open","rules_held":["write.keep","write.open"]{sub}}}"#);
        assert_eq!(added(&mut db, "copies", &claims, "open/0"), beneath, "an exception, and {who}");
        assert!(added(&mut db, "copies", &claims, "free/0"), "an exception that names no row, and {who}");
    }
}
