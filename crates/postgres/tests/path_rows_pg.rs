use postgres::{Client, NoTls, Transaction};
use std::collections::BTreeSet;

const CALLER: &str = "demesne_path_rows_caller";
const ANN: &str = r#"{"sub":"ann","estate_id":"e1","kind":"member","rules_held":["read.edge","read.lent","read.unless"]}"#;

/// Routes to `top`, which ann reads: each one's name, its path, how many steps it says it has, and whether ann passes it.
/// Two routes along one path that say different numbers stand on both sides of the one that is right, since a statement
/// remembers what it has asked of a path.
const ROUTES: [(&str, Option<&str>, Option<i32>, Passed); 12] = [
    ("deeper_first", Some("two"), Some(3), Passed::Undecided),
    ("one", Some("one"), Some(1), Passed::Yes),
    ("two", Some("two"), Some(2), Passed::Yes),
    ("deeper_last", Some("two"), Some(3), Passed::Undecided),
    ("shallower", Some("two"), Some(1), Passed::Undecided),
    ("lost", Some("lost"), Some(2), Passed::Undecided),
    ("half", Some("half"), Some(3), Passed::Undecided),
    ("three", Some("three"), Some(3), Passed::Yes),
    ("unsaid", Some("two"), None, Passed::Undecided),
    ("pathless", None, Some(1), Passed::Yes),
    ("pathless_two", None, Some(2), Passed::Undecided),
    ("shut", Some("shut"), Some(2), Passed::No),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Passed {
    Yes,
    No,
    Undecided,
}

fn spec(at: &str, counted: &str) -> String {
    format!(
        "definers schema \"{at}\"\ntables schema \"{at}\"\ntopology {{ level estate }}\nsubject member {{ anchor estate; reach self; identifies sub; roles none }}\nobject doc {{\n  table docs\n  scoped estate\n  nested 1\n  relation shared: member via edge doc_shares(member_id, doc_id) key rule\n  relation lent: member via composition doc_routes(below_id, above_id) path trail{counted} along (every h in trail_hops(trail) (@slot(kind, \"claim\") and @slot(rule held rules_held)))\n  permission view = some r in rules_live held rules_held (every s in rule_slots(rule) where role = \"require\" ((@slot(kind, \"edge\") and shared) + (@slot(kind, \"lend\") and lent)) and none s in rule_slots(rule) where role = \"except\" (@slot(kind, \"lend\") and lent)) @rls maps select\n  projection lent_docs(id text) through lent window by id text = @kind(\"member\")\n}}\n"
    )
}

fn connect() -> Client {
    let url = std::env::var("DEMESNE_PG_URL").ok().filter(|v| !v.is_empty()).expect("set $DEMESNE_PG_URL to run the path checks against a live Postgres");
    Client::connect(&url, NoTls).expect("connect to $DEMESNE_PG_URL")
}

fn install(db: &mut Client, at: &str, counted: &str) {
    let src = spec(at, counted);
    let s = demesne_syntax::parse(&src).unwrap_or_else(|e| panic!("the spec parses: {e}\n{src}"));
    demesne_emit_sql::validate(&s).unwrap_or_else(|e| panic!("the spec validates: {e}"));
    let sql = demesne_emit_sql::Sql::new(&s);
    let (defs, rls) = (sql.emit_definers().expect("the definers compile"), sql.emit_rls().expect("the policies compile"));
    assert_eq!(rls.unsupported, [] as [String; 0]);
    db.batch_execute(&format!(
        "SELECT pg_advisory_lock(hashtext('{at}')); DROP SCHEMA IF EXISTS {at} CASCADE; CREATE SCHEMA {at};
         DO $$ BEGIN CREATE ROLE {CALLER} NOLOGIN; EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$;
         SET search_path = {at};
         CREATE TABLE docs (id text PRIMARY KEY, estate_id text, rules_live text[]);
         CREATE TABLE rule_slots (rule text, role text, kind text);
         CREATE TABLE doc_shares (member_id text, doc_id text, rule text);
         CREATE TABLE doc_routes (below_id text, above_id text, trail text, depth integer);
         CREATE TABLE trail_hops (trail text, rule text, kind text);
         INSERT INTO rule_slots VALUES ('read.edge', 'require', 'edge'), ('read.lent', 'require', 'lend'), ('read.unless', 'require', 'edge'), ('read.unless', 'except', 'lend');
         INSERT INTO trail_hops VALUES ('two', 'read.edge', 'claim'), ('half', 'read.edge', 'claim'), ('three', 'read.edge', 'claim'), ('three', 'read.lent', 'claim'), ('shut', 'read.none', 'claim');
         INSERT INTO docs VALUES ('top', 'e1', '{{read.edge}}');
         INSERT INTO doc_shares VALUES ('ann', 'top', 'read.edge');"
    ))
    .expect("a fresh schema and tables");
    for (name, trail, depth, _) in ROUTES {
        for (doc, rule) in [(format!("{name}_asked"), "read.lent"), (format!("{name}_excepted"), "read.unless")] {
            db.execute("INSERT INTO docs VALUES ($1, 'e1', ARRAY[$2])", &[&doc, &rule]).expect("a document");
            db.execute("INSERT INTO doc_shares VALUES ('ann', $1, 'read.unless')", &[&doc]).expect("shared with ann");
            db.execute("INSERT INTO doc_routes VALUES ($1, 'top', $2, $3)", &[&doc, &trail, &depth]).expect("its route");
        }
        let below = format!("{name}_below");
        db.execute("INSERT INTO docs VALUES ($1, 'e1', '{read.lent}')", &[&below]).expect("a document below");
        db.execute("INSERT INTO doc_routes VALUES ($1, $2, 'one', 1)", &[&below, &format!("{name}_asked")]).expect("one step below it");
    }
    for stmt in [demesne_emit_sql::definers_sql(&defs), rls.enablement_sql(), rls.policy_sql(CALLER)] {
        db.batch_execute(&stmt).unwrap_or_else(|e| panic!("apply: {e}\n{stmt}"));
    }
    db.batch_execute(&format!("GRANT USAGE ON SCHEMA {at} TO {CALLER}; GRANT SELECT ON {at}.docs TO {CALLER}; RESET search_path;")).expect("grants");
}

fn as_ann(db: &mut Client) -> Transaction<'_> {
    let mut tx = db.transaction().expect("a transaction");
    tx.execute("SELECT set_config('request.jwt.claims', $1, true)", &[&ANN]).expect("the claims");
    tx.batch_execute(&format!("SET LOCAL ROLE {CALLER}")).expect("the caller's role");
    tx
}

fn ids(tx: &mut Transaction<'_>, sql: &str) -> BTreeSet<String> {
    tx.query(sql, &[]).unwrap_or_else(|e| panic!("{sql}: {e}")).iter().map(|row| row.get(0)).collect()
}

/// What ann reads where a route `passes` or `bars` as told. Never what is a step below a routed document: its
/// own route to `top` was not written, and a chain is not followed on through the row it reaches.
fn read_where(passes: impl Fn(&str, Passed) -> bool, bars: impl Fn(&str, Passed) -> bool) -> BTreeSet<String> {
    let mut read = BTreeSet::from(["top".to_owned()]);
    for (name, _, _, passed) in ROUTES {
        if passes(name, passed) {
            read.insert(format!("{name}_asked"));
        }
        if !bars(name, passed) {
            read.insert(format!("{name}_excepted"));
        }
    }
    read
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_route_whose_rows_are_not_as_many_as_it_says_lets_nobody_in_and_bars() {
    let (mut db, at) = (connect(), "demesne_path_rows");
    install(&mut db, at, " rows depth less 1");
    let want = read_where(|_, passed| passed == Passed::Yes, |_, passed| passed != Passed::No);
    let mut tx = as_ann(&mut db);
    assert_eq!(ids(&mut tx, &format!("SELECT id FROM {at}.docs")), want, "in one statement, where a path's answers are remembered");
    let one_by_one: BTreeSet<String> = ROUTES
        .iter()
        .flat_map(|(name, ..)| ["asked", "excepted", "below"].map(|what| format!("{name}_{what}")))
        .chain(["top".to_owned()])
        .filter(|id| !ids(&mut tx, &format!("SELECT id FROM {at}.docs WHERE id = '{id}'")).is_empty())
        .collect();
    assert_eq!(one_by_one, want, "each asked in a statement of its own");
    tx.rollback().expect("rollback");
    let mut tx = db.transaction().expect("a transaction");
    tx.execute("SELECT set_config('request.jwt.claims', $1, true)", &[&ANN]).expect("the claims");
    for (name, _, _, passed) in ROUTES {
        for token in ["NULL", "'one'"] {
            let row = tx
                .query_one(
                    &format!(
                        "SELECT {at}.doc_composition_lent('{name}_asked', 'read', {token}), {at}.doc_composition_lent_upper('{name}_asked', 'read', {token})"
                    ),
                    &[],
                )
                .expect("both bounds");
            let bounds: (Option<bool>, Option<bool>) = (row.get(0), row.get(1));
            assert_eq!(bounds, (Some(passed == Passed::Yes), Some(passed != Passed::No)), "{name}, asked with {token}");
        }
    }
    let shown: BTreeSet<String> =
        ROUTES.iter().filter(|(.., passed)| *passed == Passed::Yes).flat_map(|(name, ..)| ["asked", "excepted"].map(|what| format!("{name}_{what}"))).collect();
    let through = ids(&mut tx, &format!("SELECT unnest(ids) FROM {at}.lent_docs(NULL, 500)"));
    assert_eq!(through, shown, "a projection through the chain");
    tx.rollback().expect("rollback");
    db.batch_execute(&format!("DROP SCHEMA {at} CASCADE")).expect("drop the schema");
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_route_that_says_no_number_passes_on_the_rows_it_has() {
    let (mut db, at) = (connect(), "demesne_path_rows_unsaid");
    install(&mut db, at, "");
    let passes = |_: &str, passed: Passed| passed != Passed::No;
    let mut tx = as_ann(&mut db);
    assert_eq!(ids(&mut tx, &format!("SELECT id FROM {at}.docs")), read_where(passes, passes), "a route whose rows were lost is passed: what `rows` is for");
    tx.rollback().expect("rollback");
    db.batch_execute(&format!("DROP SCHEMA {at} CASCADE")).expect("drop the schema");
}
