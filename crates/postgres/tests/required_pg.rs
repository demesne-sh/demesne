use postgres::{Client, NoTls};
use std::collections::BTreeSet;

const CALLER: &str = "demesne_required_caller";
const ROWS: &str = "demesne_required_rows";
const AUTH: &str = "demesne_required_auth";
const RULES: [&str; 6] = ["read.edge", "read.tree", "read.unless_tree", "write.edge", "write.tree", "delete.tree"];

fn spec() -> String {
    let hops = |live: &str, asked: &str| {
        format!("(every h in route_hops(route) ((@slot(kind, \"live\") and @holds_at(doc_id, rule for {live})) + (@slot(kind, \"middle\") and {asked})))")
    };
    let some = |prefix: &str, tree: &str| {
        format!(
            "some r in rules_live prefix \"{prefix}\" held rules_held (every s in rule_slots(rule) where role = \"require\" ((@slot(kind, \"edge\") and shared) + (@slot(kind, \"tree\") and {tree})) and none s in rule_slots(rule) where role = \"except\" (@slot(kind, \"tree\") and {tree}))"
        )
    };
    let tree = |name: &str, hops: String| {
        format!("  relation {name}: member via composition doc_routes(below_id, above_id) where chain = \"{name}\" path route along {hops}\n")
    };
    format!(
        "definers schema \"{AUTH}\"\ntables schema \"{ROWS}\"\ntopology {{ level estate }}\nsubject member {{ anchor estate; reach self; identifies sub; roles none; binds owner }}\nexclusion barred {{\n  table bars\n  scoped estate\n  covers what what_id\n  principal who who_id\n  access read stops_read, write stops_write, drop stops_drop\n  person member\n  kind \"member\" named\n}}\nobject doc {{\n  table docs\n  scoped estate\n  nested 0\n  relation shared: member via edge doc_shares(member_id, doc_id) key rule\n  excluded by barred covers \"doc\" id\n{}{}{}  permission view = {view} @rls maps select\n  permission edit = {} and {view} @rls maps update blind\n  permission remove = {} and {view} @rls maps delete blind\n  permission may_pass_change = @claim(\"kind\", \"staff\") @rls predicate\n  require may_pass_change = not @excluded(barred, write)\n  permission may_pass_delete = @claim(\"kind\", \"staff\") @rls predicate\n  require may_pass_delete = not @excluded(barred, write) and not @excluded(barred, drop)\n  unexcluded barred for may_pass_change, may_pass_delete \"a route stops at a row the caller may not change, not at one they cannot read\"\n  require view = not @excluded(barred, read)\n  require edit = not @excluded(barred, read) and not @excluded(barred, write)\n  require remove = not @excluded(barred, read) and not @excluded(barred, write) and not @excluded(barred, drop)\n}}\n",
        tree("under", hops("select", "@required_at(doc_id for select)")),
        tree("under_write", hops("update", "@required_at(doc_id, may_pass_change)")),
        tree("under_drop", hops("delete", "@required_at(doc_id, may_pass_delete)")),
        some("write.", "under_write"),
        some("delete.", "under_drop"),
        view = some("read.", "under"),
    )
}

fn install(db: &mut Client) {
    let src = spec();
    let s = demesne_syntax::parse(&src).unwrap_or_else(|e| panic!("the spec parses: {e}\n{src}"));
    demesne_emit_sql::validate(&s).unwrap_or_else(|e| panic!("the spec validates: {e}\n{src}"));
    let sql = demesne_emit_sql::Sql::new(&s);
    let (defs, rls) = (sql.emit_definers().expect("the definers compile"), sql.emit_rls().expect("the policies compile"));
    assert_eq!(rls.unsupported, [] as [String; 0]);
    db.batch_execute(&format!(
        "DROP SCHEMA IF EXISTS {ROWS} CASCADE; DROP SCHEMA IF EXISTS {AUTH} CASCADE; CREATE SCHEMA {ROWS}; CREATE SCHEMA {AUTH};
         DO $$ BEGIN CREATE ROLE {CALLER} NOLOGIN; EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$;
         SET search_path = {ROWS};
         CREATE TABLE docs (id text PRIMARY KEY, estate_id text, rules_live text[], note text);
         CREATE TABLE rule_slots (rule text, role text, kind text, param text);
         CREATE TABLE doc_shares (member_id text, doc_id text, rule text);
         CREATE TABLE bars (what text, what_id text, who text, who_id text, estate_id text, stops_read boolean, stops_write boolean, stops_drop boolean);
         CREATE TABLE doc_routes (below_id text, above_id text, chain text, route text);
         CREATE TABLE route_hops (route text, doc_id text, rule text, kind text);
         RESET search_path;"
    ))
    .expect("fresh schemas and tables");
    for stmt in [demesne_emit_sql::definers_sql(&defs), rls.enablement_sql(), rls.policy_sql(CALLER)] {
        db.batch_execute(&stmt).unwrap_or_else(|e| panic!("apply: {:?}", e.as_db_error().map(|d| (d.message(), d.where_()))));
    }
    db.batch_execute(&format!(
        "GRANT USAGE ON SCHEMA {ROWS}, {AUTH} TO {CALLER}; GRANT SELECT, UPDATE, DELETE ON {ROWS}.docs TO {CALLER}; SET search_path = {ROWS};
         INSERT INTO rule_slots VALUES
           ('read.edge', 'require', 'edge', ''), ('read.tree', 'require', 'tree', ''), ('write.edge', 'require', 'edge', ''),
           ('read.unless_tree', 'require', 'edge', ''), ('read.unless_tree', 'except', 'tree', ''),
           ('write.tree', 'require', 'tree', ''), ('delete.edge', 'require', 'edge', ''), ('delete.tree', 'require', 'tree', '');
         INSERT INTO docs VALUES
           ('top', 'e1', '{{read.edge,write.edge,delete.edge}}', ''), ('mid', 'e1', '{{read.edge}}', ''),
           ('leaf', 'e1', '{{read.tree}}', ''), ('barred', 'e1', '{{read.unless_tree}}', ''),
           ('low', 'e1', '{{read.edge,write.tree,delete.tree}}', '');
         INSERT INTO doc_shares VALUES
           ('ann', 'top', 'read.edge'), ('ann', 'top', 'write.edge'), ('ann', 'top', 'delete.edge'), ('ann', 'mid', 'read.edge'),
           ('ann', 'barred', 'read.unless_tree'), ('ann', 'low', 'read.edge');
         INSERT INTO doc_routes VALUES
           ('leaf', 'top', 'under', 'through_mid'), ('barred', 'top', 'under', 'through_mid'),
           ('low', 'top', 'under_write', 'through_mid'), ('low', 'top', 'under_drop', 'through_mid');
         INSERT INTO route_hops VALUES ('through_mid', 'mid', '', 'middle');"
    ))
    .expect("the rows");
}

fn reached(db: &mut Client, before: &str, kind: &str, op: &str) -> BTreeSet<String> {
    let mut tx = db.transaction().expect("a transaction");
    tx.batch_execute(before).expect("the change before");
    tx.batch_execute(&format!("SET LOCAL ROLE {CALLER}")).expect("the caller role");
    let held: Vec<String> = RULES.iter().chain(&["delete.edge"]).map(|r| format!("\"{r}\"")).collect();
    let claims = format!("{{\"sub\":\"ann\",\"estate_id\":\"e1\",\"kind\":\"{kind}\",\"rules_held\":[{}]}}", held.join(","));
    tx.execute("SELECT set_config('request.jwt.claims', $1, true)", &[&claims]).expect("the claims");
    let sql = match op {
        "select" => "SELECT id FROM docs",
        "update" => "UPDATE docs SET note = 'second' RETURNING id",
        _ => "DELETE FROM docs RETURNING id",
    };
    let got = tx.query(sql, &[]).unwrap_or_else(|e| panic!("{sql}: {e}")).iter().map(|r| r.get(0)).collect();
    tx.rollback().expect("rollback");
    got
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_route_holds_only_while_the_caller_passes_the_row_in_its_middle() {
    let url = std::env::var("DEMESNE_PG_URL").ok().filter(|v| !v.is_empty()).expect("set $DEMESNE_PG_URL to run the checks against a live Postgres");
    let mut db = Client::connect(&url, NoTls).expect("connect to $DEMESNE_PG_URL");
    install(&mut db);
    let shut = "INSERT INTO bars VALUES ('doc', 'mid', 'member', 'ann', 'e1', true, false, false)";
    let stuck = "INSERT INTO bars VALUES ('doc', 'mid', 'member', 'ann', 'e1', false, true, false)";
    let kept = "INSERT INTO bars VALUES ('doc', 'mid', 'member', 'ann', 'e1', false, false, true)";
    let elsewhere = "UPDATE docs SET estate_id = 'e2' WHERE id = 'mid'";
    let gone = "DELETE FROM docs WHERE id = 'mid'";
    let cases: [(&str, &str, &str, &str, &[&str]); 17] = [
        ("nothing bars the middle", "", "staff", "select", &["leaf", "low", "mid", "top"]),
        ("nothing bars the middle", "", "staff", "update", &["low", "top"]),
        ("nothing bars the middle", "", "staff", "delete", &["low", "top"]),
        ("the middle can't be read: its route ends, and so does the exception through it", shut, "staff", "select", &["barred", "low", "top"]),
        ("a middle merely unreadable stops no change", shut, "staff", "update", &["low", "top"]),
        ("nor a delete", shut, "staff", "delete", &["low", "top"]),
        ("the middle can't be changed: reading goes on", stuck, "staff", "select", &["leaf", "low", "mid", "top"]),
        ("a middle that can't be changed stops a change beneath it", stuck, "staff", "update", &["top"]),
        ("and a delete", stuck, "staff", "delete", &["top"]),
        ("a middle that can't be deleted stops no change", kept, "staff", "update", &["low", "top"]),
        ("but stops a delete beneath it", kept, "staff", "delete", &["top"]),
        ("the middle is gone", gone, "staff", "select", &["barred", "low", "top"]),
        ("the middle is gone", gone, "staff", "update", &["top"]),
        ("the middle is gone", gone, "staff", "delete", &["top"]),
        ("the middle is another estate's", elsewhere, "staff", "select", &["barred", "low", "top"]),
        ("a claim the permission asks is not carried", "", "guest", "update", &["top"]),
        ("a claim the permission asks is not carried", "", "guest", "delete", &["top"]),
    ];
    let wrong: Vec<String> = cases
        .into_iter()
        .filter_map(|(what, before, kind, op, want)| {
            let got = reached(&mut db, before, kind, op);
            (got != want.iter().map(ToString::to_string).collect()).then(|| format!("{op}: {what}: got {got:?}, want {want:?}"))
        })
        .collect();
    assert_eq!(wrong, [] as [String; 0]);
    db.batch_execute(&format!("RESET search_path; DROP SCHEMA {ROWS} CASCADE; DROP SCHEMA {AUTH} CASCADE;")).expect("drop the schemas");
}
