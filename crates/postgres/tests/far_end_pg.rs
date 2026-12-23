use postgres::{Client, NoTls};
use std::collections::BTreeSet;

fn spec(at: &str, asks: &str) -> String {
    let rule = |prefix: &str, lent: &str| {
        format!(
            "some r in rules_live prefix \"{prefix}\" held rules_held (every s in rule_slots(rule) where role = \"require\" nonempty and none where role = \"except\" ((@slot(kind, \"edge\") and shared) + (@slot(kind, \"lend\") and {lent}) + (@slot(kind, \"lend\") and @slot(role, \"except\") and @gone(named))))"
        )
    };
    format!(
        "definers schema \"{at}_auth\"\ntables schema \"{at}_rows\"\ntopology {{ level estate }}\nsubject member {{ anchor estate; reach self; identifies sub; roles none }}\nobject doc {{\n  table docs\n  scoped estate\n  nested 0\n  relation shared: member via edge doc_shares(member_id, doc_id) key rule\n  relation lent: member via composition doc_routes(below_id, above_id) where chain = \"lent\" slot field from param path trail along (every h in trail_hops(trail) (@slot(kind, \"live\") and @holds_at(doc_id, rule slot field for select))) {asks}\n  relation next_lent: member via composition doc_routes(below_id, above_id) where chain = \"next\" slot field from param\n  relation named: member via composition doc_names(doc_id, named_id) slot field from param\n  permission view = {} @rls maps select\n  require view = @within(estate) and {}\n  permission may_pass = @within(estate) and {} @rls predicate\n}}\n",
        rule("read.", "lent"),
        rule("org.", "lent"),
        rule("org.", "next_lent"),
    )
}

fn install(db: &mut Client, at: &str, asks: &str) {
    let src = if asks.is_empty() { spec(at, asks).lines().filter(|l| !l.contains("may_pass")).collect::<Vec<_>>().join("\n") } else { spec(at, asks) };
    install_spec(db, at, &src);
}

fn install_spec(db: &mut Client, at: &str, src: &str) {
    let s = demesne_syntax::parse(src).unwrap_or_else(|e| panic!("the spec parses: {e}\n{src}"));
    demesne_emit_sql::validate(&s).unwrap_or_else(|e| panic!("the spec validates: {e}\n{src}"));
    let sql = demesne_emit_sql::Sql::new(&s);
    let (defs, rls) = (sql.emit_definers().expect("the definers compile"), sql.emit_rls().expect("the policies compile"));
    assert_eq!(rls.unsupported, [] as [String; 0]);
    db.batch_execute(&format!(
        "DROP SCHEMA IF EXISTS {at}_rows CASCADE; DROP SCHEMA IF EXISTS {at}_auth CASCADE; CREATE SCHEMA {at}_rows; CREATE SCHEMA {at}_auth;
         DO $$ BEGIN CREATE ROLE {at}_caller NOLOGIN; EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$;
         SET search_path = {at}_rows;
         CREATE TABLE docs (id text PRIMARY KEY, estate_id text, rules_live text[], root_id text REFERENCES docs ON DELETE CASCADE);
         CREATE TABLE rule_slots (rule text, role text, kind text, param text);
         CREATE TABLE doc_shares (member_id text, doc_id text, rule text);
         CREATE TABLE doc_routes (below_id text REFERENCES docs ON DELETE CASCADE, above_id text REFERENCES docs ON DELETE CASCADE, chain text, field text, trail text);
         CREATE TABLE trail_hops (trail text, doc_id text, rule text, kind text, field text);
         CREATE TABLE doc_names (doc_id text REFERENCES docs ON DELETE CASCADE, field text, named text, named_id text REFERENCES docs ON DELETE SET NULL);
         CREATE TABLE doc_acl (doc_id text, principal_kind text, principal_id text, access text);
         RESET search_path;"
    ))
    .expect("fresh schemas and tables");
    for stmt in [demesne_emit_sql::definers_sql(&defs), rls.enablement_sql(), rls.policy_sql(&format!("{at}_caller"))] {
        db.batch_execute(&stmt).unwrap_or_else(|e| panic!("apply: {:?}", e.as_db_error().map(|d| (d.message(), d.where_()))));
    }
    db.batch_execute(&format!(
        "GRANT USAGE ON SCHEMA {at}_rows, {at}_auth TO {at}_caller; GRANT SELECT, UPDATE, DELETE ON {at}_rows.docs TO {at}_caller; SET search_path = {at}_rows;
         INSERT INTO rule_slots VALUES
           ('read.edge', 'require', 'edge', ''), ('read.lend', 'require', 'lend', 'team'),
           ('read.unless', 'require', 'edge', ''), ('read.unless', 'except', 'lend', 'team'),
           ('org.edge', 'require', 'edge', ''), ('org.lend', 'require', 'lend', 'team'),
           ('org.unless', 'require', 'edge', ''), ('org.unless', 'except', 'lend', 'team');
         INSERT INTO docs VALUES
           ('source', 'e1', '{{read.edge,org.edge}}'), ('lender', 'e1', '{{read.edge,org.lend}}'), ('borrower', 'e1', '{{read.lend,org.edge}}'),
           ('deeper', 'e1', '{{read.edge,org.edge}}'),
           ('barring', 'e1', '{{read.edge,org.unless}}'), ('under_barring', 'e1', '{{read.lend,org.edge}}'),
           ('unless_one', 'e1', '{{read.unless,org.edge}}'), ('unless_two', 'e1', '{{read.unless,org.edge}}'), ('unless_none', 'e1', '{{read.unless,org.edge}}'),
           ('unless_elsewhere', 'e1', '{{read.unless,org.edge}}'), ('unless_org', 'e1', '{{read.edge,org.unless}}');
         INSERT INTO doc_routes VALUES
           ('lender', 'source', 'lent', 'team', 't'), ('lender', 'source', 'next', 'team', 't'), ('borrower', 'lender', 'lent', 'team', 't'), ('borrower', 'lender', 'next', 'team', 't'),
           ('barring', 'source', 'lent', 'team', 't'), ('barring', 'source', 'next', 'team', 't'), ('under_barring', 'barring', 'lent', 'team', 't'), ('under_barring', 'barring', 'next', 'team', 't'),
           ('unless_one', 'source', 'lent', 'team', 't'), ('unless_two', 'source', 'lent', 'team', 't'), ('unless_two', 'deeper', 'lent', 'team', 't'), ('unless_org', 'source', 'lent', 'team', 't'), ('unless_org', 'source', 'next', 'team', 't');
         INSERT INTO doc_names SELECT below_id, field, above_id, above_id FROM doc_routes WHERE chain = 'lent';
         INSERT INTO doc_names VALUES ('unless_elsewhere', 'friend', 'source', 'source');
         INSERT INTO doc_shares SELECT m, d.id, r FROM docs d, unnest(d.rules_live) r, unnest(ARRAY['ann', 'bob', 'cat']) m
           WHERE r IN ('read.edge', 'read.unless', 'org.edge', 'org.unless') AND NOT (m = 'bob' AND d.id = 'source') AND NOT (m = 'cat' AND d.id = 'deeper');"
    ))
    .expect("the rows");
}

fn reads(db: &mut Client, at: &str, before: &str, who: &str) -> BTreeSet<String> {
    tried(db, at, before, who, "SELECT id FROM docs")
}

fn tried(db: &mut Client, at: &str, before: &str, who: &str, sql: &str) -> BTreeSet<String> {
    let mut tx = db.transaction().expect("a transaction");
    tx.batch_execute(before).expect("the change before");
    tx.batch_execute(&format!("SET LOCAL ROLE {at}_caller")).expect("the caller role");
    let held = ["read.edge", "read.lend", "read.unless", "write.edge", "org.edge", "org.lend", "org.unless"].map(|r| format!("\"{r}\"")).join(",");
    tx.execute("SELECT set_config('request.jwt.claims', $1, true)", &[&format!("{{\"sub\":\"{who}\",\"estate_id\":\"e1\",\"rules_held\":[{held}]}}")])
        .expect("the claims");
    let got = tx.query(sql, &[]).unwrap_or_else(|e| panic!("{e}")).iter().map(|r| r.get(0)).collect();
    tx.rollback().expect("rollback");
    got
}

type Case<'a> = (&'a str, &'a str, &'a str, &'a [&'a str], &'a [&'a str]);

fn wrong(db: &mut Client, at: &str, cases: &[Case<'_>]) -> Vec<String> {
    cases
        .iter()
        .filter_map(|(what, before, who, shown, kept)| {
            let got = reads(db, at, before, who);
            let missing: Vec<&&str> = shown.iter().filter(|id| !got.contains(**id)).collect();
            let let_in: Vec<&&str> = kept.iter().filter(|id| got.contains(**id)).collect();
            (!missing.is_empty() || !let_in.is_empty()).then(|| format!("{who}, {what}: not shown {missing:?}, shown {let_in:?}"))
        })
        .collect()
}

fn connect() -> Client {
    let url = std::env::var("DEMESNE_PG_URL").ok().filter(|v| !v.is_empty()).expect("set $DEMESNE_PG_URL to run the checks against a live Postgres");
    Client::connect(&url, NoTls).expect("connect to $DEMESNE_PG_URL")
}

fn dropped(db: &mut Client, at: &str) {
    db.batch_execute(&format!("RESET search_path; DROP SCHEMA {at}_rows CASCADE; DROP SCHEMA {at}_auth CASCADE;")).expect("drop the schemas");
}

const SOURCE_BORROWS: &str = "UPDATE docs SET rules_live = '{read.edge,org.lend}' WHERE id = 'source'; INSERT INTO doc_routes VALUES ('source', 'deeper', 'lent', 'team', 't'), ('source', 'deeper', 'next', 'team', 't')";

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_far_end_asked_its_own_permission_follows_one_step_and_no_more() {
    let (mut db, at) = (connect(), "demesne_far_end");
    install(&mut db, at, "asks may_pass for select");
    let found = wrong(
        &mut db,
        at,
        &[
            ("who reads the source reads what its borrower lends", "", "ann", &["source", "lender", "borrower"], &["barring", "under_barring"]),
            ("who doesn't, reads neither", "", "bob", &["barring", "under_barring"], &["source", "lender", "borrower"]),
            ("one step more is read at its own row, and not through a borrow of it", SOURCE_BORROWS, "ann", &["deeper", "source", "lender"], &["borrower"]),
            ("whom the step past refuses is let in nowhere", SOURCE_BORROWS, "cat", &[], &["deeper", "source", "lender", "borrower"]),
            ("an exception past its step bars whom it can't decide", SOURCE_BORROWS, "cat", &["barring"], &["under_barring"]),
            ("and nobody whom the row there refuses itself", SOURCE_BORROWS, "bob", &["barring", "under_barring"], &["source"]),
            ("a lender of another estate lends nothing", "UPDATE docs SET estate_id = 'e2' WHERE id = 'lender'", "ann", &["source"], &["lender", "borrower"]),
        ],
    );
    assert_eq!(found, [] as [String; 0]);
    dropped(&mut db, at);
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_far_end_asked_its_require_ends_where_the_require_follows_a_chain() {
    let (mut db, at) = (connect(), "demesne_far_end_require");
    install(&mut db, at, "");
    let found = wrong(&mut db, at, &[("the lender's own rule is cut there", "", "ann", &["source", "lender"], &["borrower"])]);
    assert_eq!(found, [] as [String; 0]);
    dropped(&mut db, at);
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn an_exception_still_bars_when_the_row_it_names_is_deleted() {
    let (mut db, at) = (connect(), "demesne_gone");
    install(&mut db, at, "asks may_pass for select");
    let gone = "DELETE FROM docs WHERE id = 'source'";
    let named = ["unless_one", "unless_two", "unless_org"];
    let found = wrong(
        &mut db,
        at,
        &[
            ("who reads the source is barred", "", "ann", &["unless_none", "unless_elsewhere"], &named),
            ("who doesn't isn't", "", "bob", &["unless_none", "unless_elsewhere", "unless_one", "unless_org"], &["unless_two"]),
            ("the source deleted, still barred", gone, "ann", &["unless_none", "unless_elsewhere"], &["source", "unless_one", "unless_two", "unless_org"]),
            ("and so is whoever couldn't read it", gone, "bob", &["unless_none", "unless_elsewhere"], &named),
            ("one of two deleted bars as one of one does", gone, "cat", &["unless_none"], &["unless_two"]),
            (
                "its name taken off, nothing bars",
                &format!("{gone}; DELETE FROM doc_names WHERE named = 'source'"),
                "ann",
                &["unless_one", "unless_org", "unless_none"],
                &["unless_two"],
            ),
            (
                "it comes back under its id and its name is laid anew",
                &format!(
                    "{gone}; INSERT INTO docs VALUES ('source', 'e1', '{{read.edge,org.edge}}'); UPDATE doc_names SET named_id = named WHERE named = 'source'"
                ),
                "bob",
                &["unless_one", "unless_org"],
                &[],
            ),
        ],
    );
    assert_eq!(found, [] as [String; 0]);
    dropped(&mut db, at);
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_change_asks_who_reads_the_lender_where_its_chain_is_followed_for_select() {
    let mut db = connect();
    for (at, chain, changed) in [("demesne_followed", "org_lent", ["lender"].as_slice()), ("demesne_followed_as_a_change", "lent", [].as_slice())] {
        let asks = "asks may_pass for select";
        let read = spec(at, asks);
        let lent = read.lines().find(|l| l.contains("relation lent:")).expect("the chain");
        let org_lent = lent.replace("relation lent:", "relation org_lent:").replace(asks, &format!("followed for select {asks}"));
        let require = read
            .lines()
            .find(|l| l.contains("require view"))
            .expect("the require")
            .replace("require view", "require edit")
            .replace("and lent)", &format!("and {chain})"));
        let edit = "  permission edit = some r in rules_live prefix \"write.\" held rules_held (every s in rule_slots(rule) where role = \"require\" nonempty (@slot(kind, \"edge\") and shared)) @rls maps update blind";
        install_spec(&mut db, at, &read.replace("  require view", &format!("{org_lent}\n{edit}\n{require}\n  require view")));
        db.batch_execute(
            "INSERT INTO rule_slots VALUES ('write.edge', 'require', 'edge', '');
             UPDATE docs SET rules_live = rules_live || '{write.edge}'::text[] WHERE id = 'lender';
             INSERT INTO doc_shares SELECT m, 'lender', 'write.edge' FROM unnest(ARRAY['ann', 'bob']) m",
        )
        .expect("the lender may be changed");
        for (who, want) in [("ann", changed), ("bob", &[])] {
            let got = tried(&mut db, at, "", who, "UPDATE docs SET estate_id = estate_id RETURNING id");
            assert_eq!(got, want.iter().map(ToString::to_string).collect(), "{who}, by {chain}");
        }
        dropped(&mut db, at);
    }
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_copy_is_asked_by_the_routes_and_the_names_of_the_record_it_copies() {
    let mut db = connect();
    let copies = "INSERT INTO docs SELECT id || '_copy', estate_id, rules_live, id FROM docs WHERE id IN ('borrower', 'unless_one', 'unless_none', 'under_barring', 'lender')";
    let shares = "INSERT INTO doc_shares SELECT member_id, doc_id || '_copy', rule FROM doc_shares WHERE doc_id || '_copy' IN (SELECT id FROM docs)";
    let gone = format!("{copies}; DELETE FROM docs WHERE id = 'source'");
    let keyed = |at: &str| {
        let bound = "slot field from param";
        let src = spec(at, "asks may_pass for select")
            .replace(bound, &format!("{bound} on root_id or id"))
            .replace("doc_shares(member_id, doc_id) key rule", "doc_shares(member_id, doc_id) key rule on root_id or id");
        assert_eq!(src.matches(" on root_id or id").count(), 4, "both chains, what says the names, and the shares");
        src
    };
    let cases: [Case<'_>; 5] = [
        ("who reads the lender reads the borrower and its copy", copies, "ann", &["borrower", "borrower_copy", "lender_copy"], &[]),
        ("who doesn't, reads neither", copies, "bob", &["under_barring_copy"], &["borrower", "borrower_copy", "lender_copy"]),
        ("an exception bars from the copy too", copies, "ann", &["unless_none_copy"], &["unless_one", "unless_one_copy", "under_barring_copy"]),
        ("and lets by whom it doesn't name", copies, "bob", &["unless_none_copy", "unless_one", "unless_one_copy"], &[]),
        ("what it names deleted, the copy is barred as the record is", &gone, "bob", &["unless_none_copy"], &["unless_one", "unless_one_copy"]),
    ];
    let at = "demesne_copies";
    install_spec(&mut db, at, &keyed(at));
    assert_eq!(wrong(&mut db, at, &cases), [] as [String; 0]);
    dropped(&mut db, at);
    let at = "demesne_copies_by_id";
    install(&mut db, at, "asks may_pass for select");
    let by_id = reads(&mut db, at, &format!("{copies}; {shares}"), "ann");
    assert!(by_id.contains("unless_one_copy") && !by_id.contains("borrower_copy"), "asked by its own id a copy has no routes: {by_id:?}");
    dropped(&mut db, at);
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_copy_is_asked_by_its_records_grants_in_a_rule_alone() {
    let mut db = connect();
    let src = |at: &str, on: &str| {
        let slot = |access: &str| format!("(@slot(kind, \"edge\") and shared) + (@slot(kind, \"grant\") and grantee:{access}{on})");
        let rule = |access: &str| {
            format!("some r in rules_live (every s in rule_slots(rule) where role = \"require\" nonempty and none where role = \"except\" ({}))", slot(access))
        };
        format!(
            "definers schema \"{at}_auth\"\ntables schema \"{at}_rows\"\ntopology {{ level estate }}\nsubject member {{ anchor estate; reach self; identifies sub; roles none }}\nobject doc {{\n  table docs\n  scoped estate\n  relation grantee: member via grant doc_acl(doc_id, principal_kind, principal_id, access)\n  relation shared: member via edge doc_shares(member_id, doc_id) key rule on root_id or id\n  permission view = grantee:read + {} @rls maps select\n  permission edit = grantee:write + {} @rls maps update blind\n  permission delete = grantee:delete + {} @rls maps delete blind\n}}\n",
            rule("read"),
            rule("write"),
            rule("delete")
        )
    };
    let rows = "INSERT INTO rule_slots VALUES ('given', 'require', 'grant', ''), ('unless', 'require', 'edge', ''), ('unless', 'except', 'grant', '');
        INSERT INTO docs VALUES ('letting', 'e1', '{given}'), ('barring_all', 'e1', '{unless}'), ('plain', 'e1', '{}');
        INSERT INTO docs SELECT id || '_copy', estate_id, rules_live, id FROM docs WHERE id IN ('letting', 'barring_all', 'plain');
        INSERT INTO doc_shares SELECT m, 'barring_all', 'unless' FROM unnest(ARRAY['ann', 'bob']) m;
        INSERT INTO doc_acl SELECT d, 'member', 'ann', a FROM unnest(ARRAY['letting', 'plain']) d, unnest(ARRAY['read', 'write', 'delete']) a;
        INSERT INTO doc_acl SELECT 'barring_all', 'member', 'cat', a FROM unnest(ARRAY['read', 'write', 'delete']) a;
        INSERT INTO doc_shares VALUES ('cat', 'barring_all', 'unless')";
    let change = "UPDATE docs SET estate_id = estate_id RETURNING id";
    let found = |db: &mut Client, at: &str, who: &str, sql: &str| -> Vec<String> {
        tried(db, at, rows, who, sql).into_iter().filter(|id| ["letting", "barring_all", "plain"].iter().any(|of| id.starts_with(of))).collect()
    };
    let (at, by_id) = ("demesne_granted", "demesne_granted_by_id");
    install_spec(&mut db, at, &src(at, " on root_id or id"));
    install_spec(&mut db, by_id, &src(by_id, ""));
    for sql in ["SELECT id FROM docs", change, "DELETE FROM docs RETURNING id"] {
        let mut asked = |at: &str, who: &str| {
            db.batch_execute(&format!("SET search_path = {at}_rows")).expect("the schema");
            found(&mut db, at, who, sql)
        };
        assert_eq!(
            asked(at, "ann"),
            ["barring_all", "barring_all_copy", "letting", "letting_copy", "plain"],
            "{sql}: let in to the copy by the rule, and not by the bare grant"
        );
        assert_eq!(asked(at, "bob"), ["barring_all", "barring_all_copy"], "{sql}: whom no grant names");
        assert_eq!(asked(by_id, "ann"), ["barring_all", "barring_all_copy", "letting", "plain"], "{sql}: by its own id the copy misses whom the rule lets in");
        assert!(!asked(at, "cat").contains(&"barring_all_copy".to_string()), "{sql}: barred from the record's copy");
        assert!(asked(by_id, "cat").contains(&"barring_all_copy".to_string()), "{sql}: by its own id the copy misses whom the exception bars");
    }
    dropped(&mut db, at);
    dropped(&mut db, by_id);
}
