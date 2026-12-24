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
         CREATE TABLE docs (id text PRIMARY KEY, estate_id text, rules_live text[], root_id text REFERENCES docs ON DELETE CASCADE, made integer, alone text);
         CREATE TABLE rule_slots (rule text, role text, kind text, param text);
         CREATE TABLE doc_shares (member_id text, doc_id text, rule text);
         CREATE TABLE doc_routes (below_id text REFERENCES docs ON DELETE CASCADE, above_id text REFERENCES docs ON DELETE CASCADE, chain text, field text, trail text);
         CREATE TABLE trail_hops (trail text, doc_id text, rule text, kind text, field text);
         CREATE TABLE doc_names (doc_id text REFERENCES docs ON DELETE CASCADE, field text, named text, named_id text REFERENCES docs ON DELETE SET NULL);
         CREATE TABLE pages (id text PRIMARY KEY, estate_id text, doc_id text);
         CREATE TABLE doc_acl (doc_id text, principal_kind text, principal_id text, access text);
         RESET search_path;"
    ))
    .expect("fresh schemas and tables");
    for stmt in [demesne_emit_sql::definers_sql(&defs), rls.enablement_sql(), rls.policy_sql(&format!("{at}_caller"))] {
        db.batch_execute(&stmt).unwrap_or_else(|e| panic!("apply: {:?}", e.as_db_error().map(|d| (d.message(), d.where_()))));
    }
    db.batch_execute(&format!(
        "GRANT USAGE ON SCHEMA {at}_rows, {at}_auth TO {at}_caller; GRANT SELECT, UPDATE, DELETE ON {at}_rows.docs TO {at}_caller; GRANT SELECT ON {at}_rows.pages TO {at}_caller; SET search_path = {at}_rows;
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
    let held = ["read.edge", "read.lend", "read.unless", "read.desk", "write.edge", "org.edge", "org.lend", "org.unless"].map(|r| format!("\"{r}\"")).join(",");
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

const TWO_SLOTS: &str = "INSERT INTO rule_slots VALUES ('read.desk', 'require', 'lend', 'desk');
  INSERT INTO docs VALUES ('by_team', 'e1', '{read.lend,org.edge}'), ('by_desk', 'e1', '{read.desk,org.edge}');
  INSERT INTO doc_routes SELECT d, above, 'lent', field, 't' FROM unnest(ARRAY['by_team', 'by_desk']) d, (VALUES ('source', 'team'), ('deeper', 'desk')) l(above, field);
  INSERT INTO doc_shares SELECT m, d, 'org.edge' FROM unnest(ARRAY['ann', 'bob', 'cat']) m, unnest(ARRAY['by_team', 'by_desk']) d;
  INSERT INTO pages VALUES ('p_by_team', 'e1', 'by_team'), ('p_by_desk', 'e1', 'by_desk')";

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

fn install_through(db: &mut Client, at: &str) {
    let rule = "@within(estate) and @claim(\"estate_id\", \"e1\") and @row(alone, \"true\")";
    let made = format!(
        "  projection lent_ids(id text) through lent window by made integer descending, id text = {rule}\n  projection lent_old(id text) through lent window by made integer, id text = {rule}\n  projection lent_word(id text) through lent sample 5 = {rule}\n  permission may_pass"
    );
    install_spec(db, at, &spec(at, "asks may_pass for select").replacen("  permission may_pass", &made, 1));
    db.batch_execute(&format!("UPDATE docs SET made = length(id) % 3, alone = 'true'; CREATE FUNCTION {at}_auth.every_doc() RETURNS SETOF {at}_rows.docs LANGUAGE sql SECURITY DEFINER AS 'SELECT * FROM {at}_rows.docs'; GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA {at}_auth TO {at}_caller"))
        .expect("the order and the leave to call");
}

type Place = Option<(i32, String)>;

const ORDERS: [(&str, &str); 4] =
    [("lent_ids", "made DESC, id"), ("lent_ids_back", "made, id DESC"), ("lent_old", "made, id"), ("lent_old_back", "made DESC, id DESC")];

fn window(db: &mut Client, at: &str, before: &str, who: &str, (name, most): (&str, i32), from: &Place) -> (Vec<String>, bool, Place) {
    let place = from.as_ref().map_or("NULL, NULL".to_string(), |(made, id)| format!("{made}, '{id}'"));
    let sql = format!(
        "SELECT concat_ws('|', (SELECT string_agg(i || '<' || f, ',') FROM unnest(ids, far_ids) AS u(i, f)), 'end ' || ended, 'at ' || stopped_made, 'id ' || stopped_id) FROM {at}_auth.{name}({place}, {most})"
    );
    let answers = tried(db, at, before, who, &sql);
    let answer = answers.first().expect("one answer").clone();
    let of = |what: &str| answer.split('|').find_map(|part| part.strip_prefix(what)).map(str::to_owned);
    let pairs = answer.split('|').filter(|part| part.contains('<')).flat_map(|part| part.split(',')).map(str::to_owned).collect();
    let place = of("at ").zip(of("id ")).map(|(made, id)| (made.parse().expect("the order's number"), id));
    (pairs, of("end ").as_deref() == Some("true"), place)
}

const HOPS: &str = "UPDATE doc_routes SET trail = 'far' WHERE below_id = 'unless_one'; INSERT INTO trail_hops VALUES ('far', 'deeper', 'org.edge', 'live', 'team'), ('far', 'deeper', 'org.edge', 'live', 'none')";

fn found_by_windows(db: &mut Client, at: &str, before: &str, who: &str, by: (&str, i32)) -> BTreeSet<String> {
    let (mut found, mut from) = (BTreeSet::new(), None);
    for _ in 0..20 {
        let (pairs, ended, stopped) = window(db, at, before, who, by, &from);
        found.extend(pairs.iter().map(|pair| pair.split('<').next().expect("a row").to_owned()));
        assert_eq!(ended, stopped.is_none(), "an answer says where it stopped, or that it ended");
        if ended {
            return found;
        }
        from = stopped;
    }
    panic!("{by:?} goes on after 20 windows");
}

fn stops_of(db: &mut Client, at: &str, before: &str, by: (&str, i32)) -> Vec<String> {
    let (mut stops, mut from) = (Vec::new(), None);
    while let (_, false, Some(place)) = window(db, at, before, "ann", by, &from) {
        stops.push(place.1.clone());
        assert!(stops.len() <= 11, "{by:?} goes on: {stops:?}");
        from = Some(place);
    }
    stops
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_window_names_the_rows_the_chain_lets_the_caller_reach_whatever_its_size_and_direction() {
    let (mut db, at) = (connect(), "demesne_through");
    install_through(&mut db, at);
    let mut named = 0;
    for (before, who) in ["", SOURCE_BORROWS, HOPS].into_iter().flat_map(|before| ["ann", "bob", "cat", "dan"].map(|who| (before, who))) {
        let reached = tried(
            &mut db,
            at,
            before,
            who,
            &format!(
                "SELECT id FROM unnest(ARRAY['source', 'lender', 'borrower', 'deeper', 'barring', 'under_barring', 'unless_one', 'unless_two', 'unless_none', 'unless_elsewhere', 'unless_org']) AS id WHERE {at}_auth.doc_composition_lent(id, 'read', 'team')"
            ),
        );
        for (name, most) in ORDERS.into_iter().map(|(name, _)| name).flat_map(|name| [1, 3, 11, 50].map(|most| (name, most))) {
            let found = found_by_windows(&mut db, at, before, who, (name, most));
            assert_eq!(found, reached, "{who}, {name} by {most}, after {before:?}");
        }
        named += reached.len();
    }
    assert!(named > 0, "somebody reaches something");
    dropped(&mut db, at);
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_far_row_is_named_where_the_walk_and_its_own_permission_both_let_the_caller_in() {
    let (mut db, at) = (connect(), "demesne_through_both");
    install_through(&mut db, at);
    let written: String = db.query_one(&format!("SELECT pg_get_functiondef('{at}_auth.lent_ids'::regproc)"), &[]).expect("the function").get(0);
    let set = "(ARRAY(SELECT w.demesne_ancestor FROM demesne_walked w)) AS demesne_ancestor";
    let asked = format!("demesne_far AS MATERIALIZED (SELECT {at}_auth.doc_passes_may_pass_for_select_among{set}");
    assert_eq!(written.matches(&asked).count(), 1, "asked once, of the whole set the walk lets in: {written}");
    assert!(!written.contains("doc_passes_may_pass_for_select("), "and of no row by itself: {written}");
    let walk = written.replace(&asked, &format!("demesne_far AS MATERIALIZED (SELECT unnest{set}")).replace("lent_ids", "lent_walk");
    db.batch_execute(&format!("{walk}; GRANT EXECUTE ON FUNCTION {at}_auth.lent_walk TO {at}_caller")).expect("the walk alone");
    let without = |rule: &str| format!("DELETE FROM doc_shares WHERE member_id = 'ann' AND doc_id = 'source' AND rule = '{rule}'");
    let (unread, barred) = (without("read.edge"), without("org.edge"));
    let mut seen = BTreeSet::new();
    for (before, who) in ["", SOURCE_BORROWS, HOPS, &unread, &barred].into_iter().flat_map(|before| ["ann", "bob", "cat", "dan"].map(|who| (before, who))) {
        let mut named = |name: &str| -> BTreeSet<String> { window(&mut db, at, before, who, (name, 50), &None).0.into_iter().collect() };
        let (both, walked) = (named("lent_ids"), named("lent_walk"));
        let passed = tried(&mut db, at, before, who, &format!("SELECT id FROM {at}_auth.every_doc() WHERE {at}_auth.doc_passes_may_pass_for_select(id)"));
        let far = |pair: &str| pair.split('<').nth(1).expect("a far row").to_owned();
        assert_eq!(both, walked.iter().filter(|pair| passed.contains(&far(pair))).cloned().collect(), "{who}, after {before:?}");
        seen.extend(walked.iter().map(|pair| (true, passed.contains(&far(pair)))));
        let walked_to: BTreeSet<String> = walked.iter().map(|pair| far(pair)).collect();
        seen.extend(["source", "deeper"].into_iter().filter(|id| passed.contains(*id) && !walked_to.contains(*id)).map(|_| (false, true)));
    }
    assert_eq!(seen, BTreeSet::from([(false, true), (true, false), (true, true)]), "the walk's no, the permission's no, and both saying yes");
    dropped(&mut db, at);
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn every_function_written_for_the_listing_is_read_whole() {
    let (mut db, at) = (connect(), "demesne_through_called");
    install_through(&mut db, at);
    let every = format!("SELECT array_agg(oid::regprocedure::text) FROM pg_proc WHERE pronamespace = '{at}_auth'::regnamespace");
    let functions: Vec<String> = db.query_one(&every, &[]).expect("the functions").get(0);
    let called = demesne_postgres::call_functions(&mut db, &functions, "request.jwt.claims").expect("called");
    assert!(called.wrong.is_empty() && called.unread.is_empty(), "{called:#?}");
    assert_eq!(called.whole, functions.len());
    dropped(&mut db, at);
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_set_lets_in_the_rows_the_one_by_one_function_lets_in() {
    let (mut db, at) = (connect(), "demesne_among");
    install_through(&mut db, at);
    let one = format!("{at}_auth.doc_passes_may_pass_for_select");
    let written: String = db.query_one(&format!("SELECT prosrc FROM pg_proc WHERE oid = '{one}_among'::regproc"), &[]).expect("the function").get(0);
    assert!(
        written.contains("RETURN QUERY SELECT unnest(ARRAY(SELECT docs.id::text FROM docs WHERE docs.id = ANY(p_doc_ids["),
        "the rows stand beneath the claims, never joined to them: {written}"
    );
    let who_may = |name: &str| format!("SELECT coalesce(proacl::text, 'nobody named') FROM pg_proc WHERE oid = '{name}'::regproc");
    let [of_one, of_a_set]: [String; 2] = [one.clone(), format!("{one}_among")].map(|name| {
        db.batch_execute(&format!("REVOKE ALL ON FUNCTION {name} FROM {at}_caller")).expect("the test's own grant taken back");
        db.query_one(&who_may(&name), &[]).expect("who may").get(0)
    });
    assert_eq!(of_one, of_a_set, "whoever may ask of a set may ask of a row, and nobody else");
    db.batch_execute(&format!("GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA {at}_auth TO {at}_caller")).expect("the leave to call");
    let every = "ARRAY(SELECT id FROM {at}_auth.every_doc())".replace("{at}", at);
    let wide = format!(
        "(SELECT array_agg(CASE WHEN n IN (1, 5000, 5001, 10000, 10001) THEN d.id ELSE 'none' || n END ORDER BY n) FROM generate_series(1, 10001) n CROSS JOIN (SELECT id FROM {at}_auth.every_doc() ORDER BY id) d)"
    );
    let sets = [
        ("every row", every.clone()),
        ("none", "'{}'::text[]".into()),
        ("no set", "NULL::text[]".into()),
        ("one unknown, one null, each twice", format!("ARRAY['nowhere', NULL, 'nowhere', NULL]::text[] || {every} || {every}")),
        ("more than are asked at once", wide),
    ];
    let source = |name: &str| format!("SELECT prosrc, provolatile::text FROM pg_proc WHERE oid = '{name}'::regproc");
    let row = db.query_one(&source(&one), &[]).expect("the twin");
    let of_one: String = row.get(0);
    let rule = of_one.split_once("docs.id = p_doc_id AND ").and_then(|(_, rest)| rest.split_once(") FROM (SELECT NULLIF(")).expect("the rule alone").0;
    assert!(rule.len() > 200 && written.contains(rule), "both ask one rule, letter for letter: {rule}");
    let kind: String = db.query_one(&source(&format!("{one}_among")), &[]).expect("the function").get(1);
    assert_eq!(kind, "s", "every part of a set is asked in the snapshot of the statement that asks");
    let alone = format!(
        "SELECT count(*) FROM pg_proc f WHERE pronamespace = '{at}_auth'::regnamespace AND right(proname, 6) = '_among' AND NOT EXISTS (SELECT 1 FROM pg_proc t WHERE t.pronamespace = f.pronamespace AND t.proname = left(f.proname, -6))"
    );
    assert_eq!(db.query_one(&alone, &[]).expect("the twins").get::<_, i64>(0), 0, "no function asks a set without its twin that asks a row");
    let calls = {
        let mut tx = db.transaction().expect("a transaction");
        tx.batch_execute(&format!(
            "SET LOCAL track_functions = 'all'; SELECT set_config('request.jwt.claims', '{{\"sub\":\"ann\",\"estate_id\":\"e1\",\"rules_held\":[\"read.edge\",\"read.lend\",\"org.edge\",\"org.lend\"]}}', true); SELECT * FROM {at}_auth.lent_ids(NULL, NULL, 50)"
        ))
        .expect("one listing of several far rows");
        let counted = "SELECT coalesce(sum(calls) FILTER (WHERE funcname = 'doc_passes_may_pass_for_select_among'), 0)::int, coalesce(sum(calls) FILTER (WHERE funcname = 'doc_passes_may_pass_for_select'), 0)::int FROM pg_stat_xact_user_functions";
        let row = tx.query_one(counted, &[]).expect("the calls counted");
        let calls: (i32, i32) = (row.get(0), row.get(1));
        tx.rollback().expect("rollback");
        calls
    };
    assert_eq!(calls, (1, 0), "a listing asks its set once, whatever the plan, and no far row by itself");
    let mut let_in = 0;
    for (before, who) in ["", SOURCE_BORROWS, HOPS].into_iter().flat_map(|before| ["ann", "bob", "cat", "dan"].map(|who| (before, who))) {
        for (what, set) in &sets {
            let by_one = tried(&mut db, at, before, who, &format!("SELECT DISTINCT i FROM unnest({set}) i WHERE {one}(i)"));
            let by_set = tried(&mut db, at, before, who, &format!("SELECT DISTINCT i FROM {one}_among({set}) i"));
            assert_eq!(by_set, by_one, "{who}, {what}, after {before:?}");
            let_in += by_one.len();
        }
    }
    assert!(let_in > 0, "somebody is let in");
    dropped(&mut db, at);
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_window_names_each_far_row_shown_and_stops_at_the_last_row_it_looked_at() {
    let (mut db, at) = (connect(), "demesne_through_stop");
    install_through(&mut db, at);
    let pairs = |found: (Vec<String>, bool, Place)| found.0;
    let all = pairs(window(&mut db, at, "", "ann", ("lent_ids", 50), &None));
    assert!(["unless_two<deeper", "unless_two<source"].iter().all(|pair| all.iter().any(|p| p == pair)), "both far rows are named: {all:?}");
    let bob = pairs(window(&mut db, at, "", "bob", ("lent_ids", 50), &None));
    assert!(
        bob.iter().any(|p| p == "unless_two<deeper") && !bob.iter().any(|p| p.ends_with("<source")),
        "a far row the caller isn't shown is not named: {bob:?}"
    );
    let order = "UPDATE docs SET made = 1; UPDATE docs SET made = 9 WHERE id = 'source'; UPDATE docs SET made = 0 WHERE id = 'deeper'";
    let newest = window(&mut db, at, order, "bob", ("lent_ids", 1), &None);
    assert_eq!(newest, (vec![], false, Some((9, "source".into()))), "the last row looked at, though the caller isn't shown it");
    let oldest = window(&mut db, at, order, "bob", ("lent_ids_back", 1), &None);
    assert_eq!(oldest.2, Some((0, "deeper".into())), "the other order begins at the other end");
    let elsewhere = window(&mut db, at, "UPDATE docs SET estate_id = 'e2'", "ann", ("lent_ids", 1), &None);
    assert_eq!(elsewhere, (vec![], true, None), "rows of another estate are not looked at");
    let unmarked = window(&mut db, at, "UPDATE docs SET alone = 'false'", "ann", ("lent_ids", 1), &None);
    assert_eq!(unmarked, (vec![], true, None), "nor rows the rule leaves out");
    for (what, args) in
        [("no rows", "NULL, NULL, 0"), ("no number", "NULL, NULL, NULL"), ("half a place", "1, NULL, 5"), ("the other half", "NULL, 'source', 5")]
    {
        for (name, _) in ORDERS {
            let refused = db.query(&format!("SELECT * FROM {at}_auth.{name}({args})"), &[]).map(|_| ()).expect_err(what);
            assert_eq!(refused.code().map(postgres::error::SqlState::code), Some("22023"), "{what}: {refused}");
        }
    }
    dropped(&mut db, at);
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_sample_says_whether_every_row_of_it_reaches_one_the_caller_is_shown() {
    let (mut db, at) = (connect(), "demesne_through_word");
    install_through(&mut db, at);
    let only = |ids: &str| format!("UPDATE docs SET alone = CASE WHEN id IN ({ids}) THEN 'true' ELSE 'false' END");
    let (reached, one_not) = ("'lender', 'borrower', 'barring', 'unless_one', 'unless_two'", "'lender', 'borrower', 'barring', 'unless_one', 'source'");
    for (what, ids, who, want) in [
        ("every one reaches a row ann is shown", reached, "ann", "all"),
        ("bob isn't shown the source", reached, "bob", "some"),
        ("a row with no chain counts as not reached", one_not, "ann", "some"),
        ("one row fewer than the sample", "'lender', 'borrower', 'barring', 'unless_one'", "ann", "few"),
        ("no row at all", "''", "ann", "few"),
    ] {
        let said = tried(&mut db, at, &only(ids), who, &format!("SELECT {at}_auth.lent_word()"));
        assert_eq!(said.into_iter().collect::<Vec<_>>(), [want], "{what}");
    }
    dropped(&mut db, at);
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_window_passes_each_row_once_in_its_order_where_many_are_made_at_one_moment() {
    let (mut db, at) = (connect(), "demesne_through_ties");
    install_through(&mut db, at);
    for before in ["UPDATE docs SET made = 1", ""] {
        for (name, order) in ORDERS {
            let all = tried(&mut db, at, before, "ann", &format!("SELECT string_agg(id, ',' ORDER BY {order}) FROM {at}_auth.every_doc()"));
            let want: Vec<String> = all.first().expect("the rows in order").split(',').map(str::to_owned).collect();
            assert_eq!(want.len(), 11, "every row, seen or not");
            for most in [1, 2, 5] {
                let stops = stops_of(&mut db, at, before, (name, most));
                let passed: Vec<String> = want.chunks_exact(usize::try_from(most).expect("a size")).filter_map(|w| w.last().cloned()).collect();
                assert_eq!(stops, passed, "{name} by {most}, after {before:?}");
            }
        }
    }
    dropped(&mut db, at);
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_generated_column_is_worked_out_by_the_elements_a_row_holds() {
    let (mut db, at) = (connect(), "demesne_elements");
    let lines = "  elements ways = rules_live prefix \"read.\" joined\n  elements others = rules_live prefix \"read.\" except prefix \"read.s.\", \"read.standard\" any\n  permission may_pass";
    install_spec(&mut db, at, &spec(at, "asks may_pass for select").replacen("  permission may_pass", lines, 1));
    db.batch_execute(&format!(
        "ALTER TABLE {at}_rows.docs ADD COLUMN ways text NOT NULL GENERATED ALWAYS AS ({at}_auth.ways(rules_live)) STORED, ADD COLUMN others boolean NOT NULL GENERATED ALWAYS AS ({at}_auth.others(rules_live)) STORED; GRANT INSERT, UPDATE ON {at}_rows.docs TO {at}_caller"
    ))
    .expect("the columns");
    for (what, elements, ways, others) in [
        ("none", "NULL", "", false),
        ("an empty one", "'{}'", "", false),
        ("each once, in byte order, without the rest", "'{write.a,read.b,read.B,read.a,read.b,org.a,borrowed}'", "read.B read.a read.b", true),
        ("a null among them", "ARRAY[NULL, 'read.a']", "read.a", true),
        ("those passed over", "'{read.s.x,read.standard}'", "read.s.x read.standard", false),
        ("one beside them", "'{read.s.x,read.standard,read.standards}'", "read.s.x read.standard read.standards", true),
        ("one that only holds the prefix", "'{x.read.a}'", "", false),
    ] {
        let row = db.query_one(&format!("UPDATE {at}_rows.docs SET rules_live = {elements} WHERE id = 'source' RETURNING ways, others"), &[]).expect(what);
        assert_eq!((row.get::<_, &str>(0), row.get::<_, bool>(1)), (ways, others), "{what}");
    }
    let mut tx = db.transaction().expect("a transaction");
    tx.batch_execute(&format!("ALTER TABLE {at}_rows.docs DISABLE ROW LEVEL SECURITY; SET LOCAL ROLE {at}_caller; INSERT INTO {at}_rows.docs (id, estate_id, rules_live) VALUES ('new', 'e1', '{{read.a}}')"))
        .expect("whoever writes a row may run what its columns call");
    tx.rollback().expect("rollback");
    dropped(&mut db, at);
}

const NAMES_DOCS: &str = "object page {
  table pages
  scoped estate
  relation doc: member via object doc->view on doc_id asked together in setting docs_named
  permission view = @within(estate) and doc @rls maps select
}
";

fn install_with_pages(db: &mut Client, at: &str, src: &str) {
    install_spec(db, at, &format!("{src}\n{NAMES_DOCS}"));
    db.batch_execute(&format!("INSERT INTO {at}_rows.pages SELECT 'p_' || id, estate_id, id FROM {at}_rows.docs; UPDATE {at}_rows.docs SET alone = CASE id WHEN 'source' THEN 'ann' WHEN 'deeper' THEN 'dan' END WHERE id IN ('source', 'deeper'); UPDATE {at}_rows.docs SET root_id = CASE id WHEN 'barring' THEN 'deeper' ELSE 'source' END WHERE id IN ('barring', 'unless_none', 'borrower')")).expect("a page for each row, and the rows with a root");
}

fn asked_once_of_the_rows_named(db: &mut Client, at: &str) {
    let mut tx = db.transaction().expect("a transaction");
    tx.batch_execute(&format!(
        "SET LOCAL track_functions = 'all'; SELECT set_config('request.jwt.claims', '{{\"sub\":\"ann\",\"estate_id\":\"e1\",\"rules_held\":[\"read.edge\",\"read.lend\",\"org.edge\",\"org.lend\"]}}', true), set_config('request.docs_named', '[\"lender\",\"borrower\",\"source\"]', true); SELECT {at}_auth.doc_can_view_named_in_docs_named()"
    ))
    .expect("three rows named");
    let mut calls = |function: &str| -> i64 {
        let counted = "SELECT coalesce(sum(calls), 0)::bigint FROM pg_stat_xact_user_functions WHERE funcname = $1";
        tx.query_one(counted, &[&function]).expect("the calls counted").get(0)
    };
    assert_eq!(
        (calls("doc_composition_lent_among"), calls("doc_composition_lent")),
        (1, 0),
        "{at}: the chain is asked once of the rows named, and of none by itself"
    );
    let rooted = i64::from(at == "demesne_named_part");
    assert_eq!((calls("root_doc_can_seen_among"), calls("root_doc_can_seen")), (rooted, 0), "{at}: a row that rows named borrow of is asked once");
    tx.rollback().expect("rollback");
}

fn lent_to(who: &str) -> &'static [&'static str] {
    match who {
        "ann" => &["by_team", "by_desk"],
        "bob" => &["by_desk"],
        "cat" => &["by_team"],
        _ => &[],
    }
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn the_rows_a_request_names_have_their_chains_asked_together_and_answer_as_one_by_one() {
    let mut db = connect();
    let rooted = "object root_doc {
  table docs
  scoped estate
  relation keeper: member via alone
  permission seen = @within(estate) and keeper @rls predicate
}
";
    let part = spec("demesne_named_part", "")
        .lines()
        .filter(|l| !["may_pass", "require view", "relation next_lent", "relation named"].iter().any(|gone| l.contains(gone)))
        .map(|l| match l.trim_start() {
            l if l.starts_with("relation lent:") => "  relation lent: member via composition doc_routes(below_id, above_id) where chain = \"lent\"\n  relation rooted: member via object root_doc->seen on root_id".to_string(),
            l if l.starts_with("permission view") => "  permission view = some r in rules_live prefix \"read.\" held rules_held (every s in rule_slots(rule) where role = \"require\" nonempty (@slot(kind, \"edge\") and shared)) or lent or rooted @rls maps select".to_string(),
            _ => l.to_string(),
        })
        .collect::<Vec<_>>()
        .join("\n");
    let namings: [(&str, String); 4] = [
        ("all of them and one that isn't there", "(SELECT jsonb_agg(id)::text FROM (SELECT id FROM docs UNION ALL SELECT 'nobodys') d)".into()),
        ("some, twice", "'[\"borrower\",\"borrower\",\"unless_two\",\"source\"]'".into()),
        ("none", "'[]'".into()),
        (
            "more than one part",
            "(SELECT jsonb_agg(id)::text FROM (SELECT 'none' || n AS id FROM generate_series(1, 5200) n UNION ALL SELECT id FROM docs) d)".into(),
        ),
    ];
    for (at, src) in [
        ("demesne_named", spec("demesne_named", "asks may_pass for select")),
        ("demesne_named_require", String::new()),
        ("demesne_named_part", format!("{part}\n{rooted}")),
    ] {
        let src = if src.is_empty() { spec(at, "").lines().filter(|l| !l.contains("may_pass")).collect::<Vec<_>>().join("\n") } else { src };
        install_with_pages(&mut db, at, &src);
        let mut answers = BTreeSet::new();
        for (before, who) in ["", SOURCE_BORROWS, "DELETE FROM docs WHERE id = 'source'", TWO_SLOTS]
            .into_iter()
            .flat_map(|before| ["ann", "bob", "cat", "dan"].map(|who| (before, who)))
        {
            let pages = tried(&mut db, at, before, who, &format!("SELECT id FROM {at}_rows.pages"));
            for (what, named) in namings.iter().take(if who == "ann" && before == SOURCE_BORROWS { 4 } else { 3 }) {
                let set = format!("SELECT i.id FROM (SELECT DISTINCT jsonb_array_elements_text({named}::jsonb) AS id) i");
                let one = tried(&mut db, at, before, who, &format!("SELECT n.id FROM ({set}) n WHERE {at}_auth.doc_can_view(n.id)"));
                let name = format!("{before}; SELECT set_config('request.docs_named', {named}, true)");
                let together = tried(&mut db, at, &name, who, &format!("SELECT {at}_auth.doc_can_view_named_in_docs_named()"));
                assert_eq!(together, one, "{at}, {who}, {what}, after {before:?}");
                assert_eq!(
                    tried(&mut db, at, &name, who, &format!("SELECT id FROM {at}_rows.pages")),
                    pages,
                    "{at}, {who}, {what}, by the policy, after {before:?}"
                );
                let two_slots = before == TWO_SLOTS && at != "demesne_named_part" && named == &namings[0].1;
                let lent: Vec<&str> = ["by_team", "by_desk"].into_iter().filter(|id| together.contains(*id)).collect();
                assert!(!two_slots || lent == lent_to(who), "{at}, {who}: each of the two lenders lends in its own slot alone: {lent:?}");
                answers.insert(together);
            }
        }
        assert!(answers.len() > 3, "{at}: the callers are told apart: {answers:?}");
        asked_once_of_the_rows_named(&mut db, at);
        dropped(&mut db, at);
    }
}
