use postgres::{Client, NoTls};
use std::collections::BTreeSet;

const ROWS: &str = "demesne_barred_rows";
const AUTH: &str = "demesne_barred_auth";
const CALLER: &str = "demesne_barred_caller";

/// How a rule goes by a claim: its name, the test, the claim, and what a caller who passes and one who doesn't is said to have.
struct Way {
    name: &'static str,
    test: &'static str,
    claim: &'static str,
    passes: &'static str,
    fails: &'static str,
}

fn ways() -> Vec<Way> {
    let way = |name, test, claim, passes, fails| Way { name, test, claim, passes, fails };
    vec![
        way("value", "@claim(\"reads_all\", \"true\")", "reads_all", r#""true""#, r#""false""#),
        way("list", "curated", "shelves", r#"["b", "a"]"#, "[]"),
        way("twice", "(curated and not (@claim(\"by_key\", \"true\") and not curated))", "shelves", r#"["b", "a"]"#, "[]"),
        way("grant", "granted", "roles_held", r#"["r1"]"#, r#"["r2"]"#),
        way("word", "worded", "words_held", r#"["signed_in"]"#, "[]"),
        way("verb", "@holds(notes:see)", "verbs_held", r#"["notes:see"]"#, "[]"),
        way("slot", "some r in rules_live (every s in rule_slots(rule) (@slot(tag held tags_held) and owner))", "tags_held", r#"["t"]"#, r#"["u"]"#),
        way("element", "some r in rules_live (@element held rules_held and owner)", "rules_held", r#"["x"]"#, "[]"),
        way("bound", "some r in rules_live held marks_held (owner)", "marks_held", r#"["x"]"#, "[]"),
        way("edge", "some r in rules_live (named_before)", "were", r#"["ann"]"#, "[]"),
        way("narrowed", "((owner and @claim(\"narrowed\", null)) + narrowed)", "narrowed_to", r#"["a"]"#, r#"["b"]"#),
    ]
}

fn object(name: &str, more: &str, view: &str) -> String {
    format!(
        "object {name} {{
  table {name}
  scoped estate
  relation owner: member via owner_id
  relation curated: curator via shelf
  relation narrowed: narrow via shelf
  relation named_before: past_self via edge edges(who_id, what_id) key rule
{more}  permission view = {view} @rls maps select
}}
"
    )
}

fn objects(way: &Way) -> String {
    let (name, test) = (way.name, way.test);
    let page = format!("  relation page: member via object {name}_page->view on page_id\n");
    let lent = format!("  relation lent: member via composition {name}_lends(borrower_id, lender_id)\n");
    let grant = match name {
        "grant" => "relation granted: member via grant {acl}(note_id, principal_kind, principal_id, access)\n    role \"role\" held roles_held\n",
        "word" => {
            "relation worded: member via grant {acl}(note_id, principal_kind, principal_id, access)\n    held \"signed_in\" by words_held within estate_id from claim estate_id\n"
        }
        _ => "",
    };
    let object = |part: &str, more: &str, view: &str| {
        let own = if grant.is_empty() || part == "linked" { String::new() } else { format!("  {}", grant.replace("{acl}", &format!("{name}_{part}_acl"))) };
        object(&format!("{name}_{part}"), &format!("{own}{more}"), view)
    };
    // Who may read a row with grants is listed, and a listing refuses a rule that lets in by a composition, so there the page is borrowed.
    let (above, up) = if grant.is_empty() { (test, lent.clone()) } else { ("page", format!("{page}{lent}")) };
    let linked = format!("(@row(part, \"page\") and owner and {above}) + (@row(part, \"let\") and lent) + (@row(part, \"leaf\") and owner and not lent)");
    [
        object("lets", "", &format!("owner and {test}")),
        object("bars", "", &format!("owner and not {test}")),
        object("page", "", &format!("owner and {test}")),
        object("over", &page, "owner and page"),
        object("under", &page, "owner and not page"),
        object("linked", &up, &linked),
    ]
    .concat()
}

fn spec(paired: bool) -> String {
    let pair = |way: &Way| if paired { format!("claim {} barred by {}_there\n", way.claim, way.claim) } else { String::new() };
    format!(
        "definers schema \"{AUTH}\"
tables schema \"{ROWS}\"
topology {{ level estate }}
vocabulary staff {{ permission notes:see permission notes:write }}
rolestore staff {{
  assignments role_grants
  subject     grantee_id
  scope       estate_id
  rolejoin    role_id roles id key
  permissions permissions
  held claim verbs_held
}}
subject staff {{ anchor estate; reach descendants; identifies staff_id; roles configurable staff; binds admin }}
subject member {{ anchor estate; reach self; identifies sub; roles none; binds owner }}
subject curator {{ anchor estate; reach self; identifies shelves; roles none; transient set }}
subject narrow {{ anchor estate; reach self; identifies narrowed_to; roles none; transient set }}
subject past_self {{ anchor estate; reach self; identifies were; roles none; transient set }}
{}{}",
        ways().iter().map(pair).collect::<BTreeSet<String>>().into_iter().collect::<String>(),
        ways().iter().map(objects).collect::<String>(),
    )
}

fn lay(db: &mut Client, paired: bool) {
    let src = spec(paired);
    let s = demesne_syntax::parse(&src).unwrap_or_else(|e| panic!("the spec parses: {e}\n{src}"));
    demesne_emit_sql::validate(&s).unwrap_or_else(|e| panic!("the spec validates: {e}"));
    let sql = demesne_emit_sql::Sql::new(&s);
    let (defs, rls) = (sql.emit_definers().expect("the definers compile"), sql.emit_rls().expect("the policies compile"));
    db.batch_execute(&format!(
        "DROP SCHEMA IF EXISTS {ROWS} CASCADE; DROP SCHEMA IF EXISTS {AUTH} CASCADE; CREATE SCHEMA {ROWS}; CREATE SCHEMA {AUTH};
         DO $$ BEGIN CREATE ROLE {CALLER} NOLOGIN; EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$;
         SET search_path = {ROWS};
         CREATE TABLE roles (id text PRIMARY KEY, key text, permissions text[]);
         CREATE TABLE role_grants (grantee_id text, estate_id text, role_id text);
         CREATE TABLE rule_slots (rule text, tag text);
         INSERT INTO rule_slots VALUES ('x', 't');
         CREATE TABLE edges (who_id text, what_id text, rule text);
         INSERT INTO edges VALUES ('ann', 'page', 'x');"
    ))
    .expect("fresh schemas");
    for way in ways() {
        for part in ["lets", "bars", "page", "over", "under", "linked"] {
            db.batch_execute(&format!(
                "CREATE TABLE {0}_{part} (id text PRIMARY KEY, estate_id text, owner_id text, shelf text, rules_live text[], page_id text, part text);
                 INSERT INTO {0}_{part} VALUES ('page', 'e1', 'bea', 'a', '{{x}}', 'page', 'page');
                 CREATE TABLE {0}_{part}_acl (note_id text, principal_kind text, principal_id text, access text);
                 INSERT INTO {0}_{part}_acl VALUES ('page', 'role', 'r1', 'read'), ('page', 'signed_in', NULL, 'read');",
                way.name
            ))
            .expect("a table");
        }
        db.batch_execute(&format!(
            "INSERT INTO {0}_linked VALUES ('leaf', 'e1', 'bea', 'none', '{{}}', NULL, 'leaf'), ('let', 'e1', 'bea', 'none', '{{}}', NULL, 'let');
             CREATE TABLE {0}_lends (borrower_id text, lender_id text);
             INSERT INTO {0}_lends VALUES ('leaf', 'page'), ('let', 'page');",
            way.name
        ))
        .expect("the links");
    }
    for stmt in [demesne_emit_sql::definers_sql(&defs), rls.enablement_sql(), rls.policy_sql(CALLER)] {
        db.batch_execute(&stmt).unwrap_or_else(|e| panic!("apply: {e}\n{stmt}"));
    }
    db.batch_execute(&format!("GRANT USAGE ON SCHEMA {ROWS}, {AUTH} TO {CALLER}; GRANT SELECT ON ALL TABLES IN SCHEMA {ROWS} TO {CALLER}")).expect("grants");
}

#[derive(Clone, Copy)]
enum Said {
    Passes,
    Fails,
    Null,
    No,
}

fn claims(first: Said, second: Said) -> String {
    let mut out = vec![r#""sub":"bea","estate_id":"e1","kind":"member","narrowed":"true","by_key":"true""#.to_owned()];
    for way in ways() {
        for (key, said) in [(way.claim.to_owned(), first), (format!("{}_there", way.claim), second)] {
            let said = match said {
                Said::Passes => way.passes,
                Said::Fails => way.fails,
                Said::Null => "null",
                Said::No => continue,
            };
            out.push(format!("\"{key}\":{said}"));
        }
    }
    format!("{{{}}}", out.join(","))
}

/// Whether the caller reads the row of each place: the rule that lets in, by itself, over a borrow and down a link, then the one that keeps out.
fn reads(db: &mut Client, way: &Way, claims: &str) -> ([bool; 3], [bool; 3]) {
    let mut tx = db.transaction().expect("a transaction");
    tx.execute("SELECT set_config('request.jwt.claims', $1, true)", &[&claims]).expect("the claims");
    tx.batch_execute(&format!("SET LOCAL ROLE {CALLER}")).expect("the caller's role");
    let mut read = |part: &str, id: &str| -> bool {
        let asked = format!("SELECT count(*) FROM {ROWS}.{}_{part} WHERE id = $1", way.name);
        tx.query_one(&asked, &[&id]).unwrap_or_else(|e| panic!("{asked}: {e}")).get::<_, i64>(0) == 1
    };
    let let_in = [read("lets", "page"), read("over", "page"), read("linked", "let")];
    let kept_out = [read("bars", "page"), read("under", "page"), read("linked", "leaf")];
    (let_in, kept_out)
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_second_claim_keeps_out_whoever_either_names_and_lets_in_nobody() {
    let url = std::env::var("DEMESNE_PG_URL").ok().filter(|v| !v.is_empty()).expect("set $DEMESNE_PG_URL to ask the pairs of a live Postgres");
    let mut db = Client::connect(&url, NoTls).expect("connect to $DEMESNE_PG_URL");
    let (yes, no) = ([true; 3], [false; 3]);
    lay(&mut db, false);
    let mut told = Vec::new();
    for way in ways() {
        let cut = reads(&mut db, &way, &claims(Said::Fails, Said::Passes));
        if cut != (no, yes) {
            told.push(format!("{} with no pair: whoever is held to less is kept out by nothing, wanted {:?} and got {cut:?}", way.name, (no, yes)));
        }
    }
    lay(&mut db, true);
    for way in ways() {
        for (who, first, second, let_in, kept_out) in [
            ("holds it by both", Said::Passes, Said::Passes, yes, no),
            ("holds it by the first alone", Said::Passes, Said::Fails, yes, no),
            ("holds it by the second alone", Said::Fails, Said::Passes, no, no),
            ("holds it by neither", Said::Fails, Said::Fails, no, yes),
            ("holds it not, and the second isn't said", Said::Fails, Said::No, no, no),
            ("holds it not, and the second is said as null", Said::Fails, Said::Null, no, no),
            ("holds it, and the second isn't said", Said::Passes, Said::No, yes, no),
            ("is said to have neither", Said::No, Said::No, no, no),
            ("isn't said to have the first, but the second", Said::No, Said::Passes, no, no),
        ] {
            let got = reads(&mut db, &way, &claims(first, second));
            if got != (let_in, kept_out) {
                told.push(format!("{}: who {who}: wanted {:?}, got {got:?}", way.name, (let_in, kept_out)));
            }
        }
    }
    assert!(told.is_empty(), "{}", told.join("\n"));
    db.batch_execute(&format!("DROP SCHEMA {ROWS} CASCADE; DROP SCHEMA {AUTH} CASCADE")).expect("drop the schemas");
}

/// A chain whose hop is passed by a list: the page lends to the leaf over a hop that asks for rule `h`.
const OVER_A_HOP: &str = r#"definers schema "demesne_barred_hop_auth"
tables schema "demesne_barred_hop_rows"
topology { level estate }
subject member { anchor estate; reach self; identifies sub; roles none }
claim rules_held barred by rules_there
object note {
  table notes
  scoped estate
  nested 0
  relation owner: member via owner_id
  relation lent: member via composition note_lends(borrower_id, lender_id) slot field from param path trail along (every h in trail_hops(trail) (@slot(kind, "claim") and @slot(rule held rules_held)))
  permission view = (owner and @row(shelf, "open")) + some r in rules_live (every s in rule_slots(rule) where role = "require" (@slot(kind, "owner") and owner) and none s in rule_slots(rule) where role = "except" (@slot(kind, "lend") and lent)) + some r in rules_live (every s in rule_slots(rule) where role = "require" ((@slot(kind, "owner") and owner) + (@slot(kind, "lend") and lent)) and @row(shelf, "lent")) @rls maps select
}
"#;

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_hops_list_keeps_out_by_its_second_and_lets_in_by_its_first() {
    let url = std::env::var("DEMESNE_PG_URL").ok().filter(|v| !v.is_empty()).expect("set $DEMESNE_PG_URL to ask the pairs of a live Postgres");
    let mut db = Client::connect(&url, NoTls).expect("connect to $DEMESNE_PG_URL");
    let (rows, auth) = ("demesne_barred_hop_rows", "demesne_barred_hop_auth");
    let s = demesne_syntax::parse(OVER_A_HOP).unwrap_or_else(|e| panic!("the spec parses: {e}"));
    demesne_emit_sql::validate(&s).unwrap_or_else(|e| panic!("the spec validates: {e}"));
    let sql = demesne_emit_sql::Sql::new(&s);
    let (defs, rls) = (sql.emit_definers().expect("the definers compile"), sql.emit_rls().expect("the policies compile"));
    db.batch_execute(&format!(
        "DROP SCHEMA IF EXISTS {rows} CASCADE; DROP SCHEMA IF EXISTS {auth} CASCADE; CREATE SCHEMA {rows}; CREATE SCHEMA {auth};
         DO $$ BEGIN CREATE ROLE {CALLER} NOLOGIN; EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$;
         SET search_path = {rows};
         CREATE TABLE notes (id text PRIMARY KEY, estate_id text, owner_id text, shelf text, rules_live text[]);
         CREATE TABLE rule_slots (rule text, role text, kind text, param text);
         CREATE TABLE note_lends (borrower_id text, lender_id text, field text, trail text);
         CREATE TABLE trail_hops (trail text, kind text, rule text);
         INSERT INTO notes VALUES ('page', 'e1', 'bea', 'open', NULL), ('leaf', 'e1', 'bea', 'kept', '{{barring}}'), ('let', 'e1', 'cat', 'lent', '{{lending}}');
         INSERT INTO rule_slots VALUES ('barring', 'require', 'owner', NULL), ('barring', 'except', 'lend', 'f1'), ('lending', 'require', 'lend', 'f1');
         INSERT INTO note_lends VALUES ('leaf', 'page', 'f1', 't1'), ('let', 'page', 'f1', 't1');
         INSERT INTO trail_hops VALUES ('t1', 'claim', 'h');"
    ))
    .expect("fresh schemas and tables");
    for stmt in [demesne_emit_sql::definers_sql(&defs), rls.enablement_sql(), rls.policy_sql(CALLER)] {
        db.batch_execute(&stmt).unwrap_or_else(|e| panic!("apply: {e}\n{stmt}"));
    }
    db.batch_execute(&format!("GRANT USAGE ON SCHEMA {rows}, {auth} TO {CALLER}; GRANT SELECT ON ALL TABLES IN SCHEMA {rows} TO {CALLER}")).expect("grants");
    for (lists, want) in [
        (r#""rules_held":["h"],"rules_there":["h"]"#, vec!["let", "page"]),
        (r#""rules_held":["h"],"rules_there":[]"#, vec!["let", "page"]),
        (r#""rules_held":[],"rules_there":["h"]"#, vec!["page"]),
        (r#""rules_held":[],"rules_there":[]"#, vec!["leaf", "page"]),
        (r#""rules_held":[]"#, vec!["page"]),
        (r#""rules_held":[],"rules_there":null"#, vec!["page"]),
    ] {
        let mut tx = db.transaction().expect("a transaction");
        let claims = format!(r#"{{"sub":"bea","estate_id":"e1","kind":"member",{lists}}}"#);
        tx.execute("SELECT set_config('request.jwt.claims', $1, true)", &[&claims]).expect("the claims");
        tx.batch_execute(&format!("SET LOCAL ROLE {CALLER}")).expect("the caller's role");
        let got: Vec<String> = tx.query(&format!("SELECT id FROM {rows}.notes ORDER BY id"), &[]).expect("the read").iter().map(|r| r.get(0)).collect();
        assert_eq!(got, want, "{lists}");
        tx.rollback().expect("rollback");
    }
    db.batch_execute(&format!("DROP SCHEMA {rows} CASCADE; DROP SCHEMA {auth} CASCADE")).expect("drop the schemas");
}
