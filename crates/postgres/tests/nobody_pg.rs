use postgres::{Client, NoTls};

const CALLER: &str = "demesne_nobody_caller";
const SPEC: &str = r#"
definers schema "nobody_auth"
tables schema "nobody_rows"
topology { level estate }
subject member { anchor estate; reach self; identifies sub; roles none }
subject stand_in { anchor estate; reach self; identifies stand_in_for; roles none; transient }
object note {
  table notes
  scoped estate
  relation owner: member via owner_id
  relation stood: stand_in via stood_id
  relation shared: member via edge note_shares(member_id, held_id) key rule
  relation led: member via edge note_shares(member_id, held_id) key rule on team_id
  relation under: member via composition note_tree(below_id, above_id)
  permission view = owner + stood + some r in rules_live (shared + led) + (@scoped and @row(part, "true") and not under) @rls maps select
}
"#;

const TABLES: &str = "
CREATE TABLE notes (id text PRIMARY KEY, estate_id text, owner_id text, stood_id text, team_id text, rules_live text[], part text);
CREATE TABLE note_tree (below_id text, above_id text);
CREATE TABLE note_shares (member_id text, held_id text, rule text);
INSERT INTO notes VALUES ('unowned', 'e1', NULL, NULL, NULL, '{}', 'false'), ('anns', 'e1', 'ann', NULL, NULL, '{}', 'false'),
  ('bobs', 'e1', 'bob', NULL, NULL, '{}', 'false'), ('stood', 'e1', NULL, 'bob', NULL, '{}', 'false'),
  ('shared', 'e1', NULL, NULL, NULL, '{k}', 'false'), ('teamless', 'e1', NULL, NULL, NULL, '{k}', 'false'), ('teamed', 'e1', NULL, NULL, 't1', '{k}', 'false');
INSERT INTO notes SELECT 'part of ' || id, 'e1', NULL, NULL, NULL, '{}', 'true' FROM notes;
INSERT INTO note_tree SELECT 'part of ' || id, id FROM notes WHERE part = 'false';
INSERT INTO note_shares VALUES ('ann', 'shared', 'k'), ('ann', 't1', 'k');
";

fn connect() -> Client {
    let url = std::env::var("DEMESNE_PG_URL").ok().filter(|v| !v.is_empty()).expect("set $DEMESNE_PG_URL to run the checks against a live Postgres");
    Client::connect(&url, NoTls).expect("connect to $DEMESNE_PG_URL")
}

fn install(db: &mut Client) {
    let s = demesne_syntax::parse(SPEC).expect("the spec parses");
    demesne_emit_sql::validate(&s).expect("the spec validates");
    let sql = demesne_emit_sql::Sql::new(&s);
    let rls = sql.emit_rls().expect("the policies compile");
    let defs = demesne_emit_sql::definers_sql(&sql.emit_definers().expect("the definers compile"));
    for stmt in [
        "DROP SCHEMA IF EXISTS nobody_rows CASCADE; DROP SCHEMA IF EXISTS nobody_auth CASCADE; CREATE SCHEMA nobody_rows; CREATE SCHEMA nobody_auth;"
            .to_string(),
        format!("DO $$ BEGIN CREATE ROLE {CALLER} NOLOGIN; EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$;"),
        format!("SET search_path = nobody_rows; {TABLES} RESET search_path;"),
        defs,
        rls.enablement_sql(),
        rls.policy_sql(CALLER),
        format!("GRANT USAGE ON SCHEMA nobody_rows, nobody_auth TO {CALLER}; GRANT SELECT ON ALL TABLES IN SCHEMA nobody_rows TO {CALLER};"),
    ] {
        db.batch_execute(&stmt).unwrap_or_else(|e| panic!("apply: {e}\n{stmt}"));
    }
}

fn parts_shown(db: &mut Client, claims: &str) -> Vec<String> {
    let mut tx = db.transaction().expect("a transaction");
    tx.batch_execute(&format!("SELECT set_config('request.jwt.claims', '{{\"estate_id\":\"e1\"{claims}}}', true); SET LOCAL ROLE {CALLER};"))
        .expect("the caller");
    let rows = tx.query("SELECT substr(id, 9) FROM nobody_rows.notes WHERE part = 'true' ORDER BY id", &[]).expect("the parts");
    rows.iter().map(|r| r.get(0)).collect()
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_parent_that_names_nobody_bars_nobody_and_a_claim_left_out_still_bars() {
    let mut db = connect();
    install(&mut db);
    let cases = [
        ("ann", r#","sub":"ann","stand_in_for":"cy""#, vec!["bobs", "stood", "teamless", "unowned"]),
        ("ann, whom nobody said she stands in for", r#","sub":"ann""#, vec!["bobs", "teamless", "unowned"]),
        ("a caller nobody named", r#","stand_in_for":"cy""#, vec!["stood", "unowned"]),
        ("a caller nobody named who stands in for bob", r#","stand_in_for":"bob""#, vec!["unowned"]),
        ("a caller of whom nothing is said", "", vec!["unowned"]),
    ];
    let got: Vec<Vec<String>> = cases.iter().map(|(_, claims, _)| parts_shown(&mut db, claims)).collect();
    db.batch_execute("DROP SCHEMA nobody_rows CASCADE; DROP SCHEMA nobody_auth CASCADE;").expect("drop the schemas");
    for ((who, _, want), got) in cases.iter().zip(&got) {
        assert_eq!(got, want, "the parts {who} is shown");
    }
}
