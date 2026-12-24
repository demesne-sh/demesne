use postgres::{Client, NoTls};
use std::collections::{BTreeMap, BTreeSet};

const ROWS: &str = "demesne_circles_rows";
const AUTH: &str = "demesne_circles_auth";
const CALLER: &str = "demesne_circles_caller";

const SPEC: &str = r#"topology { level estate }
subject member { anchor estate; reach self; identifies sub; roles none; binds owner }
object whole {
  table parts
  scoped estate
  relation itself: member via object part->edit on id
  permission changed = @row(state, "open") and itself @rls predicate
}
object part {
  table parts
  scoped estate
  relation keeper: member via keeper_id
  relation whole: member via object whole->changed on whole_id
  permission view = @scoped @rls maps select
  permission edit = EDIT @rls maps update
  permission add = @scoped and whole @rls maps insert
}
"#;

fn spec(edit: &str) -> demesne_syntax::Spec {
    demesne_syntax::parse(&format!("definers schema \"{AUTH}\"\ntables schema \"{ROWS}\"\n{}", SPEC.replace("EDIT", edit))).expect("the spec parses")
}

fn comes_round(calls: &BTreeMap<String, BTreeSet<String>>, from: &str, at: &str, passed: &mut BTreeSet<String>) -> bool {
    calls[at].iter().any(|next| next == from || (passed.insert(next.clone()) && comes_round(calls, from, next, passed)))
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_part_is_added_by_whoever_may_change_its_whole_and_no_function_calls_itself() {
    let refused = demesne_emit_sql::validate(&spec("@scoped and (keeper or whole)")).expect_err("changing a part asks its whole, which asks the change");
    assert!(refused.to_string().contains("form a cycle through"), "{refused}");
    let s = spec("@scoped and keeper");
    demesne_emit_sql::validate(&s).expect("adding asks the whole, which asks the change, which asks neither");
    let sql = demesne_emit_sql::Sql::new(&s);
    let (defs, rls) = (sql.emit_definers().expect("the definers compile"), sql.emit_rls().expect("the policies compile"));
    assert_eq!(rls.unsupported, [] as [String; 0]);
    let calls: BTreeMap<String, BTreeSet<String>> = defs
        .iter()
        .map(|f| (f.name.clone(), defs.iter().filter(|g| f.body.contains(&format!("{AUTH}.{}(", g.name))).map(|g| g.name.clone()).collect()))
        .collect();
    assert_eq!(calls["whole_can_changed"], BTreeSet::from(["part_can_edit".to_string()]));
    for name in calls.keys() {
        assert!(!comes_round(&calls, name, name, &mut BTreeSet::new()), "{name} calls itself: {calls:#?}");
    }

    let url = std::env::var("DEMESNE_PG_URL").ok().filter(|v| !v.is_empty()).expect("set $DEMESNE_PG_URL to run the circle checks against a live Postgres");
    let mut db = Client::connect(&url, NoTls).expect("connect to $DEMESNE_PG_URL");
    db.batch_execute(&format!(
        "DROP SCHEMA IF EXISTS {ROWS} CASCADE; DROP SCHEMA IF EXISTS {AUTH} CASCADE; CREATE SCHEMA {ROWS}; CREATE SCHEMA {AUTH};
         DO $$ BEGIN CREATE ROLE {CALLER} NOLOGIN; EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$;
         CREATE TABLE {ROWS}.parts (id text PRIMARY KEY, estate_id text, keeper_id text, state text, whole_id text);
         INSERT INTO {ROWS}.parts VALUES ('anns', 'e1', 'ann', 'open', NULL), ('shut', 'e1', 'ann', 'shut', NULL), ('bobs', 'e1', 'bob', 'open', NULL), ('far', 'e2', 'ann', 'open', NULL);"
    ))
    .expect("fresh schemas, a table and rows");
    for stmt in [demesne_emit_sql::definers_sql(&defs), rls.enablement_sql(), rls.policy_sql(CALLER)] {
        db.batch_execute(&stmt).unwrap_or_else(|e| panic!("apply: {e}\n{stmt}"));
    }
    db.batch_execute(&format!("GRANT USAGE ON SCHEMA {ROWS}, {AUTH} TO {CALLER}; GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA {ROWS} TO {CALLER}"))
        .expect("grants");
    let mut added = Vec::new();
    for who in ["ann", "bob", "cat"] {
        for whole in ["anns", "shut", "bobs", "far", "gone"] {
            let mut tx = db.transaction().expect("a transaction");
            tx.batch_execute(&format!("SET LOCAL ROLE {CALLER}; SET LOCAL search_path = {ROWS}")).expect("the caller role");
            tx.execute("SELECT set_config('request.jwt.claims', $1, true)", &[&format!(r#"{{"sub":"{who}","estate_id":"e1"}}"#)]).expect("the claims");
            match tx.execute("INSERT INTO parts VALUES ('new', 'e1', NULL, 'open', $1)", &[&whole]) {
                Ok(_) => added.push((who, whole)),
                Err(e) => assert_eq!(e.code(), Some(&postgres::error::SqlState::INSUFFICIENT_PRIVILEGE), "{who} under {whole}: {e}"),
            }
            tx.rollback().expect("rollback");
        }
    }
    assert_eq!(added, [("ann", "anns"), ("bob", "bobs")], "each adds beneath the open whole they keep, and beneath no other");
}
