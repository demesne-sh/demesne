use demesne_model::SurfaceExt;
use postgres::{Client, NoTls};
use std::collections::BTreeSet;

const CALLER: &str = "demesne_shown_caller";
const STRANGER: &str = "demesne_shown_stranger";

const SPEC: &str = r#"
definers schema "shown_auth"
tables schema "shown_rows"

topology {
  level workspace
  level project parent workspace
}

subject person { anchor project; reach self; identifies sub; roles none }
subject robot  { anchor project; reach self; identifies robot_id; roles none }
subject office { anchor project; reach descendants; identifies office_id; roles none }

object plan {
  table  plans
  scoped workspace > project
  relation owner:    person via owner_id
  relation branch:   office via closure office_tree(ancestor_id, descendant_id) on office_id from claim office_id missing allow
  relation grantee:  person | robot via grant plan_acl(plan_id, principal_kind, principal_id, access)
  permission view   = owner + grantee:read + grantee:write @rls maps select
  require view      = branch
  permission edit   = owner + grantee:write @rls maps update
  require edit      = branch
}

object memo {
  table  memos
  scoped workspace > project
  relation owner:    person via owner_id
  relation grantee:  person | robot via grant memo_acl(memo_id, principal_kind, principal_id, access)
  permission view   = owner + grantee:read + mode openness = "public" @rls maps select
  permission edit   = owner @rls maps update
}

object leaflet {
  table  leaflets
  scoped workspace > project
  relation owner:    person via owner_id
  relation grantee:  person | robot via grant leaflet_acl(leaflet_id, principal_kind, principal_id, access)
  permission view   = owner + grantee:read @rls maps select
}
"#;

const TABLES: &str = "
CREATE TABLE office_tree (ancestor_id text, descendant_id text);
INSERT INTO office_tree VALUES ('north', 'north'), ('leeds', 'leeds'), ('north', 'leeds'), ('south', 'south');
CREATE TABLE plans (id text PRIMARY KEY, workspace_id text, project_id text, office_id text, owner_id text);
CREATE TABLE plan_acl (plan_id text, principal_kind text, principal_id text, access text);
INSERT INTO plans VALUES ('here', 'w1', 'p1', 'north', 'olga'), ('beneath', 'w1', 'p1', 'leeds', 'olga'),
  ('beside', 'w1', 'p1', 'south', 'olga'), ('elsewhere', 'w1', 'p2', 'north', 'olga');
INSERT INTO plan_acl SELECT id, k, p, a FROM plans, (VALUES ('person', 'ed', 'write'), ('person', 'rita', 'read'),
  ('person', 'ray', 'read'), ('robot', 'rita', 'read'), ('robot', 'r2', 'read')) AS g(k, p, a);
CREATE TABLE memos (id text PRIMARY KEY, workspace_id text, project_id text, owner_id text, openness text);
CREATE TABLE memo_acl (memo_id text, principal_kind text, principal_id text, access text);
INSERT INTO memos VALUES ('here', 'w1', 'p1', 'olga', 'public'), ('elsewhere', 'w1', 'p2', 'olga', 'private');
INSERT INTO memo_acl SELECT id, 'person', 'rita', 'read' FROM memos;
CREATE TABLE leaflets (id text PRIMARY KEY, workspace_id text, project_id text, owner_id text);
CREATE TABLE leaflet_acl (leaflet_id text, principal_kind text, principal_id text, access text);
INSERT INTO leaflets VALUES ('here', 'w1', 'p1', 'olga');
INSERT INTO leaflet_acl VALUES ('here', 'person', 'rita', 'read');
";

fn installed() -> (Client, demesne_syntax::Spec) {
    let url = std::env::var("DEMESNE_PG_URL").ok().filter(|v| !v.is_empty()).expect("set $DEMESNE_PG_URL to run the shown accessor checks");
    let mut db = Client::connect(&url, NoTls).expect("connect to $DEMESNE_PG_URL");
    let spec = demesne_syntax::parse(SPEC).expect("the spec parses");
    demesne_emit_sql::validate(&spec).expect("the spec validates");
    let sql = demesne_emit_sql::Sql::new(&spec);
    let (definers, rls) = (sql.emit_definers().expect("the definers compile"), sql.emit_rls().expect("the policies compile"));
    db.batch_execute("SELECT pg_advisory_lock(55917)").expect("one test at a time");
    db.batch_execute(&format!(
        "DROP SCHEMA IF EXISTS shown_rows CASCADE; DROP SCHEMA IF EXISTS shown_auth CASCADE; CREATE SCHEMA shown_rows; CREATE SCHEMA shown_auth;
         DO $$ BEGIN CREATE ROLE {CALLER} NOLOGIN; EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$;
         DO $$ BEGIN CREATE ROLE {STRANGER} NOLOGIN; EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$;
         DO $$ BEGIN CREATE ROLE authenticated NOLOGIN; EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$;
         SET search_path = shown_rows; {TABLES} RESET search_path;"
    ))
    .expect("fresh schemas, tables and rows");
    for statement in [demesne_emit_sql::definers_sql(&definers), rls.enablement_sql(), rls.policy_sql(CALLER)] {
        db.batch_execute(&statement).unwrap_or_else(|e| panic!("apply: {e}\n{statement}"));
    }
    db.batch_execute(&format!("GRANT USAGE ON SCHEMA shown_auth TO {CALLER}, {STRANGER}")).expect("the schema is granted");
    for object in ["plan", "memo", "leaflet"] {
        let shown = shown_fn(&spec, object);
        db.batch_execute(&format!("GRANT EXECUTE ON FUNCTION {shown}(text) TO {CALLER}")).unwrap_or_else(|e| panic!("grant {shown}: {e}"));
    }
    (db, spec)
}

fn shown_fn(spec: &demesne_syntax::Spec, object: &str) -> String {
    spec.conditional_resource_access_surface(object).expect("a surface").shown_accessor_fn().expect("a listing for a caller")
}

fn asked(db: &mut Client, function: &str, id: &str, claims: &str) -> BTreeSet<String> {
    let mut tx = db.transaction().expect("a transaction");
    tx.batch_execute(&format!("SET LOCAL ROLE {CALLER}")).expect("the caller role");
    tx.execute("SELECT set_config('request.jwt.claims', $1, true)", &[&claims]).expect("the claims");
    let rows = tx
        .query(&format!("SELECT source, principal_kind, principal_id FROM {function}($1)"), &[&id])
        .unwrap_or_else(|e| panic!("{function}({id}) as {claims}: {e}"));
    tx.rollback().expect("rollback");
    rows.iter()
        .map(|r| match (r.get::<_, Option<String>>(1), r.get::<_, Option<String>>(2)) {
            (Some(kind), Some(id)) => format!("{kind}:{id}"),
            _ => r.get(0),
        })
        .collect()
}

fn whole(db: &mut Client, function: &str, id: &str) -> BTreeSet<String> {
    db.query(&format!("SELECT source, principal_kind, principal_id FROM {function}($1)"), &[&id])
        .unwrap_or_else(|e| panic!("{function}({id}): {e}"))
        .iter()
        .map(|r| match (r.get::<_, Option<String>>(1), r.get::<_, Option<String>>(2)) {
            (Some(kind), Some(id)) => format!("{kind}:{id}"),
            _ => r.get(0),
        })
        .collect()
}

fn person(sub: &str, office: &str) -> String {
    let office = if office.is_empty() { String::new() } else { format!(r#","office_id":"{office}""#) };
    format!(r#"{{"sub":"{sub}","workspace_id":"w1","project_id":"p1"{office}}}"#)
}

fn names(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(ToString::to_string).collect()
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn an_editor_is_told_everyone_and_a_reader_only_themselves() {
    let (mut db, spec) = installed();
    let plans = shown_fn(&spec, "plan");
    let everyone = whole(&mut db, "shown_auth.plans_accessors", "here");
    assert_eq!(everyone, names(&["person:olga", "person:ed", "person:rita", "person:ray", "robot:rita", "robot:r2"]));
    for editor in ["olga", "ed"] {
        assert_eq!(asked(&mut db, &plans, "here", &person(editor, "north")), everyone, "{editor} edits the plan");
    }
    assert_eq!(asked(&mut db, &plans, "here", &person("rita", "north")), names(&["person:rita"]), "the robot of the same id is someone else");
    let robot = r#"{"robot_id":"r2","workspace_id":"w1","project_id":"p1","office_id":"north"}"#;
    assert_eq!(asked(&mut db, &plans, "here", robot), names(&["robot:r2"]));
    assert_eq!(asked(&mut db, &plans, "here", &person("nora", "north")), names(&[]), "nora reads nothing of it");
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_row_of_another_project_or_of_a_sibling_answers_nothing_even_to_its_owner() {
    let (mut db, spec) = installed();
    let plans = shown_fn(&spec, "plan");
    for id in ["beside", "elsewhere"] {
        assert!(whole(&mut db, "shown_auth.plans_accessors", id).contains("person:olga"), "{id}: the listing names its owner");
    }
    for id in ["beside", "elsewhere", "nowhere"] {
        for caller in ["olga", "ed", "rita"] {
            assert_eq!(asked(&mut db, &plans, id, &person(caller, "north")), names(&[]), "{caller} asks of {id}");
        }
    }
    assert!(asked(&mut db, &plans, "beneath", &person("olga", "north")).contains("person:ray"), "a branch beneath the caller's is theirs");
    assert_eq!(asked(&mut db, &plans, "here", &person("olga", "leeds")), names(&[]), "one above the caller's is not");
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_condition_names_no_one_so_only_an_editor_is_told_it() {
    let (mut db, spec) = installed();
    let memos = shown_fn(&spec, "memo");
    let everyone = whole(&mut db, "shown_auth.memos_accessors_conditional", "here");
    assert_eq!(everyone, names(&["person:olga", "person:rita", "mode"]));
    assert_eq!(asked(&mut db, &memos, "here", &person("olga", "")), everyone);
    assert_eq!(asked(&mut db, &memos, "here", &person("rita", "")), names(&["person:rita"]));
    assert_eq!(asked(&mut db, &memos, "here", &person("nora", "")), names(&[]), "nora reads a public memo that names no one");
    assert_eq!(asked(&mut db, &memos, "elsewhere", &person("olga", "")), names(&[]));
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn an_object_no_one_edits_tells_even_its_owner_only_themselves() {
    let (mut db, spec) = installed();
    let leaflets = shown_fn(&spec, "leaflet");
    assert_eq!(whole(&mut db, "shown_auth.leaflets_accessors", "here"), names(&["person:olga", "person:rita"]));
    assert_eq!(asked(&mut db, &leaflets, "here", &person("olga", "")), names(&["person:olga"]));
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn no_claims_answer_nothing_and_no_role_runs_it_ungranted() {
    let (mut db, spec) = installed();
    let plans = shown_fn(&spec, "plan");
    assert_eq!(asked(&mut db, &plans, "here", "{}"), names(&[]));
    for (role, function) in [(STRANGER, plans.as_str()), (CALLER, "shown_auth.plans_accessors"), ("authenticated", plans.as_str())] {
        let may: bool =
            db.query_one("SELECT has_function_privilege($1, $2 || '(text)', 'EXECUTE')", &[&role, &function]).expect("the privilege is read").get(0);
        assert!(!may, "{role} may run {function}");
    }
}
