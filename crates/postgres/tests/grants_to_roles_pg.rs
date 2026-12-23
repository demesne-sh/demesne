use postgres::{Client, NoTls};

const SPEC: &str = r#"
definers schema "gr_auth"
tables schema "gr_rows"

topology {
  level org     virtual
  level tenant  parent org
  level project parent tenant
}

subject member { anchor project; reach self; identifies member_id; roles none; binds owner }

object doc {
  table docs
  scoped tenant > project
  relation owner: member via owner_id
  relation grantee: member via grant doc_acl(doc_id, principal_kind, principal_id, access) where resource = "doc"
    role "role" held held_roles
    anyone "anyone" at write, delete
    read admits write, delete
  permission view   = owner + mode visibility = "public" + grantee:read                                @rls maps select
  permission edit   = (owner + grantee:write) and (owner + mode visibility = "public" + grantee:read)   @rls maps update
  permission delete = (owner + grantee:delete) and (owner + mode visibility = "public" + grantee:read)  @rls maps delete
}
"#;

const TABLES: &str = "
CREATE TABLE docs (id text PRIMARY KEY, tenant_id text, project_id text, owner_id text, visibility text, status text);
INSERT INTO docs VALUES
  ('d_roles', 't1', 'p1', 'm_owner', 'private', 'open'),
  ('d_open', 't1', 'p1', 'm_owner', 'public', 'open'),
  ('d_shut', 't1', 'p1', 'm_owner', 'private', 'open'),
  ('d_plain', 't1', 'p1', 'm_owner', 'public', 'open');
CREATE TABLE doc_acl (resource text, doc_id text, principal_kind text, principal_id text, access text,
  tenant_id text, project_id text, created_at timestamptz NOT NULL DEFAULT now());
CREATE UNIQUE INDEX doc_acl_grant_key ON doc_acl (resource, doc_id, principal_kind, principal_id, access) NULLS NOT DISTINCT;
INSERT INTO doc_acl VALUES
  ('doc', 'd_roles', 'role', 'r_write', 'write'),
  ('doc', 'd_roles', 'role', 'r_delete', 'delete'),
  ('doc', 'd_roles', 'role', 'r_read', 'read'),
  ('doc', 'd_open', 'anyone', NULL, 'write'),
  ('doc', 'd_shut', 'anyone', NULL, 'write'),
  ('doc', 'd_shut', 'anyone', NULL, 'delete'),
  ('note', 'd_plain', 'anyone', NULL, 'write'),
  ('doc', 'd_plain', 'role', NULL, 'write');
";

struct Schemas {
    rows: String,
    auth: String,
}

fn install(db: &mut Client, tag: &str) -> Schemas {
    install_spec(db, SPEC, tag, false)
}

fn install_spec(db: &mut Client, spec: &str, tag: &str, changelog: bool) -> Schemas {
    let at = Schemas { rows: format!("gr_{tag}_rows"), auth: format!("gr_{tag}_auth") };
    let spec = spec
        .replace(r#"definers schema "gr_auth""#, &format!(r#"definers schema "{}""#, at.auth))
        .replace(r#"tables schema "gr_rows""#, &format!(r#"tables schema "{}""#, at.rows));
    let s = demesne_syntax::parse(&spec).expect("the spec parses");
    demesne_emit_sql::validate(&s).expect("the spec validates");
    let sql = demesne_emit_sql::Sql::new(&s);
    let defs = sql.emit_definers().expect("the definers compile");
    let rls = sql.emit_rls().expect("the policies compile");
    let (rows, auth) = (&at.rows, &at.auth);
    db.batch_execute(&format!(
        "DROP SCHEMA IF EXISTS {rows} CASCADE; DROP SCHEMA IF EXISTS {auth} CASCADE;
         CREATE SCHEMA {rows}; CREATE SCHEMA {auth};
         DO $$ BEGIN
           BEGIN CREATE ROLE gr_caller NOLOGIN; EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END;
         END $$;"
    ))
    .expect("fresh schemas");
    db.batch_execute(&format!("SET search_path = {rows}; {TABLES} RESET search_path;")).expect("tables and rows");
    let logged = if changelog { sql.changelog_sql() } else { String::new() };
    for stmt in [demesne_emit_sql::definers_sql(&defs), rls.enablement_sql(), rls.policy_sql("gr_caller"), logged] {
        db.batch_execute(&stmt).unwrap_or_else(|e| panic!("apply: {e}\n{stmt}"));
    }
    db.batch_execute(&format!(
        "GRANT USAGE ON SCHEMA {rows}, {auth} TO gr_caller;
         GRANT SELECT, UPDATE, DELETE ON ALL TABLES IN SCHEMA {rows} TO gr_caller;"
    ))
    .expect("grants");
    at
}

type Case<'a> = (&'a str, &'a str, Option<&'a [&'a str]>, &'a str, [u64; 3]);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verb {
    Read,
    Update,
    Delete,
}

fn claims(member: &str, roles: Option<&[&str]>) -> String {
    let held = roles.map(|r| format!(r#","held_roles":[{}]"#, r.iter().map(|id| format!("\"{id}\"")).collect::<Vec<_>>().join(","))).unwrap_or_default();
    format!(r#"{{"member_id":"{member}","tenant_id":"t1","project_id":"p1"{held}}}"#)
}

fn rows(db: &mut Client, at: &Schemas, doc: &str, member: &str, roles: Option<&[&str]>, verb: Verb) -> u64 {
    rows_with(db, at, doc, &claims(member, roles), verb)
}

fn rows_with(db: &mut Client, at: &Schemas, doc: &str, given: &str, verb: Verb) -> u64 {
    let rows = &at.rows;
    let mut tx = db.transaction().expect("a transaction");
    tx.batch_execute("SET LOCAL ROLE gr_caller").expect("the caller role");
    tx.execute("SELECT set_config('request.jwt.claims', $1, true)", &[&given]).expect("the claims");
    let n = match verb {
        Verb::Read => tx.query(&format!("SELECT id FROM {rows}.docs WHERE id = $1"), &[&doc]).expect("the read").len() as u64,
        Verb::Update => tx.execute(&format!("UPDATE {rows}.docs SET status = 'edited' WHERE id = $1"), &[&doc]).expect("the update"),
        Verb::Delete => tx.execute(&format!("DELETE FROM {rows}.docs WHERE id = $1"), &[&doc]).expect("the delete"),
    };
    tx.rollback().expect("rollback");
    n
}

fn connect() -> Client {
    let url = std::env::var("DEMESNE_PG_URL").ok().filter(|v| !v.is_empty()).expect("set $DEMESNE_PG_URL to run against a live Postgres");
    Client::connect(&url, NoTls).expect("connect")
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_grant_to_a_role_reaches_its_holders_and_a_grant_to_anyone_reaches_everyone_at_its_classes() {
    let mut db = connect();
    let at = install(&mut db, "reach");
    let cases: [Case<'_>; 13] = [
        ("d_roles", "m_a", Some(&["r_write"]), "a holder of a role granted write reads and writes", [1, 1, 0]),
        ("d_roles", "m_a", Some(&["r_delete"]), "a holder of a role granted delete reads and deletes", [1, 0, 1]),
        ("d_roles", "m_a", Some(&["r_read"]), "a holder of a role granted read reads alone", [1, 0, 0]),
        ("d_roles", "m_a", Some(&["r_other", "r_write"]), "one held role among others is enough", [1, 1, 0]),
        ("d_roles", "m_a", Some(&["r_other"]), "a role no grant names admits nothing", [0, 0, 0]),
        ("d_roles", "m_a", Some(&[]), "holding no role admits nothing", [0, 0, 0]),
        ("d_roles", "m_a", None, "a caller without the claim is admitted by no role", [0, 0, 0]),
        ("d_roles", "m_owner", None, "the owner does everything", [1, 1, 1]),
        ("d_open", "m_b", None, "a public row granted write to anyone is read and written by anyone", [1, 1, 0]),
        ("d_open", "m_b", Some(&["r_write"]), "a role changes nothing on a row granted to anyone", [1, 1, 0]),
        ("d_shut", "m_b", None, "a grant to anyone is never asked at read, so a private row stays unread and unwritten", [0, 0, 0]),
        ("d_plain", "m_b", None, "another resource's grant to anyone, and a role grant naming no role, admit nothing beyond the public read", [1, 0, 0]),
        ("d_plain", "m_b", Some(&["r_write"]), "a role grant naming no role admits no holder", [1, 0, 0]),
    ];
    let mut failures = Vec::new();
    for (doc, member, roles, what, want) in cases {
        let got = [Verb::Read, Verb::Update, Verb::Delete].map(|v| rows(&mut db, &at, doc, member, roles, v));
        if got != want {
            failures.push(format!("{doc} {member} {roles:?}: {what}: read/update/delete gave {got:?}, want {want:?}"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn the_role_definer_answers_for_the_claims_it_is_judged_under() {
    let mut db = connect();
    let at = install(&mut db, "claims");
    let auth = &at.auth;
    let mut tx = db.transaction().expect("a transaction");
    tx.execute("SELECT set_config('request.jwt.claims', $1, true)", &[&claims("m_a", Some(&["r_other"]))]).expect("the session claims");
    let admits = |tx: &mut postgres::Transaction<'_>, roles: &[&str]| -> bool {
        let given = claims("m_a", Some(roles));
        tx.query_one(&format!("SELECT {auth}.docs_admits('d_roles', $1::text::jsonb)"), &[&given]).expect("the admits call").get(0)
    };
    assert!(admits(&mut tx, &["r_read"]), "the admits function judges the role the claims it is given hold");
    assert!(!admits(&mut tx, &["r_other"]), "and not one they don't");
    let asked: bool = tx.query_one(&format!("SELECT {auth}.doc_acl_grants_doc_to_role_or_anyone('d_roles', 'read')"), &[]).expect("a direct call").get(0);
    assert!(!asked, "called directly, the definer answers only for the roles the session holds");
    tx.execute("SELECT set_config('request.jwt.claims', $1, true)", &[&claims("m_a", Some(&["r_read"]))]).expect("the session claims");
    let asked: bool = tx.query_one(&format!("SELECT {auth}.doc_acl_grants_doc_to_role_or_anyone('d_roles', 'read')"), &[]).expect("a direct call").get(0);
    assert!(asked, "and admits a role the session holds");
    tx.rollback().expect("rollback");
}

fn tracked(checked: bool) -> String {
    let spec = SPEC.replace("    read admits write, delete\n", "    read admits write, delete tracked\n");
    assert_ne!(spec, SPEC, "the spec's grant relation is tracked");
    if checked { format!("changelog checked\n{spec}") } else { spec }
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_tracked_grant_to_anyone_is_logged_with_an_empty_principal() {
    let mut db = connect();
    let at = install_spec(&mut db, &tracked(false), "logged", true);
    let (rows, auth) = (&at.rows, &at.auth);
    db.batch_execute(&format!(
        "INSERT INTO {rows}.doc_acl VALUES ('doc', 'd_roles', 'anyone', NULL, 'delete');
         DELETE FROM {rows}.doc_acl WHERE doc_id = 'd_roles' AND principal_kind = 'anyone';"
    ))
    .expect("a grant to anyone, given and taken away, is logged");
    let logged: Vec<(String, String)> = db
        .query(&format!("SELECT principal_id, op FROM {auth}._authz_changelog WHERE resource_id = 'd_roles' AND principal_kind = 'anyone' ORDER BY seq"), &[])
        .expect("the changelog")
        .iter()
        .map(|r| (r.get(0), r.get(1)))
        .collect();
    assert_eq!(logged, [(String::new(), "grant".to_string()), (String::new(), "revoke".to_string())]);

    install_spec(&mut db, &tracked(true), "logged", true);
    let give = |db: &mut Client, access: &str, logged: bool| -> Result<(), postgres::Error> {
        let mut tx = db.transaction().expect("a transaction");
        if logged {
            tx.execute(
                &format!(
                    "INSERT INTO {auth}._authz_changelog (rel, resource_id, principal_kind, principal_id, op) VALUES ('doc', 'd_roles', 'anyone', '', 'grant')"
                ),
                &[],
            )?;
        }
        tx.execute(&format!("INSERT INTO {rows}.doc_acl VALUES ('doc', 'd_roles', 'anyone', NULL, $1)"), &[&access])?;
        tx.commit()
    };
    give(&mut db, "write", true).expect("a checked changelog takes a grant to anyone logged with an empty principal");
    let refused = give(&mut db, "read", false).expect_err("and refuses one not logged");
    assert!(refused.as_db_error().is_some_and(|e| e.constraint() == Some("doc_acl_changelog_written")), "{refused:?}");
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_grant_to_anyone_is_given_once_and_revoked_through_the_surface() {
    use demesne_model::SurfaceExt as _;
    let mut db = connect();
    let at = install(&mut db, "surface");
    let rows = &at.rows;
    let spec = demesne_syntax::parse(SPEC).expect("the spec parses");
    let surface = spec.conditional_resource_access_surface("doc").expect("the doc's access surface");
    assert!(surface.grant_kind_allowed("anyone") && surface.grant_kind_allowed("role"), "{:?}", surface.grant_kinds);
    db.batch_execute(&format!("SET search_path = {rows}")).expect("the surface names its tables unqualified");
    let scope = ["t1".to_string(), "p1".to_string()];
    let run = |db: &mut Client, (sql, args): (String, Vec<Option<String>>)| -> Vec<postgres::Row> {
        let params: Vec<&(dyn postgres::types::ToSql + Sync)> = args.iter().map(|a| a as &(dyn postgres::types::ToSql + Sync)).collect();
        db.query(&sql, &params).unwrap_or_else(|e| panic!("{sql}: {e:?}"))
    };
    let given = run(&mut db, surface.grant_insert_for(&scope, "d_roles", "anyone", None, "delete"));
    assert_eq!(given.len(), 1, "a new grant to anyone is written");
    let again = run(&mut db, surface.grant_insert_for(&scope, "d_roles", "anyone", None, "delete"));
    assert!(again.is_empty(), "and found standing the second time");
    let stored: (Option<String>, String, String) = {
        let r = db
            .query_one(&format!("SELECT principal_id, tenant_id, project_id FROM {rows}.doc_acl WHERE doc_id = 'd_roles' AND principal_kind = 'anyone'"), &[])
            .expect("the one grant to anyone");
        (r.get(0), r.get(1), r.get(2))
    };
    assert_eq!(stored, (None, "t1".to_string(), "p1".to_string()));
    let (sql, args) = surface.revoke_delete_for("d_roles", "anyone", None, "delete");
    let params: Vec<&(dyn postgres::types::ToSql + Sync)> = args.iter().map(|a| a as &(dyn postgres::types::ToSql + Sync)).collect();
    assert_eq!(db.execute(&sql, &params).expect("the revoke"), 1, "{sql}");
    assert_eq!(db.execute(&sql, &params).expect("the revoke again"), 0, "nothing is left to revoke");
    let (sql, args) = surface.revoke_delete_for("d_roles", "role", Some("r_write"), "");
    let params: Vec<&(dyn postgres::types::ToSql + Sync)> = args.iter().map(|a| a as &(dyn postgres::types::ToSql + Sync)).collect();
    assert_eq!(db.execute(&sql, &params).expect("a role's revoke"), 1, "a named principal is revoked as before: {sql}");
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_grant_to_who_holds_a_word_opens_what_is_at_the_callers_place_or_at_none() {
    let mut db = connect();
    let words = "    held \"signed_in\" by words within org_id from claim org_id\n    held \"account\" by words within org_id from claim org_id\n    read admits write, delete";
    let at = install_spec(&mut db, &SPEC.replacen("    read admits write, delete", words, 1), "words", false);
    let rows = &at.rows;
    db.batch_execute(&format!(
        "ALTER TABLE {rows}.docs ADD COLUMN org_id text;
         INSERT INTO {rows}.docs (id, tenant_id, project_id, owner_id, visibility, status, org_id) VALUES
           ('w_none', 't1', 'p1', 'm_owner', 'private', 'open', NULL), ('w_a', 't1', 'p1', 'm_owner', 'private', 'open', 'a'),
           ('w_named', 't1', 'p1', 'm_owner', 'private', 'open', NULL), ('w_far', 't1', 'p2', 'm_owner', 'private', 'open', NULL);
         INSERT INTO {rows}.doc_acl (resource, doc_id, principal_kind, principal_id, access)
           SELECT 'doc', d, k, NULL, x FROM (VALUES ('w_none', 'signed_in', 'read'), ('w_none', 'account', 'write'), ('w_a', 'signed_in', 'write'), ('w_a', 'account', 'delete'), ('w_far', 'signed_in', 'read')) AS g(d, k, x);
         INSERT INTO {rows}.doc_acl (resource, doc_id, principal_kind, principal_id, access) VALUES ('doc', 'w_named', 'signed_in', 'm_b', 'write')"
    ))
    .expect("the rows");
    let unset: bool = {
        let mut tx = db.transaction().expect("a transaction");
        tx.execute("SELECT set_config('request.jwt.claims', '', true)", &[]).expect("no claims");
        tx.query_one(&format!("SELECT {}.doc_acl_grants_doc_to_role_or_anyone('w_none', 'read')", at.auth), &[]).expect("the call answers").get(0)
    };
    assert!(!unset, "a request with no claims holds no word, and is answered");
    let mut failures = Vec::new();
    for (doc, words, org, what, want) in [
        ("w_none", r#""words":["signed_in"]"#, None, "a word opens what names no place", [1, 0, 0]),
        ("w_none", r#""words":["signed_in"]"#, Some("a"), "from a place too", [1, 0, 0]),
        ("w_none", r#""words":["account"]"#, Some("b"), "each word at the classes granted to it", [1, 1, 0]),
        ("w_none", r#""words":["account","signed_in"]"#, None, "and both together", [1, 1, 0]),
        ("w_none", r#""words":["other"]"#, None, "another word opens nothing", [0, 0, 0]),
        ("w_none", r#""words":[]"#, None, "nor does none", [0, 0, 0]),
        ("w_none", r#""other":["signed_in"]"#, None, "nor a request without the claim", [0, 0, 0]),
        ("w_a", r#""words":["signed_in"]"#, Some("a"), "what is at a place opens there", [1, 1, 0]),
        ("w_a", r#""words":["account"]"#, Some("a"), "at the class granted", [1, 0, 1]),
        ("w_a", r#""words":["signed_in","account"]"#, Some("b"), "and not from another", [0, 0, 0]),
        ("w_a", r#""words":["signed_in","account"]"#, None, "nor from none", [0, 0, 0]),
        ("w_named", r#""words":["signed_in"]"#, None, "a row of the kind that names a principal opens nothing", [0, 0, 0]),
        ("w_far", r#""words":["signed_in"]"#, None, "a word opens nothing the object's scope keeps shut", [0, 0, 0]),
    ] {
        let place = org.map(|o| format!(r#","org_id":"{o}""#)).unwrap_or_default();
        let given = format!(r#"{{"member_id":"m_b","tenant_id":"t1","project_id":"p1",{words}{place}}}"#);
        let got = [Verb::Read, Verb::Update, Verb::Delete].map(|v| rows_with(&mut db, &at, doc, &given, v));
        if got != want {
            failures.push(format!("{doc} {words} at {org:?}: {what}: read/update/delete gave {got:?}, want {want:?}"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
