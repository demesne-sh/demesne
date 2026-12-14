use demesne_emit_sql::Sql;
use demesne_syntax::parse;

fn spec(grant: &str) -> String {
    format!(
        r#"topology {{
  level org     virtual
  level project parent org
}}
subject member {{ anchor project; reach self; identifies sub; roles none; binds owner }}
object doc {{
  table docs
  scoped project
  relation owner: member via owner_id
  relation grantee: member via grant doc_acl(doc_id, principal_kind, principal_id, access) where resource = "doc"{grant}
  permission view = owner + grantee:read @rls maps select
  permission edit = owner + grantee:write @rls maps update
}}
"#
    )
}

fn sql(grant: &str) -> String {
    let s = parse(&spec(grant)).unwrap_or_else(|e| panic!("{grant:?} doesn't parse: {e}"));
    let mut b = String::new();
    Sql::new(&s).write_all_sql(&mut b).unwrap_or_else(|e| panic!("{grant:?} doesn't emit: {e}"));
    b
}

fn grant_definer(sql: &str) -> &str {
    let start = sql.find("CREATE OR REPLACE FUNCTION auth.doc_acl_grants_doc(").unwrap_or_else(|| panic!("no grant definer in:\n{sql}"));
    let end = sql[start..].find("$$;").map_or(sql.len(), |e| start + e);
    &sql[start..end]
}

#[test]
fn a_grant_term_admits_its_own_class_alone_by_default() {
    let plain = sql("");
    let definer = grant_definer(&plain);
    assert!(definer.contains("AND access = p_access)"), "{definer}");
    assert!(!definer.contains(" IN ("), "{definer}");
}

#[test]
fn an_admitted_class_widens_only_its_own_class_in_one_definer() {
    let wide = sql(" read admits write, delete");
    let definer = grant_definer(&wide);
    assert!(definer.contains("AND (access = p_access OR (p_access = 'read' AND access IN ('write', 'delete'))))"), "{definer}");
    let plain = sql("");
    let head = |d: &str| d.split("$$").next().unwrap_or(d).to_string();
    assert_eq!(head(definer), head(grant_definer(&plain)), "the definer keeps its signature and strictness");
    assert_eq!(wide.replacen(definer, grant_definer(&plain), 1), plain, "an admitted class changes the grant definer's body and nothing else");
}

fn definer<'s>(sql: &'s str, name: &str) -> &'s str {
    let head = format!("CREATE OR REPLACE FUNCTION auth.{name}(");
    let start = sql.find(&head).unwrap_or_else(|| panic!("no {name} in:\n{sql}"));
    let end = sql[start..].find("$$;").map_or(sql.len(), |e| start + e);
    &sql[start..end]
}

fn policy<'s>(sql: &'s str, cmd: &str) -> &'s str {
    sql.split("CREATE POLICY").skip(1).find(|p| p.contains(&format!(" FOR {cmd} "))).unwrap_or_else(|| panic!("no {cmd} policy in:\n{sql}"))
}

const BOTH: &str = " role \"role\" held held_roles anyone \"anyone\" at write read admits write";

#[test]
fn a_grant_to_a_role_matches_the_roles_the_caller_holds() {
    let both = sql(BOTH);
    let role = definer(&both, "doc_acl_grants_doc_to_role");
    assert!(role.starts_with("CREATE OR REPLACE FUNCTION auth.doc_acl_grants_doc_to_role(p_doc_id text, p_access text)"), "{role}");
    assert!(role.contains("STRICT"), "{role}");
    assert!(
        role.contains(
            "doc_id = p_doc_id AND resource = 'doc' AND principal_kind = 'role' AND principal_id = ANY(ARRAY(SELECT e FROM jsonb_array_elements_text((NULLIF(current_setting('request.jwt.claims', true), '')::json -> 'held_roles')::jsonb) e)) AND (access = p_access OR (p_access = 'read' AND access IN ('write')))"
        ),
        "{role}"
    );
}

#[test]
fn a_grant_to_anyone_has_no_principal() {
    let both = sql(BOTH);
    let anyone = definer(&both, "doc_acl_grants_doc_to_anyone");
    assert!(anyone.starts_with("CREATE OR REPLACE FUNCTION auth.doc_acl_grants_doc_to_anyone(p_doc_id text, p_access text)"), "{anyone}");
    assert!(anyone.contains("AND principal_kind = 'anyone' AND principal_id IS NULL AND (access = p_access OR"), "{anyone}");
}

#[test]
fn each_grant_term_calls_the_role_and_anyone_definers_at_its_class() {
    let both = sql(BOTH);
    let (view, edit) = (policy(&both, "SELECT"), policy(&both, "UPDATE"));
    assert!(view.contains("auth.doc_acl_grants_doc_to_role(docs.id, 'read')"), "{view}");
    assert!(!view.contains("doc_acl_grants_doc_to_anyone("), "a grant to anyone at write alone is not asked at read: {view}");
    assert!(edit.contains("auth.doc_acl_grants_doc_to_role(docs.id, 'write')"), "{edit}");
    assert!(edit.contains("auth.doc_acl_grants_doc_to_anyone(docs.id, 'write')"), "{edit}");
    let everywhere = sql(" anyone \"anyone\"");
    assert!(policy(&everywhere, "SELECT").contains("auth.doc_acl_grants_doc_to_anyone(docs.id, 'read')"), "{everywhere}");
    assert!(!everywhere.contains("_to_role("), "{everywhere}");
}

#[test]
fn a_grant_relation_without_the_clauses_emits_no_role_or_anyone_definer() {
    let plain = sql(" read admits write");
    assert!(!plain.contains("_to_role") && !plain.contains("_to_anyone"), "{plain}");
}
