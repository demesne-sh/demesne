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

const HELD: &str =
    "ARRAY(SELECT e FROM jsonb_array_elements_text((SELECT (NULLIF(current_setting('request.jwt.claims', true), '')::json -> 'held_roles')::jsonb)) e)";

#[test]
fn a_grant_to_a_role_or_to_anyone_is_judged_by_one_definer() {
    let both = sql(BOTH);
    let one = definer(&both, "doc_acl_grants_doc_to_role_or_anyone");
    assert!(one.starts_with("CREATE OR REPLACE FUNCTION auth.doc_acl_grants_doc_to_role_or_anyone(p_doc_id text, p_access text)"), "{one}");
    assert!(one.contains("STRICT"), "{one}");
    let body = format!(
        "doc_id = p_doc_id AND resource = 'doc' AND ((principal_kind = 'role' AND principal_id = ANY({HELD})) OR (principal_kind = 'anyone' AND principal_id IS NULL AND p_access IN ('write'))) AND (access = p_access OR (p_access = 'read' AND access IN ('write')))"
    );
    assert!(one.contains(&body), "{one}");
}

#[test]
fn a_grant_to_anyone_alone_has_no_principal_and_no_role() {
    let anyone = sql(" anyone \"anyone\"");
    let to_anyone = definer(&anyone, "doc_acl_grants_doc_to_role_or_anyone");
    assert!(
        to_anyone.contains("doc_id = p_doc_id AND resource = 'doc' AND (principal_kind = 'anyone' AND principal_id IS NULL) AND access = p_access"),
        "{to_anyone}"
    );
    assert!(!to_anyone.contains("ANY("), "{to_anyone}");
    let role = sql(" role \"role\" held held_roles");
    let to_role = definer(&role, "doc_acl_grants_doc_to_role_or_anyone");
    assert!(to_role.contains(&format!("AND (principal_kind = 'role' AND principal_id = ANY({HELD})) AND access = p_access")), "{to_role}");
    assert!(!to_role.contains("IS NULL"), "{to_role}");
}

#[test]
fn each_grant_term_calls_the_definer_at_its_class_where_it_can_admit() {
    let both = sql(BOTH);
    let (view, edit) = (policy(&both, "SELECT"), policy(&both, "UPDATE"));
    assert!(view.contains("auth.doc_acl_grants_doc_to_role_or_anyone(docs.id, 'read')"), "a role is asked at every class: {view}");
    assert!(edit.contains("auth.doc_acl_grants_doc_to_role_or_anyone(docs.id, 'write')"), "{edit}");
    let at_write = sql(" anyone \"anyone\" at write");
    assert!(!policy(&at_write, "SELECT").contains("_to_role_or_anyone("), "a grant to anyone at write alone is not asked at read: {at_write}");
    assert!(policy(&at_write, "UPDATE").contains("auth.doc_acl_grants_doc_to_role_or_anyone(docs.id, 'write')"), "{at_write}");
    let everywhere = sql(" anyone \"anyone\"");
    assert!(policy(&everywhere, "SELECT").contains("auth.doc_acl_grants_doc_to_role_or_anyone(docs.id, 'read')"), "{everywhere}");
}

#[test]
fn a_grant_relation_without_the_clauses_emits_no_role_or_anyone_definer() {
    let plain = sql(" read admits write");
    assert!(!plain.contains("_to_role_or_anyone"), "{plain}");
}

#[test]
fn the_held_claim_is_read_in_a_scalar_subquery_of_its_own_once_per_statement() {
    let role = sql(" role \"role\" held held_roles");
    let to_role = definer(&role, "doc_acl_grants_doc_to_role_or_anyone");
    assert_eq!(to_role.matches("current_setting(").count(), 1, "{to_role}");
    let read = to_role.find("current_setting(").unwrap_or_else(|| panic!("no claim read in:\n{to_role}"));
    let open = to_role[..read].rfind("(SELECT ").unwrap_or_else(|| panic!("the claim is read outside a subquery:\n{to_role}"));
    let mut depth = 0;
    let close = to_role[open..]
        .char_indices()
        .find_map(|(i, c)| {
            match c {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        return Some(open + i);
                    }
                }
                _ => {}
            }
            None
        })
        .unwrap_or_else(|| panic!("the claim's subquery never closes:\n{to_role}"));
    let subquery = &to_role[open..=close];
    assert!(!subquery.contains(" FROM "), "the claim's subquery reads more than the setting: {subquery}");
    assert!(to_role[..open].ends_with('('), "the claim's subquery sits under ARRAY, EXISTS or IN, where it is read once a row: {to_role}");
}

const WORDS: &str = " held \"signed_in\" by words within org_id from claim org held \"account\" by words within org_id from claim org read admits write";

#[test]
fn a_grant_to_who_holds_a_word_is_an_arm_of_that_definer_held_to_the_place_of_its_row() {
    let worded = sql(WORDS);
    let one = definer(&worded, "doc_acl_grants_doc_to_role_or_anyone");
    let list = HELD.replace("held_roles", "words");
    let arm = |kind: &str| {
        format!(
            "(principal_kind = '{kind}' AND principal_id IS NULL AND '{kind}' = ANY({list}) AND EXISTS (SELECT 1 FROM docs thing WHERE thing.id = p_doc_id AND (thing.org_id IS NULL OR thing.org_id = (SELECT NULLIF(current_setting('request.jwt.claims', true), '')::json ->> 'org'))))"
        )
    };
    assert!(one.contains(&format!("AND ({} OR {}) AND (access = p_access", arm("signed_in"), arm("account"))), "{one}");
    for (cmd, access) in [("SELECT", "read"), ("UPDATE", "write")] {
        assert!(policy(&worded, cmd).contains(&format!("_to_role_or_anyone(docs.id, '{access}')")), "asked at every class: {worded}");
    }
    let beside = sql(&format!(" role \"role\" held held_roles anyone \"anyone\" at write{WORDS}"));
    let all = definer(&beside, "doc_acl_grants_doc_to_role_or_anyone");
    assert!(
        all.contains(&format!("(principal_kind = 'role' AND principal_id = ANY({HELD})) OR (principal_kind = 'anyone'")) && all.contains(&arm("account")),
        "{all}"
    );
}

#[test]
fn a_kind_two_grants_share_or_a_word_with_no_place_is_refused() {
    let refused = |grant: &str| {
        let s = parse(&spec(grant)).unwrap_or_else(|e| panic!("{grant:?} doesn't parse: {e}"));
        demesne_emit_sql::validate(&s).expect_err(grant).to_string()
    };
    let word = |kind: &str| format!(" held \"{kind}\" by words within org_id from claim org");
    assert!(refused(&word("")).contains("gives its `held` grants an empty kind"));
    for taken in [word("member"), format!(" anyone \"open\"{}", word("open")), format!(" role \"open\" held roles{}", word("open")), word("open").repeat(2)] {
        assert!(refused(&taken).contains("each kind of grant needs its own value"), "{taken}");
    }
    assert!(refused(&format!("{} tracked async", word("open"))).contains("the async index answers one principal's rows"));
    for short in [" held \"open\" by words", " held \"open\" within org_id from claim org", " held \"open\" by words within org_id"] {
        parse(&spec(short)).expect_err(short);
    }
}
