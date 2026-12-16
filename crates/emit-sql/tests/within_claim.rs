use demesne_emit_sql::{GenFn, Sql};

const WITHIN: &str = "  within claim only_verbs\n";
const LIST: &str = "(NULLIF(current_setting('request.jwt.claims', true), '')::json -> 'only_verbs')::jsonb";

fn spec(within: &str, implies: &str) -> String {
    format!(
        "topology {{ level estate level space parent estate }}\nvocabulary staff {{ permission docs:read permission docs:write{implies} }}\nrolestore staff {{\n  assignments role_grants\n  subject     grantee_id\n  scope       estate_id space_id\n{within}  rolejoin    role_id roles id key\n  permissions permissions\n}}\nsubject staff {{ anchor estate; reach descendants; identifies sub; roles configurable staff; binds admin }}\nobject doc {{\n  table docs\n  scoped estate > space wildcard\n  permission view = @holds(docs:read) @rls maps select\n}}\n"
    )
}

fn compiled(src: &str) -> (Vec<(String, String)>, GenFn) {
    let s = demesne_syntax::parse(src).unwrap_or_else(|e| panic!("{e}\n{src}"));
    demesne_emit_sql::validate(&s).unwrap_or_else(|e| panic!("{e}\n{src}"));
    let sql = Sql::new(&s);
    let policies = sql.emit_rls().expect("the policies compile").policies.into_iter().map(|p| (p.name, p.using)).collect();
    let lookup = sql.emit_definers().expect("the definers compile").into_iter().find(|d| d.name == "staff_has_perm").expect("the lookup");
    (policies, lookup)
}

#[test]
fn the_claim_narrows_the_lookup_and_changes_no_policy() {
    let (with, narrowed) = compiled(&spec(WITHIN, ""));
    let (without, lookup) = compiled(&spec("", ""));
    assert_eq!(with, without);
    assert_eq!(lookup.kept, None);
    let guard = format!("(SELECT w.list IS NULL OR (jsonb_typeof(w.list) = 'array' AND w.list ? p_perm) FROM (SELECT {LIST} AS list OFFSET 0) w) AND EXISTS (");
    assert!(!lookup.body.contains("w.list"), "{}", lookup.body);
    assert_eq!(narrowed.body, lookup.body.replacen("EXISTS (", &guard, 1), "the guard stands before the assignment, and nothing else changes");
}

#[test]
fn a_listed_permission_confers_what_it_implies() {
    let (_, narrowed) = compiled(&spec(WITHIN, " implies docs:read"));
    assert!(narrowed.body.contains("w.list ?| auth.staff_perm_implied_by(p_perm)"), "{}", narrowed.body);
}

#[test]
fn a_copy_in_plpgsql_reads_the_claims_once_for_as_long_as_their_text_stays() {
    let (_, narrowed) = compiled(&spec(WITHIN, ""));
    let (seen, value) = ("'demesne.auth.staff_has_perm.within_seen'", "'demesne.auth.staff_has_perm.within'");
    let claims = "coalesce(current_setting('request.jwt.claims', true), '')";
    let first = format!(
        "BEGIN\n  IF current_setting({seen}, true) IS DISTINCT FROM {claims} THEN\n    PERFORM set_config({value}, coalesce(({LIST})::text, ''), true), set_config({seen}, {claims}, true);\n  END IF;\n"
    );
    let bound = narrowed.bound.expect("the lookup is bound to its caller");
    let remembered = bound.remembered.expect("the lookup remembers its caller");
    for (copy, answers) in [(&bound.inside, 1), (&remembered, 3)] {
        assert!(copy.contains(&first), "{copy}");
        assert_eq!(copy.matches("'only_verbs'").count(), 1, "{copy}");
        assert_eq!(
            copy.matches(&format!("(SELECT NULLIF(current_setting({value}, true), '')::jsonb AS list OFFSET 0) w) AND EXISTS (")).count(),
            answers,
            "{copy}"
        );
    }
    let (_, lookup) = compiled(&spec("", ""));
    assert!(!lookup.bound.expect("bound").remembered.expect("remembered").contains("within"));
}

#[test]
fn a_store_whose_roles_have_no_permissions_has_nothing_for_the_claim_to_narrow() {
    let src = "topology { level estate level space parent estate }\nvocabulary staff { permission docs:read preset reader @ space = docs:read }\nrolestore staff {\n  assignments role_grants\n  subject     grantee_id\n  scope       estate_id space_id\n  rolejoin    role_id roles id key\n  within claim only_verbs\n}\nsubject staff { anchor estate; reach descendants; identifies sub; roles configurable staff; binds admin }\nobject note {\n  table notes\n  scoped estate > space wildcard\n  relation member: staff via role\n  permission view = member @rls maps select\n}\n";
    let s = demesne_syntax::parse(src).unwrap_or_else(|e| panic!("{e}\n{src}"));
    let refused = demesne_emit_sql::validate(&s).expect_err("the line is refused").to_string();
    assert!(refused.contains("declares `within claim` but no `permissions` column"), "{refused}");
}
