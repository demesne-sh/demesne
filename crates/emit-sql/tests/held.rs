use demesne_emit_sql::Sql;
use demesne_model::{ConditionalExt, SpecExt};

fn spec(held: &str, implies: &str) -> String {
    format!(
        "topology {{ level estate level space parent estate }}\nvocabulary staff {{ permission docs:read permission docs:write{implies} }}\nrolestore staff {{\n  assignments role_grants\n  subject     grantee_id\n  scope       estate_id space_id\n  rolejoin    role_id roles id key\n  permissions permissions\n{held}}}\nsubject staff {{ anchor estate; reach descendants; identifies sub; roles configurable staff; binds admin }}\nobject doc {{\n  table docs\n  scoped estate > space wildcard\n  permission view = @holds(docs:read) @rls maps select\n}}\nobject ledger {{\n  table ledgers\n  scoped estate\n  permission view = @holds(docs:read) @rls maps select\n}}\n"
    )
}

fn compiled(src: &str) -> (Vec<(String, String)>, Vec<demesne_emit_sql::GenFn>, demesne_syntax::Spec) {
    let s = demesne_syntax::parse(src).unwrap_or_else(|e| panic!("{e}\n{src}"));
    demesne_emit_sql::validate(&s).unwrap_or_else(|e| panic!("{e}\n{src}"));
    let sql = Sql::new(&s);
    let mut policies: Vec<(String, String)> = sql.emit_rls().expect("the policies compile").policies.into_iter().map(|p| (p.name, p.using)).collect();
    for (_, using) in &mut policies {
        for key in ["sub", "estate_id", "space_id"] {
            *using = using.replace(&sql.claim(key), &format!("<{key}>"));
        }
    }
    let defs = sql.emit_definers().expect("the definers compile");
    (policies, defs, s)
}

const HELD: &str = "  held claim held_verbs\n";

#[test]
fn without_the_line_holds_is_the_rolestore_alone() {
    let (policies, defs, _) = compiled(&spec("", ""));
    assert!(policies[0].1.ends_with("AND (auth.staff_has_perm(<sub>, estate_id, space_id, 'docs:read')))"), "{}", policies[0].1);
    assert!(!defs.iter().any(|d| d.name.contains("holds_by_claim")));
}

#[test]
fn a_held_verb_counts_where_an_assignment_at_the_sessions_place_would() {
    let (policies, _, _) = compiled(&spec(HELD, ""));
    let using = |name: &str| &policies.iter().find(|(n, _)| n == name).expect("the policy").1;
    assert!(
        using("docs_select").ends_with(
            "AND (((estate_id = <estate_id> AND (<space_id> IS NULL OR space_id = <space_id>) AND (SELECT auth.staff_holds_by_claim('docs:read'))) OR auth.staff_has_perm(<sub>, estate_id, space_id, 'docs:read'))))"
        ),
        "{}",
        using("docs_select")
    );
    assert!(
        using("ledgers_select").ends_with(
            "AND (((estate_id = <estate_id> AND <space_id> IS NULL AND (SELECT auth.staff_holds_by_claim('docs:read'))) OR (SELECT auth.staff_has_perm(<sub>, <estate_id>, NULL, 'docs:read')))))"
        ),
        "an object not scoped at a level holds only for a session that names nothing there:\n{}",
        using("ledgers_select")
    );
}

#[test]
fn the_verb_check_reads_the_claim_as_an_array_and_follows_the_vocabularys_implications() {
    let carried = "(current_setting('request.jwt.claims', true)::json -> 'held_verbs')::jsonb";
    let body = |implies: &str| compiled(&spec(HELD, implies)).1.into_iter().find(|d| d.name == "staff_holds_by_claim").expect("the check").body;
    assert_eq!(
        body(""),
        format!(
            "#variable_conflict use_column\nDECLARE\n  held jsonb := {carried};\nBEGIN\n  RETURN CASE WHEN jsonb_typeof(held) = 'array' THEN held ? p_perm ELSE false END;\nEND"
        )
    );
    assert!(body(" implies docs:read").contains("THEN held ?| auth.staff_perm_implied_by(p_perm) ELSE false END"), "{}", body(" implies docs:read"));
}

#[test]
fn the_reader_listing_says_a_held_verb_may_admit_callers_it_cannot_name() {
    let (_, _, with) = compiled(&spec(HELD, ""));
    let (_, _, without) = compiled(&spec("", ""));
    let sources =
        |s: &demesne_syntax::Spec| s.conditional_accessors(s.object_by_name("doc").expect("the object")).into_iter().map(|r| r.source).collect::<Vec<_>>();
    assert_eq!(sources(&with), ["held"]);
    assert_eq!(sources(&without), [] as [&str; 0]);
}

fn listed(held: &str, doc_view: &str) -> Vec<demesne_emit_sql::GenFn> {
    let src = format!(
        "topology {{ level estate }}\nvocabulary staff {{ permission folders:read }}\nrolestore staff {{\n  assignments role_grants\n  kind        grantee_kind = \"staff\"\n  subject     grantee_id\n  scope       estate_id\n  rolejoin    role_id roles id key\n  permissions permissions\n{held}}}\nsubject staff {{ anchor estate; reach descendants; identifies sub; roles configurable staff; binds admin }}\nobject folder {{\n  table folders\n  scoped estate\n  relation grantee: staff via grant folder_acl(folder_id, principal_kind, principal_id, access)\n  permission view = @holds(folders:read) + grantee:read @rls maps select\n}}\nobject doc {{\n  table docs\n  scoped estate\n  relation in_folder: folder via object folder->view on folder_id\n  relation grantee: staff via grant doc_acl(doc_id, principal_kind, principal_id, access)\n  permission view = {doc_view} @rls maps select\n}}\n"
    );
    compiled(&src).1
}

fn listing<'a>(defs: &'a [demesne_emit_sql::GenFn], name: &str) -> &'a str {
    let names: Vec<&String> = defs.iter().map(|d| &d.name).collect();
    &defs.iter().find(|d| d.name == name).unwrap_or_else(|| panic!("no {name} among {names:?}")).body
}

#[test]
fn a_borrow_of_a_permission_a_held_claim_admits_lists_its_named_readers_and_one_held_row() {
    let defs = listed(HELD, "(in_folder and @row(shared, \"yes\")) + grantee:read");
    let docs = listing(&defs, "docs_accessors_conditional");
    assert!(docs.contains("JOIN LATERAL auth.folders_view_accessors_named(t.folder_id) a ON true"), "{docs}");
    let held = "SELECT 'held'::text, NULL::text, NULL::text, 'read'::text, NULL::text[], NULL::text[]\n    FROM ";
    assert!(docs.ends_with(&format!("{held}folders WHERE id IN (SELECT folder_id FROM docs WHERE id = p_id AND shared = 'yes')")), "{docs}");
    assert_eq!(docs.matches("'held'").count(), 1, "{docs}");
    let named = listing(&defs, "folders_view_accessors_named");
    assert!(named.contains("SELECT 'holds'::text AS source, 'staff'::text AS principal_kind, ra.grantee_id AS principal_id"), "{named}");
    assert!(named.contains("FROM folder_acl WHERE folder_id = p_id"), "{named}");
    let folders = listing(&defs, "folders_accessors_conditional");
    assert!(folders.ends_with(&format!("{held}folders WHERE id = p_id")), "{folders}");
}

#[test]
fn without_the_line_a_borrow_lists_through_the_plain_listing() {
    let defs = listed("", "(in_folder and @row(shared, \"yes\")) + grantee:read");
    assert!(listing(&defs, "docs_accessors").contains("JOIN LATERAL auth.folders_accessors(t.folder_id) a ON true"));
    assert!(!defs.iter().any(|d| d.name.ends_with("_named") || d.name.ends_with("_conditional") || d.body.contains("'held'")));
}

#[test]
fn a_reader_who_may_carry_the_verb_is_not_dropped_for_holding_no_role_that_gives_it() {
    let view = "grantee:read and @holds(folders:read)";
    let held = listed(HELD, view);
    assert_eq!(listing(&held, "docs_accessors").trim(), "SELECT 'grant'::text, principal_kind, principal_id, access\n    FROM doc_acl WHERE doc_id = p_id");
    assert!(listing(&listed("", view), "docs_accessors").contains("a.principal_kind IS DISTINCT FROM 'staff' OR"));
    let barred = listed(HELD, "grantee:write and not (grantee:read and @holds(folders:read))");
    assert!(
        listing(&barred, "docs_accessors").contains("a.principal_kind IS DISTINCT FROM 'staff' OR"),
        "a `not` takes off only who the rule certainly bars:\n{}",
        listing(&barred, "docs_accessors")
    );
}

#[test]
fn a_held_verb_beside_an_and_still_names_the_holders_of_its_roles() {
    let defs = listed(HELD, "(grantee:read + @holds(folders:read)) and not @row(state, \"sealed\")");
    let docs = listing(&defs, "docs_accessors_conditional");
    assert!(docs.contains("SELECT 'holds'::text AS source, 'staff'::text AS principal_kind, ra.grantee_id AS principal_id"), "{docs}");
    assert_eq!(docs.matches("'held'").count(), 1, "{docs}");
    let barred = listed(HELD, "grantee:read and not (grantee:write + @holds(folders:read))");
    assert!(!listing(&barred, "docs_accessors").contains("'holds'"), "{}", listing(&barred, "docs_accessors"));
}

fn rooted(held: &str) -> String {
    format!(
        "topology {{ level platform virtual level tenant parent platform level project parent tenant }}\nvocabulary admin {{ permission content:read }}\nvocabulary platform {{ permission platform:manage }}\nrolestore admin {{\n  assignments role_grants\n  subject     grantee_id\n  scope       tenant_id project_id\n  rolejoin    role_id roles id key\n  permissions permissions\n}}\nrolestore platform {{\n  assignments role_grants\n  subject     grantee_id\n  scope       tenant_id project_id\n  plane       platform\n  rolejoin    role_id roles id key\n  permissions permissions\n{held}}}\nsubject operator {{ anchor project; reach descendants; identifies sub; roles configurable admin; binds admin }}\nobject registry {{\n  table registries\n  scoped platform\n  permission view = @holds(platform:manage) @rls maps select\n}}\nobject document {{\n  table documents\n  scoped tenant > project\n  permission view = @holds(content:read) + @holds(platform:manage) @rls maps select\n}}\n"
    )
}

fn rooted_policies(held: &str) -> Vec<(String, String)> {
    let src = rooted(held);
    let s = demesne_syntax::parse(&src).unwrap_or_else(|e| panic!("{e}\n{src}"));
    demesne_emit_sql::validate(&s).unwrap_or_else(|e| panic!("{e}\n{src}"));
    let sql = Sql::new(&s);
    let mut policies: Vec<(String, String)> = sql.emit_rls().expect("the policies compile").policies.into_iter().map(|p| (p.name, p.using)).collect();
    for (_, using) in &mut policies {
        for key in ["sub", "tenant_id", "project_id"] {
            *using = using.replace(&sql.claim(key), &format!("<{key}>"));
        }
    }
    policies
}

#[test]
fn a_verb_held_at_a_virtual_plane_counts_only_for_a_session_whose_first_level_claim_is_absent_or_minted_empty() {
    let policies = rooted_policies(HELD);
    let held_at_the_root = "(NULLIF(<tenant_id>, '') IS NULL AND (SELECT auth.platform_holds_by_claim('platform:manage')))";
    for name in ["registries_select", "documents_select"] {
        let using = &policies.iter().find(|(n, _)| n == name).expect("the policy").1;
        assert!(using.contains(held_at_the_root), "{name}: {using}");
        assert!(!using.contains("AND )"), "{name}: {using}");
    }
    let without = rooted_policies("");
    assert!(without.iter().all(|(_, using)| !using.contains("holds_by_claim")), "{without:?}");
}

fn asked_in(ids: &str, name: &str) -> String {
    let src = format!("{ids}{}", spec(HELD, " permission docs:audit")).replace(
        "  scoped estate > space wildcard\n",
        "  scoped estate > space wildcard\n  projection docs_shown(id text) = (@holds(docs:read) + @holds(docs:write)) + @holds(docs:audit)\n",
    );
    compiled(&src).1.into_iter().find(|d| d.name == name).expect("the projection").body
}

#[test]
fn every_right_is_asked_by_its_claim_before_any_by_the_rows_place() {
    let body = asked_in("", "docs_shown");
    let last_claim = body.rfind("staff_holds_by_claim(").expect("a right asked by its claim");
    let first_place = body.find("staff_has_perm(").expect("a right asked by the row's place");
    assert_eq!((body.matches("staff_holds_by_claim(").count(), body.matches("staff_has_perm(").count()), (3, 3), "{body}");
    assert!(last_claim < first_place, "{body}");
}

#[test]
fn a_claim_that_would_be_cast_is_not_asked_sooner_than_it_was() {
    let body = asked_in("identifiers uuid\n", "docs_shown");
    assert!(body.find("staff_has_perm(") < body.find("staff_holds_by_claim("), "{body}");
}

#[test]
fn a_rule_borrowed_beside_a_query_asks_the_roles_once_where_it_holds_the_row_to_the_callers_place() {
    let src = format!(
        "{}object note {{\n  table notes\n  scoped estate\n  relation placed: staff via object doc->here on doc_id\n  permission view = placed @rls maps select\n  projection notes_beside(id text) = @within(estate) and placed\n}}\n",
        spec(HELD, "").replacen("  permission view = @holds(docs:read) @rls maps select\n", "  permission view = @holds(docs:read) @rls maps select\n  permission here = @within(estate) and @within(space) and @holds(docs:read) @rls predicate\n", 1)
    );
    let defs = compiled(&src).1;
    let body = &defs.iter().find(|d| d.name == "notes_beside").expect("the projection").body;
    assert!(body.contains("demesne_rule_0 AS NOT MATERIALIZED") && body.contains("(SELECT auth.staff_has_perm("), "{body}");
    assert!(body.find("staff_holds_by_claim(") < body.find("staff_has_perm("), "{body}");
}
