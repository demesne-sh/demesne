use demesne_emit_sql::{GenFn, Sql, validate};

fn holds_fixture() -> String {
    std::fs::read_to_string(format!("{}/../../testdata/gaps/accessors-holds.demesne", env!("CARGO_MANIFEST_DIR"))).expect("the fixture reads")
}

fn swap(src: &str, pairs: &[(&str, &str)]) -> String {
    pairs.iter().fold(src.to_string(), |s, (from, to)| {
        assert!(s.contains(from), "the spec has no {from:?}");
        s.replacen(from, to, 1)
    })
}

fn definers(src: &str) -> Vec<GenFn> {
    let s = demesne_syntax::parse(src).expect("the spec parses");
    validate(&s).expect("the spec validates");
    Sql::new(&s).emit_definers().expect("the definers compile")
}

fn accessor(src: &str, name: &str) -> String {
    let defs = definers(src);
    defs.iter().find(|d| d.name == name).unwrap_or_else(|| panic!("no {name} among {:?}", defs.iter().map(|d| &d.name).collect::<Vec<_>>())).text()
}

fn holds_branch(src: &str, name: &str) -> String {
    let text = accessor(src, name);
    let start = text.find("SELECT 'holds'::text").unwrap_or_else(|| panic!("{name} lists no holds readers:\n{text}"));
    text[start..].split("UNION").next().unwrap_or_default().to_string()
}

const DOC_VIEW: &str = "permission view = owner + @holds(docs:read) + grantee:read @rls maps select";

#[test]
fn a_rolestore_plane_pins_every_level_below_it_null() {
    let branch =
        holds_branch(&swap(&holds_fixture(), &[("  permissions permissions\n", "  permissions permissions\n  plane       tenant\n")]), "docs_accessors");
    assert!(branch.contains("(ra.tenant_id IS NULL OR ra.tenant_id = e.tenant_id)"), "{branch}");
    assert!(branch.contains("ra.workspace_id IS NULL AND"), "{branch}");
    assert!(!branch.contains("ra.workspace_id = e."), "{branch}");
}

#[test]
fn a_level_the_object_is_not_scoped_at_is_pinned_null() {
    let src = format!(
        "{}\nobject memo {{\n  table  memos\n  scoped tenant\n  relation tenant: tenant via tenant_id\n  relation grantee: member via grant memo_acl(memo_id, principal_kind, principal_id, access)\n  permission view = @holds(docs:read) + grantee:read @rls maps select\n}}\n",
        holds_fixture()
    );
    let branch = holds_branch(&src, "memos_accessors");
    assert!(branch.contains("(ra.tenant_id IS NULL OR ra.tenant_id = e.tenant_id)"), "{branch}");
    assert!(branch.contains("ra.workspace_id IS NULL AND"), "{branch}");
    assert!(!branch.contains("ra.workspace_id = e."), "{branch}");
}

#[test]
fn a_vocabulary_with_implications_checks_held_permissions_through_them() {
    let plain = holds_branch(&holds_fixture(), "docs_accessors");
    assert!(plain.contains("'docs:read' = ANY(ro.permissions)"), "{plain}");
    let implied = holds_branch(&swap(&holds_fixture(), &[("  permission docs:write\n", "  permission docs:write implies docs:read\n")]), "docs_accessors");
    assert!(implied.contains("ro.permissions::text[] && auth.staff_perm_implied_by('docs:read')"), "{implied}");
}

#[test]
fn a_platform_role_lists_the_holders_of_its_own_levels_presets() {
    let src = swap(
        &holds_fixture(),
        &[
            ("  preset owner  @ tenant    = *\n", "  preset owner  @ tenant    = *\n  preset root   @ org       = *\n"),
            ("subject member {", "subject platform_staff { anchor org; reach descendants; identifies sub; roles configurable staff }\nsubject member {"),
            ("  relation editor:  staff via role\n", "  relation editor:  staff via role\n  relation ops:     platform_staff via role\n"),
            (DOC_VIEW, "permission view = owner + ops + grantee:read @rls maps select"),
        ],
    );
    let text = accessor(&src, "docs_accessors");
    assert!(text.contains("ra.tenant_id IS NULL AND ra.workspace_id IS NULL JOIN roles rr ON rr.id = ra.role_id AND rr.key IN ('root')"), "{text}");
}

#[test]
fn a_walk_from_a_role_relation_lists_none_of_the_roles_holders() {
    let src = swap(
        &holds_fixture(),
        &[(DOC_VIEW, "permission view = owner + editor->view @kernel maps select\n  permission list = owner + grantee:read @rls maps select")],
    );
    let text = accessor(&src, "docs_accessors");
    assert!(text.contains("SELECT 'owner'::text"), "{text}");
    assert!(!text.contains("'role'::text"), "{text}");
}

fn with_borrow(view: &str) -> String {
    swap(
        &holds_fixture(),
        &[
            (
                "  permission view = staffer + @session @rls maps select\n",
                "  relation guest:   member via grant ws_acl(workspace_id, principal_kind, principal_id, access)\n  permission view = staffer + guest:read @rls maps select\n  permission edit = staffer @rls maps update\n",
            ),
            ("on workspace_id\n", "on workspace_id\n  relation wsed:    workspace via object workspace->edit on workspace_id\n"),
            (DOC_VIEW, view),
        ],
    )
}

#[test]
fn a_borrowed_read_inside_a_conjunction_lists_the_borrowed_objects_readers() {
    let text = accessor(&with_borrow("permission view = ws and grantee:read @rls maps select"), "docs_accessors");
    assert!(text.contains("JOIN LATERAL auth.workspaces_accessors(t.workspace_id) a ON true"), "{text}");
    assert!(text.contains("WHERE (a.principal_kind, a.principal_id) IN (SELECT b.principal_kind, b.principal_id FROM"), "{text}");
}

#[test]
fn a_borrow_of_a_verb_other_than_select_cannot_be_listed() {
    let s = demesne_syntax::parse(&with_borrow("permission view = wsed and grantee:read @rls maps select")).expect("the spec parses");
    let err = validate(&s).expect_err("an edit borrow has no reverse").to_string();
    assert!(err.contains("relation \"wsed\" borrows workspace->edit, not soundly enumerable"), "{err}");
    assert!(err.contains("only a read borrow is reversible (\"edit\" is not \"workspace\"'s select verb)"), "{err}");
}

const TEAM_VIEW: &str = "permission view = grantee:read @rls maps select";

fn borrowed_arm() -> String {
    format!(
        "topology {{ level tenant }}
vocabulary v {{ permission team:read }}
subject member {{ anchor tenant reach self identifies member_id roles configurable v binds owner }}
object team {{
  table  teams
  scoped tenant
  relation grantee: member via grant team_acl(team_id, principal_kind, principal_id, access)
  {TEAM_VIEW}
  admit select = @kind(\"service\")
}}
object doc {{
  table  docs
  scoped tenant
  relation in_team: team via object team->view on team_id
  relation grantee: member via grant doc_acl(doc_id, principal_kind, principal_id, access)
  permission view = in_team + grantee:read @rls maps select
}}
"
    )
}

#[test]
fn a_borrow_of_an_object_with_a_select_arm_lists_the_borrowed_permissions_readers() {
    let src = borrowed_arm();
    let names: Vec<String> = definers(&src).into_iter().map(|d| d.name).collect();
    assert!(!names.iter().any(|n| n == "teams_accessors"), "{names:?}");
    let docs = accessor(&src, "docs_accessors");
    assert!(docs.contains("JOIN LATERAL auth.teams_view_accessors(t.team_id) a ON true"), "{docs}");
    let readers = accessor(&src, "teams_view_accessors");
    assert!(readers.contains("FROM team_acl WHERE team_id = p_id"), "{readers}");
    assert!(!readers.contains("'admit'"), "{readers}");
    let listing = accessor(&src, "teams_accessors_conditional");
    assert!(listing.contains("FROM auth.teams_view_accessors(p_id) p"), "{listing}");
    assert!(listing.contains("SELECT 'admit'::text"), "{listing}");
}

#[test]
fn an_absent_claim_beside_an_arm_s_terms_is_left_out_of_its_listed_row() {
    let src = swap(&borrowed_arm(), &[("admit select = @kind(\"service\")", "admit select = @kind(\"service\") and @claim(\"tier\", null)")]);
    let listing = accessor(&src, "teams_accessors_conditional");
    assert!(listing.contains("SELECT 'admit'::text"), "{listing}");
    assert!(listing.contains("'service'"), "{listing}");
    assert!(!listing.contains("'tier'"), "the row asks for no tier claim, so it lists every caller the arm may admit:\n{listing}");
    let s = demesne_syntax::parse(&src).expect("the spec parses");
    let using = Sql::new(&s).emit_rls().expect("the policies compile").policies.into_iter().find(|p| p.name == "teams_select").expect("a select policy").using;
    assert!(using.contains("->> 'tier') IS NULL"), "{using}");
}

const DOC_IN_TEAM: &str = "permission view = in_team + grantee:read @rls maps select";

fn lent_conditionally(team_view: &str, doc_view: &str) -> String {
    swap(&borrowed_arm(), &[(TEAM_VIEW, team_view), (DOC_IN_TEAM, doc_view)])
}

fn unnamed_rows(listing: &str) -> Vec<&str> {
    let (_, rows) = listing.split_once("\n    ) b(source, principal_kind, principal_id, access)").expect("the conditional listing's shape");
    rows.trim_end().split("\n  UNION ALL\n  ").filter(|row| !row.is_empty()).collect()
}

#[test]
fn a_borrow_of_a_permission_that_lists_conditionally_brings_its_rows_on_the_borrowed_row() {
    let src = lent_conditionally("permission view = grantee:read + @kind(\"auditor\") + @within(tenant) @rls maps select", DOC_IN_TEAM);
    let docs = accessor(&src, "docs_accessors_conditional");
    assert!(docs.contains("JOIN LATERAL auth.teams_view_accessors_named(t.team_id) a ON true"), "{docs}");
    let lent = "\n    FROM teams WHERE id IN (SELECT team_id FROM docs WHERE id = p_id)";
    assert_eq!(
        unnamed_rows(&docs),
        [
            format!("SELECT 'claim'::text, NULL::text, NULL::text, 'read'::text, ARRAY['kind']::text[], ARRAY['auditor']::text[]{lent}"),
            format!("SELECT 'claim'::text, NULL::text, NULL::text, 'read'::text, ARRAY['tenant_id']::text[], ARRAY[tenant_id::text]::text[]{lent}"),
        ],
        "the team's arm is not its permission's, so the borrow brings no row of it"
    );
    let named = accessor(&src, "teams_view_accessors_named");
    assert!(named.contains("FROM team_acl WHERE team_id = p_id"), "{named}");
    assert!(!named.contains("'claim'"), "{named}");
    let teams = accessor(&src, "teams_accessors_conditional");
    assert!(teams.contains("FROM auth.teams_view_accessors_named(p_id) p"), "{teams}");
    assert_eq!(unnamed_rows(&teams).len(), 3, "{teams}");
    let emitted: Vec<String> = definers(&src).into_iter().map(|d| d.name).collect();
    for gone in ["docs_accessors", "teams_accessors", "teams_view_accessors"] {
        assert!(!emitted.iter().any(|n| n == gone), "{gone} promises every reader, and no list of names is that: {emitted:?}");
    }
}

#[test]
fn a_conditional_permission_nothing_lists_through_gets_no_listing_of_its_named_readers() {
    let src = lent_conditionally("permission view = grantee:read + @kind(\"auditor\") @rls maps select", "permission view = grantee:read @rls maps select");
    let names: Vec<String> = definers(&src).into_iter().map(|d| d.name).collect();
    assert!(names.iter().any(|n| n == "teams_accessors_conditional"), "{names:?}");
    assert!(!names.iter().any(|n| n.ends_with("_named")), "{names:?}");
}

#[test]
fn a_borrowed_row_stands_only_where_the_row_conditions_beside_the_borrow_hold() {
    let team = "permission view = grantee:read + (@kind(\"auditor\") and @row(state, \"open\")) @rls maps select";
    let place = |doc_view: &str| {
        let docs = accessor(&lent_conditionally(team, doc_view), "docs_accessors_conditional");
        let rows = unnamed_rows(&docs);
        assert_eq!(rows.len(), 1, "{docs}");
        rows[0].split_once("FROM teams WHERE ").expect("a row read on the team").1.to_string()
    };
    assert_eq!(
        place("permission view = (in_team and @row(shared, \"yes\") and not @row(hidden, \"yes\")) + grantee:read @rls maps select"),
        "id IN (SELECT team_id FROM docs WHERE id = p_id AND shared = 'yes' AND (hidden = 'yes') IS NOT TRUE) AND state = 'open'"
    );
    assert_eq!(
        place("permission view = ((in_team + grantee:read) and mode access = \"team\") and @row(shared, \"yes\") @rls maps select"),
        "id IN (SELECT team_id FROM docs WHERE id = p_id AND shared = 'yes' AND access = 'team') AND state = 'open'"
    );
    assert_eq!(
        place("permission view = (in_team and @claim(\"tier\", \"gold\")) + grantee:read @rls maps select"),
        "id IN (SELECT team_id FROM docs WHERE id = p_id) AND state = 'open'",
        "a claim beside the borrow is left to docs_admits, as it is for the readers the borrow names"
    );
}

#[test]
fn a_conditional_borrow_under_a_not_takes_no_one_off_the_list() {
    let team = "permission view = grantee:read + @kind(\"auditor\") @rls maps select";
    let src = lent_conditionally(team, "permission view = grantee:read and not in_team @rls maps select");
    let docs = accessor(&src, "docs_accessors");
    assert!(!definers(&src).iter().any(|d| d.name.ends_with("_named")), "no listing reads the team's named readers");
    assert!(docs.contains("FROM doc_acl WHERE doc_id = p_id"), "{docs}");
    assert!(!docs.contains("teams"), "{docs}");
    let plain = accessor(&lent_conditionally(TEAM_VIEW, "permission view = grantee:read and not in_team @rls maps select"), "docs_accessors");
    assert!(plain.contains("NOT IN (SELECT b.principal_kind, b.principal_id FROM (SELECT a.source"), "{plain}");
    assert!(plain.contains("auth.teams_view_accessors(t.team_id)"), "{plain}");
    let named = "b(source, principal_kind, principal_id, access) WHERE b.principal_kind IS NOT NULL AND b.principal_id IS NOT NULL)";
    assert!(plain.contains(named), "a barred row that names nobody takes nobody off the list:\n{plain}");
}

#[test]
fn a_borrow_under_two_nots_lists_again() {
    let team = "permission view = grantee:read + @kind(\"auditor\") @rls maps select";
    let twice = "permission view = grantee:read and @row(shared, \"yes\") and not (grantee:write and @row(hidden, \"yes\") and not in_team) @rls maps select";
    let docs = accessor(&lent_conditionally(team, twice), "docs_accessors_conditional");
    assert!(docs.contains("JOIN LATERAL auth.teams_view_accessors_named(t.team_id) a ON true"), "{docs}");
    let rows = unnamed_rows(&docs);
    assert_eq!(rows.len(), 1, "{docs}");
    assert!(
        rows[0].ends_with("FROM teams WHERE id IN (SELECT team_id FROM docs WHERE id = p_id AND shared = 'yes')"),
        "a condition under the one `not` narrows who is barred, not who the borrow admits:\n{docs}"
    );
}

fn chained(link: &str, doc_view: &str) -> String {
    format!(
        "topology {{ level tenant }}
vocabulary v {{ permission team:read }}
subject member {{ anchor tenant reach self identifies member_id roles configurable v binds owner }}
object league {{
  table  leagues
  scoped tenant
  relation grantee: member via grant league_acl(league_id, principal_kind, principal_id, access)
  permission view = grantee:read + @kind(\"auditor\") @rls maps select
}}
object team {{
  table  teams
  scoped tenant
  relation in_league: league via object league->view on league_id
  relation grantee: member via grant team_acl(team_id, principal_kind, principal_id, access)
  permission view = (in_league and @row(public, \"yes\")) + grantee:read @rls maps select
}}
object doc {{
  table  docs
  scoped tenant
  relation in_team: team via object team->view on team_id
  relation grantee: member via grant doc_acl(doc_id, principal_kind, principal_id, access)
{link}  permission view = {doc_view} @rls maps select
}}
"
    )
}

#[test]
fn a_row_comes_through_a_borrow_of_a_borrow() {
    let src = chained("", "in_team + grantee:read");
    let docs = accessor(&src, "docs_accessors_conditional");
    let rows = unnamed_rows(&docs);
    assert_eq!(rows.len(), 1, "{docs}");
    assert!(
        rows[0].ends_with("FROM leagues WHERE id IN (SELECT league_id FROM teams WHERE id IN (SELECT team_id FROM docs WHERE id = p_id) AND public = 'yes')"),
        "{docs}"
    );
    assert!(docs.contains("auth.teams_view_accessors_named(t.team_id)"), "{docs}");
    assert!(accessor(&src, "teams_view_accessors_named").contains("auth.leagues_view_accessors_named(t.league_id)"));
}

#[test]
fn a_borrowed_row_is_listed_for_the_parents_a_composition_reads_through() {
    let link = "  relation parent: member via composition doc_links(child_id, parent_id) where kind = \"part\"\n";
    let docs = accessor(&chained(link, "in_team + grantee:read + parent"), "docs_accessors_conditional");
    let of_docs = |docs: &str| {
        format!("FROM leagues WHERE id IN (SELECT league_id FROM teams WHERE id IN (SELECT team_id FROM docs WHERE id {docs}) AND public = 'yes')")
    };
    let rows = unnamed_rows(&docs);
    assert_eq!(rows.len(), 2, "{docs}");
    assert!(rows[0].ends_with(&of_docs("= p_id")), "{docs}");
    assert!(rows[1].ends_with(&of_docs("IN (SELECT parent_id FROM doc_links WHERE child_id = p_id AND kind = 'part')")), "{docs}");
}

#[test]
fn what_a_borrow_still_cannot_list_is_refused() {
    let refusal = |src: &str| validate(&demesne_syntax::parse(src).expect("the spec parses")).expect_err("no listing to borrow").to_string();
    let team = "permission view = grantee:read + @kind(\"auditor\") @rls maps select";
    let src = lent_conditionally(team, DOC_IN_TEAM);
    let edits = swap(
        &src,
        &[
            ("  admit select = @kind(\"service\")", "  permission edit = grantee:write @rls maps update\n  admit select = @kind(\"service\")"),
            ("team->view on team_id", "team->edit on team_id"),
        ],
    );
    assert!(refusal(&edits).contains("only a read borrow is reversible (\"edit\" is not \"team\"'s select verb)"), "{}", refusal(&edits));
    let admission = swap(&src, &[("team->view on team_id", "team admits select on team_id")]);
    assert!(refusal(&admission).contains("which name no readers to list"), "{}", refusal(&admission));
    let ungranted = swap(
        &src,
        &[("  relation grantee: member via grant team_acl(team_id, principal_kind, principal_id, access)\n", ""), ("grantee:read + @kind", "@kind")],
    );
    assert!(refusal(&ungranted).contains("borrowed object \"team\" has no accessor enumerator"), "{}", refusal(&ungranted));
    let unlistable = swap(
        &src,
        &[
            (
                "  relation grantee: member via grant team_acl",
                "  relation beneath: member via closure paths(top_id, low_id) on id from claim team_id missing deny\n  relation grantee: member via grant team_acl",
            ),
            ("grantee:read + @kind", "beneath + grantee:read + @kind"),
        ],
    );
    assert!(refusal(&unlistable).contains("relation \"beneath\" (demesne.ViaClosure) has no accessor branch"), "{}", refusal(&unlistable));
}

#[test]
fn a_materialized_group_lists_its_resources_only_when_an_owner_names_the_caller() {
    let src = "topology { level tenant level project parent tenant }
vocabulary cust { permission self:read }
subject customer { anchor project reach self identifies customer_id roles configurable cust binds owner }
object doc {
  table  docs
  scoped tenant > project
  relation grantee: customer via grant dacl(resource_id, principal_kind, principal_id, access)
  relation team:    customer via group tc(grp, mem) edge te(mem, grp) on team_id materialized
  permission view = grantee:read + team @rls maps select
}
";
    let names = |src: &str| definers(src).into_iter().map(|d| d.name).filter(|n| n.starts_with("docs_team_flat")).collect::<Vec<_>>();
    assert_eq!(names(src), ["docs_team_flat_member"], "the select has another term, so its resources are not the adopter's to list");
    let alone = swap(src, &[("grantee:read + team @rls", "team @rls")]);
    assert_eq!(names(&alone), ["docs_team_flat_member", "docs_team_flat_resources"]);
    let unowned = swap(src, &[(" binds owner", ""), ("grantee:read + team @rls", "grantee:read @rls")]);
    assert_eq!(names(&unowned), Vec::<String>::new(), "no permission names the group, so nothing of it is emitted");
}

#[test]
fn a_session_on_a_role_relation_lists_that_roles_holders() {
    let role_rows = |view: &str| {
        let text = accessor(&swap(&holds_fixture(), &[(DOC_VIEW, view)]), "docs_accessors");
        let start = text.find("SELECT 'role'::text").unwrap_or_else(|| panic!("no role readers:\n{text}"));
        text[start..].to_string()
    };
    let session = role_rows("permission view = owner + @session(editor) + grantee:read @rls maps select");
    assert!(session.contains("rr.key IN ('viewer')"), "{session}");
    assert_eq!(session, role_rows("permission view = owner + editor + grantee:read @rls maps select"));
}

#[test]
fn no_listing_of_who_reaches_a_row_is_publics_to_run() {
    let mut listings = 0;
    for name in ["accessors-holds", "accessors-session", "accessors-kind", "accessors-role", "accessors-tree-holds"] {
        let src = std::fs::read_to_string(format!("{}/../../testdata/gaps/{name}.demesne", env!("CARGO_MANIFEST_DIR"))).expect("the fixture reads");
        for listing in definers(&src).iter().filter(|d| d.returns.starts_with("TABLE(source text, principal_kind text")) {
            let sql = listing.create_sql();
            let revoked = format!("REVOKE EXECUTE ON FUNCTION {}.{}(text) FROM PUBLIC, authenticated;", listing.schema(), listing.name);
            assert!(sql.ends_with(&revoked), "{name}: {} names the principals of any row it is asked about, so only a granted role runs it", listing.name);
            listings += 1;
        }
    }
    assert!(listings >= 5, "{listings} listings checked");
}

/// Whoever the first term names reads the row only where the union beside it names them too.
#[test]
fn a_union_that_names_people_narrows_the_readers_listed_beside_it() {
    let src = |view: &str| {
        format!(
            "topology {{ level estate }}\nsubject member {{ anchor estate; reach self; identifies sub; roles none }}\nobject doc {{\n  table docs\n  scoped estate\n  relation grantee: member via grant doc_acl(doc_id, principal_kind, principal_id, access)\n  relation keeper: member via keeper_id\n  relation lender: member via lender_id\n  permission view = {view} @rls maps select\n}}\n"
        )
    };
    for view in ["@scoped and grantee:read and (keeper + lender)", "@scoped and (keeper + lender) and grantee:read"] {
        let listed = accessor(&src(view), "docs_accessors");
        for says in ["(a.principal_kind, a.principal_id) IN (", "doc_acl", "keeper_id", "lender_id"] {
            assert!(listed.contains(says), "{view}: {says}: {listed}");
        }
    }
}

const BOTH_SIDES: &str = r#"topology { level estate }
subject member { anchor estate; reach self; identifies sub; roles none }
object note {
  table notes
  scoped estate
  relation writer: member via writer_id
  relation reader: member via grant note_acl(note_id, principal_kind, principal_id, access)
  relation checker: member via checker_id
  permission view = @within(estate) and (writer + reader:read + @claim("reads_all", "true")) and (SIDE + checker) @rls maps select
}
"#;

#[test]
fn a_way_in_that_no_name_and_no_claim_stands_for_is_said() {
    let listing = |side: &str| accessor(&swap(BOTH_SIDES, &[("SIDE", side)]), "notes_accessors_conditional");
    let hidden = listing(r#"(@scoped and not (@claim("away", "true") + @claim("barred", "true")))"#);
    assert_eq!(hidden.matches("SELECT 'unsaid'::text, NULL::text, NULL::text, 'read'::text, '{}'::text[], '{}'::text[]").count(), 1, "{hidden}");
    for whole in [r#"@claim("checks_all", "true")"#, r#"(@within(estate) and @row(kind, "open"))"#] {
        let text = listing(whole);
        assert!(!text.contains("'unsaid'"), "{whole} is said by the row of its claim:\n{text}");
    }
}

#[test]
fn a_side_open_by_the_row_lends_the_other_sides_names_and_one_open_by_a_claim_lends_none() {
    let listing = |side: &str| accessor(&swap(BOTH_SIDES, &[("SIDE", side)]), "notes_accessors_conditional");
    let lent = "OR EXISTS (SELECT 1 FROM notes WHERE id = p_id AND (";
    assert_eq!(listing(r#"(@within(estate) and @row(kind, "open"))"#).matches(lent).count(), 1);
    assert_eq!(listing(r#"@claim("checks_all", "true")"#).matches(lent).count(), 0);
    assert_eq!(listing(r#"(mode openness = "all" and @claim("checks_all", "true"))"#).matches(lent).count(), 0);
}

#[test]
fn a_name_is_vouched_for_only_where_nothing_else_can_keep_them_out() {
    let vouched = "b.access, NULL::text[] AS via_claim_keys";
    let asked = "b.access, '{}'::text[] AS via_claim_keys";
    let view = |tree: &str, more: &str| {
        let src = format!(
            "topology {{ level estate }}\nsubject member {{ anchor estate; reach self; identifies sub; roles none }}\nobject note {{\n  table notes\n  scoped estate\n  relation writer: member via writer_id\n  relation reader: member via grant note_acl(note_id, principal_kind, principal_id, access)\n  permission view = {tree} @rls maps select\n{more}}}\n"
        );
        accessor(&src, "notes_accessors_conditional")
    };
    let all = r#"@claim("reads_all", "true")"#;
    for (tree, more, sure) in [
        (format!("writer + reader:read + {all}"), "", true),
        (format!("@within(estate) and (writer + reader:read) + {all}"), "", true),
        (format!(r#"(writer + reader:read) and not @row(kind, "draft") + {all}"#), "", true),
        (format!(r#"(writer + reader:read) and @claim("here", "true") + {all}"#), "", false),
        (format!(r#"(writer + reader:read) and not @claim("away", "true") + {all}"#), "", false),
        (format!("(writer + reader:read + {all}) and @within(estate)"), "", false),
        (format!("writer + reader:read + {all}"), "  require view = @within(estate) and not @claim(\"away\", \"true\")\n", false),
    ] {
        let text = view(&tree, more);
        assert_eq!((text.contains(vouched), text.contains(asked)), (sure, !sure), "{tree} {more}\n{text}");
    }
}
