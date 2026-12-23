use demesne_emit_sql::{GenFn, Sql};

fn spec(on: &str) -> String {
    format!(
        "topology {{ level estate }}\nsubject member {{ anchor estate; reach self; identifies sub; roles none }}\nobject doc {{\n  table docs\n  scoped estate\n  relation grantee: member via grant doc_acl(doc_id, principal_kind, principal_id, access)\n  relation part: member via composition doc_parts(part_id, whole_id){on}\n  permission view = grantee:read + part @rls maps select\n  permission edit = grantee:read + part @rls maps update\n  permission may_note = grantee:read + part @rls predicate\n}}\nobject remark {{\n  table remarks\n  scoped estate\n  relation doc: member via object doc->view on doc_id\n  relation noted: member via object doc->may_note on doc_id\n  permission view = doc + noted @rls maps select\n}}\n"
    )
}

type Compiled = (Vec<(String, String)>, Vec<GenFn>);

fn compiled(src: &str) -> Result<Compiled, String> {
    let s = demesne_syntax::parse(src).map_err(|e| e.to_string())?;
    demesne_emit_sql::validate(&s).map_err(|e| e.to_string())?;
    let sql = Sql::new(&s);
    let policies = sql.emit_rls().map_err(|e| e.to_string())?.policies.into_iter().map(|p| (p.name, p.using)).collect();
    Ok((policies, sql.emit_definers().map_err(|e| e.to_string())?))
}

#[test]
fn a_chain_is_asked_by_the_column_and_by_the_key_where_it_is_null() {
    let (keyed, defs) = compiled(&spec(" on root_id or id")).unwrap_or_else(|e| panic!("{e}"));
    let (plain, defs_plain) = compiled(&spec("")).unwrap_or_else(|e| panic!("{e}"));
    for ((name, using), (_, without)) in keyed.iter().zip(&plain).filter(|((name, _), _)| name.starts_with("docs_")) {
        assert!(using.contains("doc_composition_part(COALESCE(docs.root_id, docs.id), "), "{name}: {using}");
        assert!(without.contains("doc_composition_part(docs.id, "), "{name}: {without}");
        assert_eq!(&using.replace("COALESCE(docs.root_id, docs.id)", "docs.id"), without, "{name}: only what the call passes changes");
    }
    let chain = |defs: &[GenFn]| -> Vec<String> { defs.iter().filter(|d| d.name.starts_with("doc_composition_")).map(|d| d.body.clone()).collect() };
    assert_eq!(chain(&defs), chain(&defs_plain), "the chain's own function doesn't change");
}

#[test]
fn a_listing_names_through_the_routes_the_row_is_asked_by() {
    let listing = |on: &str| -> String {
        let (_, defs) = compiled(&spec(on)).unwrap_or_else(|e| panic!("{e}"));
        defs.into_iter().filter(|d| d.name.contains("accessors")).map(|d| d.body).filter(|body| body.contains("doc_parts")).collect()
    };
    assert!(
        listing(" on root_id or id").contains("e.part_id = (SELECT COALESCE(docs.root_id, docs.id) FROM docs WHERE docs.id = p_id)"),
        "{}",
        listing(" on root_id or id")
    );
    assert!(listing("").contains("e.part_id = p_id"), "{}", listing(""));
}

#[test]
fn only_another_column_and_the_objects_own_key_can_be_written() {
    for on in [" on root_id or root_id", " on id or id", " on root_id or whole_id"] {
        let err = compiled(&spec(on)).map(|_| ()).expect_err(on);
        assert!(err.contains("only another column and the object's own key can be written there: `on <column> or id`"), "{on}: {err}");
    }
    let err = compiled(&spec(" on root_id")).map(|_| ()).expect_err("no key");
    assert!(err.contains("or"), "{err}");
}

#[test]
fn a_borrow_of_the_row_probes_and_lists_by_the_same_key() {
    let all = |on: &str| -> String { compiled(&spec(on)).unwrap_or_else(|e| panic!("{e}")).1.into_iter().map(|d| d.body).collect::<Vec<_>>().join("\n") };
    let (keyed, plain) = (all(" on root_id or id"), all(""));
    assert!(plain.contains("hop.part_id = docs.id") && !keyed.contains("hop.part_id = docs.id"), "{plain}\n----\n{keyed}");
    assert!(keyed.contains("hop.part_id = COALESCE(docs.root_id, docs.id)"), "{keyed}");
    assert!(!keyed.contains("part_id = p_id") && !keyed.contains("doc_composition_part(docs.id"), "{keyed}");
}

fn shared_by(on: &str) -> String {
    format!(
        "topology {{ level estate }}\nsubject member {{ anchor estate; reach self; identifies sub; roles none }}\nobject doc {{\n  table docs\n  scoped estate\n  relation shared: member via edge doc_shares(member_id, doc_id) key rule{on}\n  permission view = some r in rules_live (shared) @rls maps select\n}}\n"
    )
}

#[test]
fn a_keyed_edge_is_asked_by_the_column_and_by_the_key_where_it_is_null() {
    let using = |on: &str| compiled(&shared_by(on)).unwrap_or_else(|e| panic!("{e}")).0.into_iter().map(|(_, using)| using).collect::<String>();
    let (keyed, by_column, plain) = (using(" on root_id or id"), using(" on root_id"), using(""));
    assert!(keyed.contains("COALESCE(docs.root_id, docs.id), "), "{keyed}");
    assert_eq!(keyed.replace("COALESCE(docs.root_id, docs.id)", "docs.id"), plain, "only what the call passes changes");
    assert!(!by_column.contains("COALESCE(docs.root_id"), "a column alone names nobody where it is null: {by_column}");
    for on in [" on root_id or root_id", " on id or id"] {
        let err = compiled(&shared_by(on)).map(|_| ()).expect_err(on);
        assert!(err.contains("only another column and the object's own key can be written there"), "{on}: {err}");
    }
}

const SLOT: &str = "@slot(kind, \"grant\") and grantee";

fn granted(on: &str) -> String {
    let rule = |access: &str| {
        let slots = |quantifier: &str, role: &str| format!("{quantifier} s in rule_slots(rule) where role = \"{role}\" ({SLOT}{access}{on})");
        format!("some r in rules_live (shared and {} and {})", slots("every", "require"), slots("none", "except"))
    };
    format!(
        "topology {{ level estate }}\nsubject member {{ anchor estate; reach self; identifies sub; roles none }}\nobject doc {{\n  table docs\n  scoped estate\n  relation grantee: member via grant doc_acl(doc_id, principal_kind, principal_id, access)\n  relation shared: member via edge doc_shares(member_id, doc_id) key rule\n  permission view = grantee:read + {} @rls maps select\n  permission edit = grantee:write + {} @rls maps update blind\n  permission delete = grantee:delete + {} @rls maps delete blind\n  require view = @within(estate) and {}\n  require edit = @within(estate) and {}\n  require delete = @within(estate) and {}\n}}\n",
        rule(":read"),
        rule(":write"),
        rule(":delete"),
        rule(""),
        rule(""),
        rule("")
    )
}

#[test]
fn a_grant_in_a_rules_brackets_is_asked_by_the_record_and_the_bare_one_by_the_row() {
    let (keyed, _) = compiled(&granted(" on root_id or id")).unwrap_or_else(|e| panic!("{e}"));
    let (plain, _) = compiled(&granted("")).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(keyed.len(), 6, "{keyed:?}");
    for ((name, using), (_, without)) in keyed.iter().zip(&plain) {
        let access = [("select", "read"), ("update", "write"), ("delete", "delete")].into_iter().find(|(op, _)| name.contains(op)).expect("an operation").1;
        let (by_record, by_row) = (format!("COALESCE(docs.root_id, docs.id), '{access}')"), format!("docs.id, '{access}')"));
        assert_eq!(using.matches(&by_record).count(), 1, "{name}: one pass asks for the rule and its exception: {using}");
        let bare = usize::from(!name.contains("require"));
        assert_eq!(using.replace(&by_record, "").matches(&by_row).count(), bare, "{name}: the bare term stays by the row: {using}");
        assert_eq!(&using.replace("COALESCE(docs.root_id, docs.id)", "docs.id"), without, "{name}: only what the call passes changes");
    }
}

#[test]
fn a_grant_to_a_role_is_asked_by_the_record_too() {
    let src = granted(" on root_id or id").replace("principal_id, access)\n", "principal_id, access) role \"team\" held teams\n");
    let (keyed, _) = compiled(&src).unwrap_or_else(|e| panic!("{e}"));
    let view = &keyed.iter().find(|(name, _)| name == "docs_select").expect("the select policy").1;
    assert_eq!(view.matches("COALESCE(docs.root_id, docs.id), 'read')").count(), 2, "the caller's and the role's, in the one pass: {view}");
}

#[test]
fn a_listing_names_the_grants_a_rules_brackets_ask() {
    let listing = |on: &str| -> String {
        let src: Vec<String> = granted("")
            .lines()
            .filter(|l| !["require ", "permission edit", "permission delete"].iter().any(|left_out| l.contains(left_out)))
            .map(|l| {
                if l.contains("permission view") {
                    format!("  permission view = grantee:read + some r in rules_live (grantee:read{on}) @rls maps select")
                } else {
                    l.to_string()
                }
            })
            .collect();
        let (_, defs) = compiled(&src.join("\n")).unwrap_or_else(|e| panic!("{e}"));
        defs.into_iter().filter(|d| d.name.contains("accessors")).map(|d| d.body).collect()
    };
    let (keyed, plain) = (listing(" on root_id or id"), listing(""));
    let by_record = "doc_id = (SELECT COALESCE(docs.root_id, docs.id) FROM docs WHERE docs.id = p_id)";
    assert!(keyed.contains(by_record), "{keyed}");
    assert!(plain.contains("FROM doc_acl WHERE doc_id = p_id") && !plain.contains(by_record), "{plain}");
}

#[test]
fn a_grant_is_asked_by_another_key_in_a_rules_brackets_alone() {
    let swapped = |from: &str, to: &str| {
        let src = granted("");
        assert!(src.contains(from), "{from}");
        compiled(&src.replacen(from, to, 1)).map(|_| ()).expect_err(to)
    };
    let err = swapped("view = grantee:read +", "view = grantee:read on root_id or id +");
    assert!(err.contains("outside the brackets of a `some`"), "{err}");
    let err = swapped("(shared and", "(shared on root_id or id and");
    assert!(err.contains("\"shared\" is not a `via grant`"), "{err}");
    let err = compiled(&granted(" on root_id or root_id")).map(|_| ()).expect_err("another key");
    assert!(err.contains("only another column and the object's own key can be written there"), "{err}");
}

#[test]
fn any_column_of_the_object_can_name_the_row_that_is_asked() {
    let written = |src: &str| {
        let (policies, defs) = compiled(src).unwrap_or_else(|e| panic!("{e}"));
        let policies = policies.into_iter().map(|(name, using)| format!("{name}: {using}"));
        policies.chain(defs.into_iter().map(|d| format!("{}: {}", d.name, d.body))).collect::<Vec<_>>().join("\n")
    };
    for src in [spec(" on root_id or id"), shared_by(" on root_id or id"), granted(" on root_id or id")] {
        let (by_root, by_another) = (written(&src), written(&src.replace("root_id", "copy_of_id")));
        assert!(by_another.contains("COALESCE(docs.copy_of_id, docs.id)") && !by_another.contains("root_id"), "{by_another}");
        assert_eq!(by_another, by_root.replace("root_id", "copy_of_id"), "nothing but the column's name differs");
    }
}
