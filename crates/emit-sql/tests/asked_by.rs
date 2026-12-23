use demesne_emit_sql::{GenFn, Sql};

fn spec(on: &str) -> String {
    format!(
        "topology {{ level estate }}\nsubject member {{ anchor estate; reach self; identifies sub; roles none }}\nobject doc {{\n  table docs\n  scoped estate\n  relation grantee: member via grant doc_acl(doc_id, principal_kind, principal_id, access)\n  relation part: member via composition doc_parts(part_id, whole_id){on}\n  permission view = grantee:read + part @rls maps select\n  permission edit = grantee:read + part @rls maps update\n  permission may_note = grantee:read + part @rls predicate\n}}\nobject remark {{\n  table remarks\n  scoped estate\n  relation doc: member via object doc->view on doc_id\n  relation noted: member via object doc->may_note on doc_id\n  permission view = doc + noted @rls maps select\n}}\n"
    )
}

fn compiled(src: &str) -> Result<(Vec<(String, String)>, Vec<GenFn>), String> {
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
