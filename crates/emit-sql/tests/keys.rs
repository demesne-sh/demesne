fn warned(table: &str, shared: bool) -> Vec<String> {
    let (relation, view) = if shared {
        ("\n  relation shared: member via grant slot_grants(slot_id, principal_kind, principal_id, access)", "owner + shared")
    } else {
        ("", "owner")
    };
    let src = format!(
        "topology {{ level estate }}\nsubject member {{ anchor estate; reach self; identifies sub; roles none }}\nobject slot {{\n  table {table}\n  scoped estate\n  relation owner: member via owner_id{relation}\n  permission view = {view} @rls maps select\n  permission edit = owner @rls maps update\n  require written update = @kept(pool)\n}}\n"
    );
    let s = demesne_syntax::parse(&src).expect("parses");
    demesne_emit_sql::validate(&s).unwrap_or_else(|e| panic!("{e}\n{src}"));
    let found = demesne_emit_sql::validate_warnings(&s).into_iter().map(|w| w.to_string());
    found.filter(|w| w.contains("a key of several columns")).collect()
}

#[test]
fn a_key_of_several_columns_is_named_where_the_sql_takes_a_column_id_in_its_place() {
    for (table, shared, named) in [
        ("slots pk (rack_id, seq)", true, true),
        ("slots pk (id, seq)", true, true),
        ("slots pk (rack_id, seq)", false, false),
        ("slots pk slot_id", true, false),
        ("slots", true, false),
    ] {
        let warnings = warned(table, shared);
        assert_eq!(warnings.len(), usize::from(named), "{table}, shared {shared}: {warnings:?}");
        for part in ["\"slot\"", ", seq)", "column \"id\" alone", "table \"slots\""] {
            assert!(warnings.iter().all(|w| w.contains(part)), "{part}: {warnings:?}");
        }
    }
}
