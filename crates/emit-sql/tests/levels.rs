fn warned(key: &str, second: &str) -> Vec<String> {
    let src = format!(
        "topology {{ level estate level space parent estate }}\nsubject member {{ anchor space; reach self; identifies sub; roles none }}\nobject space {{\n  table spaces{key}\n  level space\n  scoped estate > space\n  relation owner: member via owner_id\n  permission view = owner @rls maps select\n}}\nobject cap {{\n{second}\n  projection cap_of(amount bigint) = @within(estate) and @within(space)\n}}\n"
    );
    let s = demesne_syntax::parse(&src).unwrap_or_else(|e| panic!("{e}\n{src}"));
    demesne_emit_sql::validate(&s).unwrap_or_else(|e| panic!("{e}\n{src}"));
    let found = demesne_emit_sql::validate_warnings(&s).into_iter().map(|w| w.to_string());
    found.filter(|w| w.contains("the level's own")).collect()
}

#[test]
fn an_object_on_a_levels_own_table_that_does_not_say_so_is_named() {
    for (key, second, named) in [
        ("", "  table spaces\n  scoped estate > space", true),
        ("", "  table spaces\n  level space\n  scoped estate > space", false),
        (" pk space_id", "  table spaces pk space_id\n  scoped estate > space", false),
        ("", "  table space_caps\n  scoped estate > space", false),
    ] {
        let warnings = warned(key, second);
        assert_eq!(warnings.len(), usize::from(named), "{key}{second}: {warnings:?}");
        for part in ["object \"cap\"", "table \"spaces\"", "column \"space_id\"", "object \"space\"", "write `level space` here"] {
            assert!(warnings.iter().all(|w| w.contains(part)), "{part}: {warnings:?}");
        }
    }
}

#[test]
fn a_level_told_apart_by_the_column_of_the_level_above_it_is_refused() {
    for (key, refused) in [(" pk estate_id", true), ("", false), (" pk space_id", false), (" pk number", false)] {
        let src = format!(
            "topology {{ level estate level space parent estate }}\nsubject member {{ anchor space; reach self; identifies sub; roles none }}\nobject space {{\n  table spaces{key}\n  level space\n  scoped estate > space\n  relation owner: member via owner_id\n  permission view = owner @rls maps select\n}}\n"
        );
        let said = demesne_syntax::parse(&src).map_err(|e| e.to_string()).and_then(|s| demesne_emit_sql::validate(&s).map_err(|e| e.to_string()));
        assert_eq!(said.is_err(), refused, "{key}: {said:?}");
        for part in ["object \"space\"", "pk \"estate_id\"", "the column of level \"estate\""] {
            assert!(said.as_ref().err().is_none_or(|e| e.contains(part)), "{part}: {said:?}");
        }
    }
}
