use demesne_model::{Nullability, Schema, table_coverage, validate_against};
use std::collections::BTreeSet;

const SPECS: [&str; 5] = [
    "examples/example.demesne",
    "examples/require.demesne",
    "examples/planes.demesne",
    "testdata/corpus/fixtures/00210470d043a9fd.demesne",
    "testdata/corpus/fixtures/1ff083d6edb9f814.demesne",
];

fn spec(path: &str) -> demesne_syntax::Spec {
    let src = std::fs::read_to_string(format!("{}/../../{path}", env!("CARGO_MANIFEST_DIR"))).expect("the spec reads");
    demesne_syntax::parse(&src).expect("the spec parses")
}

fn refusals(s: &demesne_syntax::Spec, sc: &Schema) -> Vec<String> {
    validate_against(s, sc).err().map(|e| e.findings().iter().map(ToString::to_string).collect()).unwrap_or_default()
}

fn tables_without_columns(tables: &BTreeSet<String>) -> Schema {
    let mut sc = Schema::new();
    for t in tables {
        sc.add_column(t, "placeholder", "text", Nullability::Nullable);
    }
    sc
}

fn required_tables(s: &demesne_syntax::Spec) -> BTreeSet<String> {
    let mut tables = BTreeSet::new();
    loop {
        let missing: BTreeSet<String> = refusals(s, &tables_without_columns(&tables))
            .iter()
            .filter(|m| m.ends_with("not found in the database"))
            .filter_map(|m| m.split_once("table \"").and_then(|(_, rest)| rest.split_once('"')).map(|(t, _)| t.to_string()))
            .collect();
        if missing.is_subset(&tables) {
            return tables;
        }
        tables.extend(missing);
    }
}

#[test]
fn an_empty_database_lacks_every_table_the_spec_names() {
    for path in SPECS {
        insta::assert_snapshot!(format!("tables__{}", path.rsplit('/').next().unwrap_or(path)), refusals(&spec(path), &Schema::new()).join("\n"));
    }
}

#[test]
fn tables_without_columns_lack_every_column_the_spec_binds() {
    for path in SPECS {
        let s = spec(path);
        let sc = tables_without_columns(&required_tables(&s));
        insta::assert_snapshot!(format!("columns__{}", path.rsplit('/').next().unwrap_or(path)), refusals(&s, &sc).join("\n"));
    }
}

#[test]
fn coverage_sorts_the_databases_tables_by_what_the_spec_does_with_them() {
    for fixture in ["00210470d043a9fd", "31d37e1a0a70ec66"] {
        let s = spec(&format!("testdata/corpus/fixtures/{fixture}.demesne"));
        let mut db: Vec<String> = required_tables(&s).into_iter().collect();
        db.push("unrelated_log".into());
        insta::assert_debug_snapshot!(format!("coverage__{fixture}"), table_coverage(&s, &db));
    }
}

#[test]
fn an_export_binds_every_column_its_requirements_read() {
    let src = std::fs::read_to_string(format!("{}/../../examples/require.demesne", env!("CARGO_MANIFEST_DIR"))).expect("the spec reads");
    let s = demesne_syntax::parse(&src.replace("  require create =", "  export create as may_create(tenant_id text)\n  require create ="))
        .expect("the spec parses");
    let demesne_model::Structure::Errors(findings) = demesne_model::validate_structure(&s) else { panic!("the topology is sound") };
    let messages: Vec<String> = findings.iter().map(|f| f.message().to_string()).collect();
    assert_eq!(messages, ["export \"may_create\" reads row column \"project_ids\", which no parameter binds"]);
}

#[test]
fn a_holds_check_needs_an_array_of_permissions_on_the_roles_table() {
    let spec = |view: &str, perms_type: &str| {
        let src = format!(
            r"topology {{
  level platform virtual
  level tenant   parent platform
}}
vocabulary app {{ permission docs:read }}
rolestore app {{
  assignments role_grants
  subject     grantee_id
  scope       tenant_id
  rolejoin    role_id roles id key
  permissions perms
}}
subject admin {{ anchor tenant; reach descendants; identifies sub; roles configurable app; binds admin }}
object doc {{
  table  docs
  scoped tenant
  relation owner: admin via owner_id
  permission view = {view} @rls maps select
}}
"
        );
        let mut sc = Schema::new();
        for col in ["id", "key"] {
            sc.add_column("roles", col, "text", Nullability::NotNull);
        }
        sc.add_column("roles", "perms", perms_type, Nullability::NotNull);
        refusals(&demesne_syntax::parse(&src).expect("the spec parses"), &sc)
    };
    let not_array = r#"column "perms" has type "text", not an array — @holds compiles to `p_perm = ANY(perms)`"#;
    let found = spec("owner + @holds(docs:read)", "text");
    assert!(found.iter().any(|f| f.contains(not_array)), "{found:#?}");
    let found = spec("owner", "text");
    assert!(!found.iter().any(|f| f.contains("not an array")), "{found:#?}");
    let found = spec("owner + @holds(docs:read)", "text[]");
    assert!(!found.iter().any(|f| f.contains("not an array")), "{found:#?}");
}

#[test]
fn a_column_keeps_the_nullability_it_was_added_with() {
    let mut sc = Schema::new();
    sc.add_column("docs", "owner_id", "uuid", Nullability::Nullable);
    sc.add_column("docs", "id", "uuid", Nullability::NotNull);
    let nullable = |c| sc.column("docs", c).map(|c| c.nullable);
    assert_eq!((nullable("owner_id"), nullable("id")), (Some(true), Some(false)));
}

#[test]
fn a_column_read_inside_a_some_is_bound_as_one_at_the_top_is() {
    let mut sc = Schema::new();
    for col in ["id", "estate_id", "owner_id", "tags", "visibility", "state"] {
        sc.add_column("docs", col, "text", Nullability::Nullable);
    }
    let refused = |view: &str| {
        let src = format!(
            "topology {{ level estate }}\nsubject member {{ anchor estate; reach self; identifies sub; roles none }}\nobject doc {{\n  table docs\n  scoped estate\n  relation owner: member via owner_id\n  permission view = {view} @rls maps select\n}}\n"
        );
        refusals(&demesne_syntax::parse(&src).unwrap_or_else(|e| panic!("the spec parses: {e}\n{src}")), &sc)
    };
    for view in [
        r#"owner + mode visibility = "public""#,
        r#"owner + some r in tags prefix "read." (mode visibility = "public")"#,
        r#"owner + some r in tags (@element prefix "read." and owner and @row(state, "live"))"#,
    ] {
        assert_eq!(refused(view), [] as [String; 0], "{view}");
    }
    for (view, what, col) in [
        (r#"owner + mode visibilty = "public""#, "mode term", "visibilty"),
        (r#"owner + some r in tags prefix "read." (mode visibilty = "public")"#, "mode term", "visibilty"),
        (r#"owner + some r in tags (@element prefix "read." and owner and @row(stat, "live"))"#, "@row term", "stat"),
        (r#"owner + some r in tagz (@element prefix "read." and owner)"#, "some term", "tagz"),
    ] {
        assert_eq!(refused(view), [format!("object doc {what}: table \"docs\" has no column \"{col}\"")], "{view}");
    }
}

#[test]
fn an_exclusion_that_asks_the_wrong_levels_for_the_live_columns_is_named() {
    let warned = |within: &str, estate: Nullability| {
        let s = demesne_syntax::parse(&format!(
            "topology {{ level estate level space parent estate }}\nsubject member {{ anchor estate; reach self; identifies sub; roles none }}\nexclusion barred {{ table bars scoped estate > space covers what what_id principal who who_id access read stops_read person member kind \"member\" named }}\nobject doc {{ table docs scoped estate > space relation owner: member via owner_id excluded by barred covers \"doc\" id{within} permission view = owner @rls maps select require view = not @excluded(barred, read) }}\n"
        ))
        .expect("parses");
        let mut sc = Schema::new();
        sc.add_column("docs", "estate_id", "text", estate);
        sc.add_column("docs", "space_id", "text", Nullability::NotNull);
        demesne_model::exclusion_scope_warnings(&s, &sc)
    };
    let by_row = warned("", Nullability::Nullable);
    assert_eq!(by_row.len(), 1, "{by_row:?}");
    assert!(by_row[0].contains("by docs.estate_id, which may be NULL"), "{by_row:?}");
    assert_eq!(warned("", Nullability::NotNull), [] as [String; 0]);
    assert_eq!(warned(" within claims", Nullability::Nullable), [] as [String; 0]);
    let by_claims = warned(" within claims", Nullability::NotNull);
    assert_eq!(by_claims.len(), 1, "{by_claims:?}");
    assert!(by_claims[0].contains("every row of docs is at a level"), "{by_claims:?}");
}

#[test]
fn the_place_a_held_grant_is_kept_to_is_a_column_of_the_object_it_is_on() {
    let s = demesne_syntax::parse(
        "topology { level estate }\nsubject member { anchor estate; reach self; identifies sub; roles none }\nobject doc { table docs scoped estate relation grantee: member via grant acl(doc_id, kind, who, access) held \"signed_in\" by words within place_id from claim place permission view = grantee:read @rls maps select }\n",
    )
    .expect("the spec parses");
    let mut sc = Schema::new();
    for (table, col) in [("docs", "id"), ("docs", "estate_id"), ("acl", "doc_id"), ("acl", "kind"), ("acl", "who"), ("acl", "access"), ("acl", "place_id")] {
        sc.add_column(table, col, "text", Nullability::Nullable);
    }
    let lacking = refusals(&s, &sc);
    assert_eq!(lacking.len(), 1, "{lacking:?}");
    assert!(lacking[0].contains("docs") && lacking[0].contains("place_id"), "{lacking:?}");
    sc.add_column("docs", "place_id", "text", Nullability::Nullable);
    assert!(refusals(&s, &sc).is_empty(), "{:?}", refusals(&s, &sc));
}

#[test]
fn a_window_ordered_by_a_column_that_may_be_null_is_named() {
    let warned = |taken: &str, made: Nullability| {
        let s = demesne_syntax::parse(&format!(
            "topology {{ level estate }}\nsubject member {{ anchor estate; reach self; identifies sub; roles none }}\nobject doc {{ table docs scoped estate relation owner: member via owner_id relation lent: member via composition doc_routes(below_id, above_id) permission view = owner @rls maps select projection lent_ids(id text) through lent {taken} = @kind(\"member\") }}\n"
        ))
        .expect("the spec parses");
        let mut sc = Schema::new();
        sc.add_column("docs", "id", "text", Nullability::NotNull);
        sc.add_column("docs", "made", "timestamptz", made);
        demesne_model::window_order_warnings(&s, &sc)
    };
    let nullable = warned("window by made timestamptz, id text", Nullability::Nullable);
    assert_eq!(nullable.len(), 1, "{nullable:?}");
    assert!(nullable[0].contains("\"lent_ids\" takes its window by docs.made, which may be NULL"), "{nullable:?}");
    assert_eq!(warned("window by made timestamptz, id text", Nullability::NotNull), [] as [String; 0]);
    assert_eq!(warned("sample 20", Nullability::Nullable), [] as [String; 0]);
}

#[test]
fn a_kept_column_needs_the_key_its_stored_row_is_found_by() {
    let spec = |table: &str, clause: &str| {
        demesne_syntax::parse(&format!(
            "topology {{ level estate }}\nsubject member {{ anchor estate; reach self; identifies sub; roles none }}\nobject tally {{\n  table {table}\n  scoped estate\n  permission view = @scoped @rls maps select\n  permission edit = @scoped @rls maps update\n{clause}}}\n"
        ))
        .expect("the spec parses")
    };
    let mut sc = Schema::new();
    for col in ["estate_id", "sent", "lane"] {
        sc.add_column("tallies", col, "text", Nullability::Nullable);
    }
    let held = "  require written update = @kept(lane)\n";
    let lacking = refusals(&spec("tallies", held), &sc);
    assert_eq!(lacking.len(), 1, "{lacking:?}");
    assert!(lacking[0].contains("`@kept` finds the stored row") && lacking[0].contains("no column \"id\""), "{lacking:?}");
    assert!(refusals(&spec("tallies pk (sent, lane)", held), &sc).is_empty(), "the table's own key is named");
    assert!(refusals(&spec("tallies", ""), &sc).is_empty(), "no column is kept, so no row is looked for");
}
