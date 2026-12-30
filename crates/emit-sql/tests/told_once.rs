mod hoisted;

use demesne_emit_sql::{GenFn, Sql};

const READ: &str = "SELECT demesne_j.* INTO demesne_c FROM (SELECT current_setting('request.jwt.claims', true)::json AS v OFFSET 0) demesne_v, json_to_record(CASE json_typeof(demesne_v.v) WHEN 'object' THEN demesne_v.v END) AS demesne_j(";

fn spec(view: &str) -> String {
    format!(
        "definers schema \"auth\"\ntopology {{ level estate }}\nsubject member {{ anchor estate; reach self; identifies sub; roles none }}\nobject doc {{\n  table docs\n  scoped estate\n  relation owner: member via owner_id\n  relation parent: member via composition doc_edges(child_id, parent_id)\n  permission view = {view} @rls maps select\n}}\n"
    )
}

fn chain(src: &str) -> GenFn {
    let s = demesne_syntax::parse(src).unwrap_or_else(|e| panic!("{e}\n{src}"));
    demesne_emit_sql::validate(&s).unwrap_or_else(|e| panic!("{e}\n{src}"));
    let defs = Sql::new(&s).emit_definers().expect("the definers compile");
    let of_a_statement = |f: &GenFn| f.name == "doc_composition_parent" && f.params.iter().any(|p| p.name == "p_statement");
    defs.into_iter().find(of_a_statement).expect("the chain's function")
}

#[test]
fn a_chain_reads_the_claims_once_and_only_where_it_has_to_judge() {
    let body = chain(&spec("owner + @claim(\"all_docs\", \"yes\") + parent")).body;
    let told = format!(
        "      ELSE\n        IF NOT demesne_told THEN\n          {READ}\"all_docs\" text, \"estate_id\" text, \"sub\" text);\n          demesne_told := true;\n        END IF;\n        demesne_ok := EXISTS (SELECT 1 FROM docs WHERE "
    );
    assert_eq!(body.matches(&told).count(), 1, "the claims are read where no answer is remembered, right before the judgment:\n{body}");
    assert_eq!(body.matches(" INTO demesne_c ").count(), 1, "{body}");
    assert!(body.contains("  demesne_c record;\n  demesne_told boolean := false;\n  demesne_route record;\nBEGIN\n"), "{body}");
    for claim in ["estate_id = demesne_c.\"estate_id\"", "owner_id = demesne_c.\"sub\"", "demesne_c.\"all_docs\" = 'yes'"] {
        assert!(body.contains(claim), "{claim} is taken from what was read:\n{body}");
    }
    assert!(!body.contains("::json ->> "), "no claim is read again:\n{body}");
}

#[test]
fn the_claims_are_read_by_the_cast_the_spec_names() {
    let body = chain(&spec("owner + parent").replace("subject member", "claims via \"app.claims\" jsonb\nsubject member")).body;
    let read = "FROM (SELECT current_setting('app.claims', true)::jsonb AS v OFFSET 0) demesne_v, jsonb_to_record(CASE jsonb_typeof(demesne_v.v) WHEN 'object' THEN demesne_v.v END) AS demesne_j(\"estate_id\" text, \"sub\" text);";
    assert!(body.contains(read), "{body}");
}

#[test]
fn a_claim_whose_name_postgres_would_cut_is_read_as_before() {
    let long = "k".repeat(64);
    let body = chain(&spec(&format!("owner + @claim(\"{long}\", \"yes\") + parent"))).body;
    assert!(body.contains(&format!("(SELECT current_setting('request.jwt.claims', true)::json ->> '{long}') = 'yes'")), "{body}");
    assert!(body.contains("owner_id = demesne_c.\"sub\"") && !body.contains(&format!("\"{long}\"")), "{body}");
}

#[test]
fn a_chain_that_follows_a_path_reads_its_claims_where_it_names_them() {
    let hops = "(every h in trail_hops(trail) ((@slot(kind, \"claim\") and @slot(rule held rules_held)) + (@slot(kind, \"live\") and @holds_at(doc_id, rule for select))))";
    let src = spec("owner + some r in rules_live prefix \"read.\" held rules_held (every s in setting rule_slots where role = \"require\" nonempty ((@slot(kind, \"owner\") and owner) + (@slot(kind, \"tree\") and parent)))")
        .replace("  scoped estate\n", "  scoped estate\n  nested 0\n")
        .replace("doc_edges(child_id, parent_id)", &format!("doc_edges(child_id, parent_id) path trail along {hops}"));
    let body = chain(&src).body;
    assert!(body.contains("demesne_path") && body.contains("::json ->> 'sub')") && !body.contains("demesne_told"), "{body}");
}

#[test]
fn the_rule_a_chain_judges_by_is_the_one_the_spec_says() {
    let said = hoisted::plain(&chain(&spec("owner + @claim(\"all_docs\", \"yes\") + parent")).body);
    for (column, key) in [("estate_id = ", "estate_id"), ("owner_id = ", "sub"), ("", "all_docs")] {
        let read = format!("{column}(SELECT current_setting('request.jwt.claims', true)::json ->> '{key}')");
        assert_eq!(said.matches(&read).count(), 1, "{read} is read where it is named:\n{said}");
    }
    assert!(!said.contains("demesne_c") && !said.contains("demesne_told"), "{said}");
}
