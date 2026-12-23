use demesne_emit_sql::{GenFn, Sql};

const HOPS: &str = "(every h in trail_hops(trail) (@slot(kind, \"live\") and @holds_at(doc_id, rule slot field for select)))";
const GONE: &str = "(@slot(kind, \"lend\") and @slot(role, \"except\") and @gone(named))";
const RULE: &str = "every s in rule_slots(rule) where role = \"require\" nonempty and none where role = \"except\" (";

fn spec(view: &str, declared: &str) -> String {
    format!(
        "topology {{ level estate }}\nsubject member {{ anchor estate; reach self; identifies sub; roles none }}\nobject doc {{\n  table docs\n  scoped estate\n  nested 0\n  relation shared: member via edge doc_shares(member_id, doc_id) key rule\n  relation lent: member via composition doc_routes(below_id, above_id) slot field from param path trail along {HOPS}\n  relation named: member via composition doc_names(doc_id, named_id) where chain = \"lend\" slot field from param\n  relation whole: member via composition doc_names(doc_id, named_id) where chain = \"tree\"\n  relation above: member via composition docs(id, above_id)\n  permission view = {view} @rls maps select\n{declared}}}\n"
    )
}

fn arms(gone: &str) -> String {
    format!("some r in rules_live held rules_held ({RULE}(@slot(kind, \"edge\") and shared) + (@slot(kind, \"lend\") and lent) + {gone}))")
}

fn compiled(src: &str) -> Result<(String, Vec<GenFn>), String> {
    let s = demesne_syntax::parse(src).map_err(|e| e.to_string())?;
    demesne_emit_sql::validate(&s).map_err(|e| e.to_string())?;
    let sql = Sql::new(&s);
    let using = sql.emit_rls().map_err(|e| e.to_string())?.policies.into_iter().find(|p| p.name == "docs_select").ok_or("no select policy")?.using;
    Ok((using, sql.emit_definers().map_err(|e| e.to_string())?))
}

#[test]
fn an_exception_bars_where_the_record_named_is_gone() {
    let src = spec(&arms(GONE), "");
    let term = demesne_syntax::parse(&src).expect("parses").objects[0].perms[0].tree.display();
    assert!(term.contains("@gone(named)"), "the term displays as written: {term}");
    let (using, defs) = compiled(&src).unwrap_or_else(|e| panic!("{e}\n{src}"));
    assert!(using.contains("(demesne_slot.role = 'except') AND") || using.contains("demesne_slot.role = 'except' AND"), "{using}");
    assert!(using.contains("auth.doc_gone_named(docs.id, demesne_slot.param)"), "{using}");
    let made: Vec<&GenFn> = defs.iter().filter(|d| d.name.starts_with("doc_gone_")).collect();
    let [gone] = made.as_slice() else { panic!("one function, for the one relation asked: {:?}", made.iter().map(|d| &d.name).collect::<Vec<_>>()) };
    let body = "EXISTS (SELECT 1 FROM doc_names e WHERE e.doc_id = p_doc_id AND e.chain = 'lend' AND e.field::text = p_slot AND NOT EXISTS (SELECT 1 FROM docs WHERE docs.id = e.named_id))";
    assert!(gone.body.contains(&format!("RETURN {body};")), "{}", gone.body);
    assert!(!gone.strict, "a row that says no slot names nothing, and the answer is still false and not unknown");
    let far = defs.iter().find(|d| d.name == "doc_composition_lent").expect("the chain's function");
    assert!(far.body.contains("doc_gone_named("), "a row reached through the chain is held to its own exception too:\n{}", far.body);
}

#[test]
fn a_term_that_binds_no_slot_asks_of_every_one_named() {
    let view = arms("(@slot(kind, \"tree\") and @slot(role, \"except\") and @gone(whole))");
    let (using, defs) = compiled(&spec(&view, "")).unwrap_or_else(|e| panic!("{e}"));
    assert!(using.contains("auth.doc_gone_whole(docs.id)"), "{using}");
    let gone = defs.iter().find(|d| d.name == "doc_gone_whole").expect("its function");
    assert!(gone.params.len() == 1 && !gone.body.contains("p_slot"), "{}", gone.body);
}

#[test]
fn it_is_refused_wherever_it_could_admit() {
    let outside = "outside an exception";
    let none = |body: &str| {
        format!(
            "some r in rules_live held rules_held (every s in rule_slots(rule) where role = \"require\" (@slot(kind, \"edge\") and shared) and none s in rule_slots(rule) where role = \"except\" ({body}))"
        )
    };
    let every = |scope: &str, body: &str| format!("some r in rules_live held rules_held ({scope} ((@slot(kind, \"edge\") and shared) + {body}))");
    let required = "every s in rule_slots(rule) where role = \"require\"";
    for (what, view) in [
        ("in a none", none("(@slot(kind, \"lend\") and lent) + (@slot(kind, \"lend\") and @gone(named))")),
        ("beside the value the every leaves out", every(required, GONE)),
        (
            "and-ed with a sum beneath it",
            every(required, "(@slot(role, \"except\") and (@slot(kind, \"lend\") and @gone(named) + @slot(kind, \"tree\") and @gone(whole)))"),
        ),
    ] {
        compiled(&spec(&view, "")).unwrap_or_else(|e| panic!("{what}: {e}"));
    }
    let bare = "(@slot(kind, \"lend\") and @gone(named))";
    for (what, view) in [
        ("alone", "@gone(whole)".to_string()),
        ("beside a term that admits", "shared_all and @gone(whole)".replace("shared_all", "@claim(\"kind\", \"staff\")")),
        ("under a not", "@claim(\"kind\", \"staff\") and not @gone(whole)".to_string()),
        ("in a some, outside its rows", "some r in rules_live held rules_held (shared and @gone(whole))".to_string()),
        ("bare in the one pass", arms(bare)),
        ("bare in an every", every(required, bare)),
        ("beside the value the every counts", every(required, "(@slot(role, \"require\") and @slot(kind, \"lend\") and @gone(named))")),
        ("beside another column's value", every(required, "(@slot(kind, \"except\") and @gone(named))")),
        ("in an every that counts every row", every("every s in rule_slots(rule)", GONE)),
        ("or-ed with the value left out", every(required, "(@slot(kind, \"lend\") and (@slot(role, \"except\") + @gone(named)))")),
        ("under a not inside an every", every(required, "(@slot(kind, \"edge\") and shared and not @gone(named))")),
        ("in an every under a not", "@claim(\"kind\", \"staff\") and not some r in rules_live held rules_held (every s in rule_slots(rule) where role = \"except\" (@slot(kind, \"lend\") and @gone(named)))".to_string()),
        ("under a not inside a none", none("(@slot(kind, \"lend\") and lent and not @gone(named))")),
        ("in a none under a not", "@claim(\"kind\", \"staff\") and not some r in rules_live held rules_held (none s in rule_slots(rule) where role = \"except\" (@slot(kind, \"lend\") and @gone(named)))".to_string()),
    ] {
        let err = compiled(&spec(&view, "")).map(|(using, _)| using).expect_err(what);
        assert!(err.contains(outside), "{what}: {err}");
    }
    let require = format!("  require view = @within(estate) and {}\n", arms(bare));
    let err = compiled(&spec("shared_some", &require).replace("shared_some", &arms(GONE))).map(|(using, _)| using).expect_err("bare in a require");
    assert!(err.contains(outside), "{err}");
}

#[test]
fn it_is_refused_of_what_can_t_say_who_is_gone() {
    let of = |relation: &str| arms(&GONE.replace("named", relation));
    for (what, view, want) in [
        ("a chain with a path", of("lent"), "\"lent\" has a `path`"),
        ("the object's own table", of("above"), "\"above\" is over the object's own table"),
        ("an edge", of("shared"), "\"shared\" is not a `via composition`"),
        ("nothing declared", of("nobody"), "\"nobody\" is no relation of the object"),
    ] {
        let err = compiled(&spec(&view, "")).map(|(using, _)| using).expect_err(what);
        assert!(err.contains(want), "{what}: {err}");
    }
    let named_so = "  projection doc_gone_named(id text) = @claim(\"act\", \"find\")\n";
    let err = compiled(&spec(&arms(GONE), named_so)).map(|(using, _)| using).expect_err("a projection took the name");
    assert!(err.contains("needs a function doc_gone_named, and another function of the spec has that name"), "{err}");
}

#[test]
fn a_listing_names_through_a_rule_as_it_would_without_the_term() {
    let listed = |view: &str| -> Vec<(String, String)> {
        let granted = "  relation grantee: member via grant doc_acl(doc_id, principal_kind, principal_id, access)\n";
        let (_, defs) = compiled(&spec(&format!("grantee:read + {view}"), granted)).unwrap_or_else(|e| panic!("{e}"));
        defs.into_iter().filter(|d| d.name.contains("accessors")).map(|d| (d.name.clone(), d.body)).collect()
    };
    let one = |gone: &str| {
        format!("some r in rules_live held rules_held (every s in rule_slots(rule) where role = \"require\" ((@slot(kind, \"grant\") and grantee:read){gone}))")
    };
    let parts = |view: &str| -> (String, Vec<(String, String)>) {
        let mut gates = String::new();
        let names = listed(view)
            .into_iter()
            .map(|(name, body)| match body.split_once("END IF;") {
                Some((gate, names)) => {
                    gates.push_str(gate);
                    (name, names.to_string())
                }
                None => (name, body),
            })
            .collect();
        (gates, names)
    };
    let (gate_without, names_without) = parts(&one(""));
    assert!(!gate_without.contains("doc_gone_named("), "{gate_without}");
    assert!(
        names_without.iter().any(|(_, body)| body.contains("cardinality(rules_live) > 0") && body.matches("doc_acl").count() == 2),
        "it names through the rule: {names_without:?}"
    );
    for term in [GONE.to_string(), GONE.replace("@gone(named))", "@gone(named) and grantee:read)")] {
        let (gate, names) = parts(&one(&format!(" + {term}")));
        assert!(gate.contains("doc_gone_named("), "{term}: {gate}");
        assert_eq!(names, names_without, "{term}");
    }
}

#[test]
fn a_clause_on_the_written_row_does_not_take_it() {
    let written = format!(
        "  permission edit = @claim(\"kind\", \"staff\") @rls maps update blind\n  require written update = @within(estate) and {}\n",
        arms(GONE).replace("+ (@slot(kind, \"lend\") and lent) ", "")
    );
    let err = compiled(&spec(&arms(GONE), &written)).map(|(using, _)| using).expect_err("a written row's names are laid after it");
    assert!(err.contains("uses @gone(named), which this clause does not take"), "{err}");
}
