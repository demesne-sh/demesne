use demesne_emit_sql::{Execute, GenFn, Security, Sql, Volatility};

const HEAD: &str = "topology { level estate }\nsubject member { anchor estate; reach self; identifies sub; roles none }\n";

fn spec(lines: &str) -> String {
    format!(
        "{HEAD}object doc {{\n  table docs\n  scoped estate\n  relation shared: member via edge doc_shares(member_id, doc_id) key rule\n  permission view = some r in rules_live prefix \"read.\" held rules_held (shared) @rls maps select\n{lines}\n}}\n"
    )
}

fn compiled(src: &str) -> Result<Vec<GenFn>, String> {
    let s = demesne_syntax::parse(src).map_err(|e| e.to_string())?;
    demesne_emit_sql::validate(&s).map_err(|e| e.to_string())?;
    Sql::new(&s).emit_definers().map_err(|e| e.to_string())
}

fn made(line: &str, name: &str) -> GenFn {
    let defs = compiled(&spec(line)).unwrap_or_else(|e| panic!("{line}: {e}"));
    defs.into_iter().find(|d| d.name == name).unwrap_or_else(|| panic!("no {name}"))
}

#[test]
fn an_elements_line_makes_an_immutable_function_a_generated_column_can_call() {
    let ways = made("  elements ways = rules_live prefix \"read.\" joined", "ways");
    assert_eq!((ways.sig().as_str(), ways.returns.as_str(), ways.execute, ways.security), ("p_elements text[]", "text", Execute::Public, Security::Invoker));
    let sql = ways.create_sql();
    assert!(sql.contains("\nIMMUTABLE\n") && sql.contains("GRANT EXECUTE ON FUNCTION auth.ways(text[]) TO PUBLIC;"), "{sql}");
    assert!(sql.contains("ORDER BY e.element COLLATE \"C\"") && sql.contains("SELECT DISTINCT"), "{sql}");
    let others = made("  elements others = rules_live prefix \"read.\" except prefix \"read.s.\", \"read.stand'ard\" any", "others");
    assert_eq!(others.returns, "boolean");
    assert!(others.body.contains("NOT pg_catalog.starts_with(e.element, 'read.s.') AND e.element <> 'read.stand''ard'"), "{}", others.body);
    let policies = compiled(&spec("  elements ways = rules_live prefix \"read.\" joined")).expect("compiles");
    assert_eq!(policies.iter().filter(|f| f.volatility == Volatility::Immutable).count(), 1, "every other function stays as it was");
}

#[test]
fn an_elements_line_that_reads_what_no_rule_does_is_refused() {
    for (what, lines, want) in [
        ("a prefix no rule binds", "  elements ways = rules_live prefix \"raed.\" joined", "no `some` of the object binds those"),
        ("a column no rule reads", "  elements ways = rules_held prefix \"read.\" joined", "no `some` of the object binds those"),
        ("an exception outside the prefix", "  elements ways = rules_live prefix \"read.\" except \"write.s\" joined", "which doesn't start with \"read.\""),
        ("one name twice", "  elements ways = rules_live prefix \"read.\" joined\n  elements ways = rules_live prefix \"read.\" any", "shares its name"),
        ("a probe's name", "  probe ways(id text)\n  elements ways = rules_live prefix \"read.\" joined", "shares its name"),
    ] {
        let err = compiled(&spec(lines)).map(|_| ()).expect_err(what);
        assert!(err.contains(want), "{what}: {err}");
    }
    for line in
        ["elements ways = rules_live joined", "elements ways = rules_live prefix \"read.\"", "elements ways = rules_live prefix \"read.\" except joined"]
    {
        demesne_syntax::parse(&spec(&format!("  {line}"))).expect_err(line);
    }
}
