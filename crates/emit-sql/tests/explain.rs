use demesne_emit_sql::Sql;

const SPEC: &str = include_str!("../../../examples/canonical/boolean.demesne");

#[test]
fn branch_diagnostics_are_bounded_and_keep_the_root_policy_predicate() {
    for (terms, truncated) in [(63, false), (64, true)] {
        let source = SPEC.replace("viewer and member and not banned", &vec!["viewer"; terms].join(" + "));
        let spec = demesne_syntax::parse(&source).expect("parse");
        let sql = Sql::new(&spec);
        let plan = sql.explain_permission("resource", "view").expect("plan");
        assert_eq!(plan.truncated, truncated, "{terms} terms");
        assert_eq!(plan.branches.len(), 64, "{terms} terms");
        assert_eq!(plan.branches[0].predicate.as_ref().expect("root"), &sql.emit_rls().expect("policies").policies[0].using);
    }
}
