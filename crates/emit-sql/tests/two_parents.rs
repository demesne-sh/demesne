use demesne_emit_sql::Sql;

const SPEC: &str = "topology { level estate level crew parent estate level club parent estate level room parents crew, club }\nsubject member { anchor estate; reach self; identifies sub; roles none; binds owner }\nobject note {\n  table notes\n  scoped estate > crew > club > room\n  relation owner: member via owner_id\n  permission view = owner @rls maps select\n}\n";

#[test]
fn a_row_under_a_level_with_two_parents_is_admitted_by_its_terms_whichever_parent_holds() {
    let s = demesne_syntax::parse(SPEC).expect("parses");
    demesne_emit_sql::validate(&s).expect("validates");
    let sql = Sql::new(&s);
    let using = sql.emit_rls().expect("the policies compile").policies.into_iter().find(|p| p.name == "notes_select").expect("a select policy").using;
    let own = |level: &str| format!("{level}_id = {}", sql.claim(&format!("{level}_id")));
    let path = |parent: &str| format!("({} AND {} AND {})", own("estate"), own(parent), own("room"));
    assert_eq!(using, format!("(({} OR {}) AND (owner_id = {}))", path("crew"), path("club"), sql.claim("sub")));
}
