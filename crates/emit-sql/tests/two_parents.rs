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

const JUDGED_ELSEWHERE: &str = "topology { level estate level crew parent estate level club parent estate level room parents crew, club }\nsubject member { anchor estate; reach self; identifies sub; roles none; binds owner }\nobject note {\n  table notes\n  scoped estate > crew > club > room\n  nested 0\n  relation owner: member via owner_id\n  relation lent: member via composition note_lends(borrower_id, lender_id) path trail along (every h in trail_hops(trail) (@slot(kind, \"live\") and @holds_at(note_id, rule)))\n  permission view = some r in rules_live prefix \"read.\" held rules_held (every s in rule_slots(rule) where role = \"require\" ((@slot(kind, \"owner\") and owner) + (@slot(kind, \"lend\") and lent))) @rls maps select\n  projection notes_found(id text) = owner\n}\n";

fn end_of_bracket(text: &str) -> usize {
    let mut depth = 0;
    let end = text.bytes().position(|b| {
        depth += i32::from(b == b'(') - i32::from(b == b')');
        depth == 0
    });
    end.expect("the bracket closes") + 1
}

fn containments<'a>(text: &'a str, sql: &Sql<'_>) -> Vec<(&'a str, &'a str)> {
    let called = "(demesne_call.claims ->> 'estate_id')".to_string();
    let starts = [sql.claim("estate_id"), called].map(|claim| format!("(estate_id = {claim} AND crew_id = "));
    let found = starts.iter().flat_map(|start| text.match_indices(start.as_str()).map(|(at, _)| at));
    found
        .map(|at| {
            let second = at + end_of_bracket(&text[at..]) + " OR ".len();
            let end = second + end_of_bracket(&text[second..]);
            (&text[at - 1..at], &text[end..=end])
        })
        .collect()
}

#[test]
fn the_functions_that_ask_a_rule_hold_two_parents_in_one_bracket_too() {
    let s = demesne_syntax::parse(JUDGED_ELSEWHERE).expect("parses");
    demesne_emit_sql::validate(&s).expect("validates");
    let sql = Sql::new(&s);
    let defs = sql.emit_definers().expect("the definers compile");
    for (name, places) in [("notes_found", 1), ("note_composition_lent", 2)] {
        let body = &defs.iter().find(|f| f.name == name).unwrap_or_else(|| panic!("no function {name}")).body;
        assert_eq!(containments(body, &sql), vec![("(", ")"); places], "{name}: {body}");
    }
}
