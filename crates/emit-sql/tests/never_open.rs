use demesne_emit_sql::validate_warnings;
use demesne_syntax::parse;

const HEAD: &str = "topology { level estate level floor parent estate }\nsubject member { anchor floor; reach self; identifies sub; roles none }\n";
const ARM: &str = "@within(estate) and (@within(floor) + (@claim(\"floor_id\", null) and @row(floor_id, null)))";

fn never(object: &str) -> Vec<String> {
    let src = format!("{HEAD}{object}");
    let s = parse(&src).unwrap_or_else(|e| panic!("{e}\n{src}"));
    validate_warnings(&s).iter().map(ToString::to_string).filter(|w| w.contains("never holds")).collect()
}

fn book(scoped: &str, rule: &str) -> String {
    format!("object book {{\n  table books\n  scoped {scoped}\n  {rule}\n}}\n")
}

#[test]
fn a_term_the_scope_keeps_from_holding_is_named_in_every_kind_of_rule() {
    let rules = [
        ("permission lent", format!("permission lent = {ARM} @rls predicate")),
        ("permission view", format!("permission view = {ARM} @rls maps select")),
        ("admit select", format!("permission view = @within(floor) @rls maps select\n  admit select = {ARM}")),
        ("projection listed", format!("projection listed(id text) = {ARM}")),
    ];
    for (site, rule) in rules {
        let got = never(&book("estate > floor", &rule));
        assert_eq!(got.len(), 2, "{site}: {got:#?}");
        assert!(got.iter().all(|w| w.contains(&format!("object \"book\" {site}: "))), "{site}: {got:#?}");
        assert!(got[0].contains("@claim(\"floor_id\", null)") && got[1].contains("@row(floor_id, null)"), "{got:#?}");
    }
}

#[test]
fn an_object_written_on_one_line_is_read_as_any_other() {
    let rule = format!("permission lent = {ARM} @rls predicate");
    let one = format!("object book {{ table books; scoped estate > floor; {rule} }}\n");
    assert_eq!(never(&one).len(), 2, "{:#?}", never(&one));
}

#[test]
fn a_scope_that_leaves_the_level_open_is_not_warned_of() {
    let rule = format!("permission view = {ARM} @rls maps select");
    for scoped in ["estate", "estate > floor wildcard", "estate > floor exact"] {
        assert_eq!(never(&book(scoped, &rule)), [""; 0], "{scoped}");
    }
    let denied = "permission view = @within(floor) and not @row(floor_id, null) and not @claim(\"floor_id\", null) @rls maps select";
    assert_eq!(never(&book("estate > floor", denied)), [""; 0]);
    let at = format!("permission view = @within(floor) @rls maps select\n  admit select at floor = {ARM}");
    assert_eq!(never(&book("estate > floor", &at)), [""; 0]);
    let own = "object floor {\n  table floors\n  level floor\n  scoped estate > floor\n  permission view = @within(estate) and @claim(\"floor_id\", null) @rls maps select\n}\n";
    assert_eq!(never(own), [""; 0]);
}
