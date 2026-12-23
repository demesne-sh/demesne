use demesne_emit_sql::{Sql, definers_sql};
use demesne_syntax::{Spec, parse};

const HEAD: &str = r#"topology { level estate }
subject member { anchor estate; reach self; identifies sub; roles none }
object shelf {
  table shelves
  scoped estate
  permission view = @scoped @rls maps select
  permission moving = @claim("act", "move") and @row(state, "open") @rls predicate
  permission sorting = @claim("act", "sort") + (@claim("act", "tidy") and @claim("desk", "front")) @rls predicate
  permission lending = @claim("act", "lend") + (@within(estate) and @row(state, "open")) @rls predicate
}
object room {
  table rooms
  scoped estate
  relation shelf: shelf via object shelf->moving on shelf_id
  relation sorted: shelf via object shelf->sorting on shelf_id
  permission view = @scoped @rls maps select
  permission clearing = shelf + (sorted and @claim("desk", "front")) @rls predicate
}
object hall {
  table halls
  scoped estate
  relation lent: shelf via object shelf->lending on shelf_id
  relation cleared: room via object room->clearing on room_id
  permission view = lent + cleared @rls maps select
}
"#;

const ACT: &str = "(SELECT current_setting('request.jwt.claims', true)::json ->> 'act')";
const DESK: &str = "(SELECT current_setting('request.jwt.claims', true)::json ->> 'desk')";

fn book(relations: &str, rule: &str) -> Spec {
    let src = format!("{HEAD}object book {{\n  table books\n  scoped estate\n  {relations}\n  permission view = {rule} @rls maps select\n}}\n");
    let s = parse(&src).unwrap_or_else(|e| panic!("{e}\n{src}"));
    demesne_emit_sql::validate(&s).unwrap_or_else(|e| panic!("{e}\n{src}"));
    s
}

fn policy(relations: &str, rule: &str) -> String {
    let s = book(relations, rule);
    let rls = Sql::new(&s).emit_rls().expect("the policies compile");
    rls.policies.iter().find(|p| p.name == "books_select").expect("the select policy").using.clone()
}

#[test]
fn a_claim_beside_a_call_is_asked_so_that_a_missing_one_stops_it() {
    let got = policy("relation shelf: shelf via object shelf->lending on shelf_id", "@row(state, \"open\") and shelf and @claim(\"act\", \"read\")");
    let (claim, call) = (got.find(&format!("({ACT} = 'read') IS TRUE")), got.find("auth.shelf_can_lending(shelf_id)"));
    assert!(claim.is_some() && claim < call, "{got}");
}

#[test]
fn what_every_way_through_a_borrowed_rule_needs_is_asked_before_its_call() {
    for (what, verb, want) in [
        ("one purpose", "moving", format!("({ACT} = 'move') IS TRUE AND ")),
        ("a purpose for each arm, and no claim one arm alone asks", "sorting", format!("({ACT} = ANY (ARRAY['sort', 'tidy'])) IS TRUE AND ")),
    ] {
        let got = policy(&format!("relation shelf: shelf via object shelf->{verb} on shelf_id"), "(@within(estate) and @row(state, \"open\")) + shelf");
        assert!(got.contains(&format!("({want}auth.shelf_can_{verb}(shelf_id))")), "{what}: {got}");
        assert!(!got.contains(DESK), "{what}: {got}");
    }
}

#[test]
fn a_borrow_of_a_borrow_is_followed() {
    let got = policy("relation room: room via object room->clearing on room_id", "(@within(estate) and @row(state, \"open\")) + room");
    assert!(got.contains(&format!("({ACT} = ANY (ARRAY['move', 'sort', 'tidy'])) IS TRUE AND auth.room_can_clearing(room_id)")), "{got}");
}

#[test]
fn an_arm_that_needs_no_claim_leaves_the_call_as_it_was() {
    let got = policy("relation shelf: shelf via object shelf->lending on shelf_id", "(@within(estate) and @row(state, \"open\")) + shelf");
    assert!(got.contains("auth.shelf_can_lending(shelf_id)") && !got.contains("IS TRUE") && !got.contains(ACT), "{got}");
}

#[test]
fn a_claim_already_asked_beside_the_call_is_not_asked_again() {
    let got = policy("relation shelf: shelf via object shelf->sorting on shelf_id", "@claim(\"act\", \"sort\") and shelf");
    assert_eq!((got.matches(ACT).count(), got.contains(&format!("({ACT} = 'sort') IS TRUE"))), (1, true), "{got}");
}

#[test]
fn nothing_under_a_not_is_written_otherwise() {
    let got = policy("relation shelf: shelf via object shelf->moving on shelf_id", "@within(estate) and not (@claim(\"act\", \"move\") and shelf)");
    assert!(got.contains(&format!("(({ACT} = 'move') AND (auth.shelf_can_moving(shelf_id))) IS NOT TRUE")), "{got}");
}

#[test]
fn a_rule_that_calls_nothing_is_written_as_it_was() {
    let got = policy("", "@row(state, \"open\") and @claim(\"act\", \"read\")");
    assert!(got.contains(&format!("{ACT} = 'read'")) && !got.contains("IS TRUE"), "{got}");
}

#[test]
fn a_borrowed_rule_stops_before_the_calls_of_its_own() {
    let s = book("relation room: room via object room->clearing on room_id", "(@within(estate) and @row(state, \"open\")) + room");
    let sql = definers_sql(&Sql::new(&s).emit_definers().expect("the definers compile"));
    let body = sql.split("FUNCTION auth.room_can_clearing(").nth(1).expect("the borrowed rule").split("$$;").next().unwrap_or_default();
    assert!(body.contains("((demesne_call.claims ->> 'act') = 'move') IS TRUE AND "), "{body}");
}

#[test]
fn rules_that_borrow_each_other_still_compile() {
    let src = r#"topology { level estate }
subject member { anchor estate; reach self; identifies sub; roles none }
object left {
  table lefts
  scoped estate
  relation other: right via object right->seen on right_id
  permission view = (@within(estate) and @row(state, "open")) + (@claim("act", "read") and other) @rls maps select
  permission seen = @claim("act", "read") and other @rls predicate
}
object right {
  table rights
  scoped estate
  relation other: left via object left->seen on left_id
  permission view = @scoped @rls maps select
  permission seen = @claim("act", "read") + other @rls predicate
}
"#;
    let s = parse(src).expect("parses");
    if demesne_emit_sql::validate(&s).is_ok() {
        Sql::new(&s).emit_rls().expect("the policies compile");
    }
}

#[test]
fn a_write_that_borrows_another_purpose_than_its_read_still_reaches_it() {
    let src = format!(
        "{HEAD}object book {{\n  table books\n  scoped estate\n  relation shown: shelf via object shelf->view on shelf_id\n  relation moved: shelf via object shelf->shift on shelf_id\n  permission view = shown @rls maps select\n  permission edit = moved @rls maps update\n}}\n"
    )
    .replace(
        "  permission moving =",
        "  permission shift = @claim(\"act\", \"move\") and @scoped @rls maps update\n  permission moving =",
    );
    let s = parse(&src).unwrap_or_else(|e| panic!("{e}\n{src}"));
    demesne_emit_sql::validate(&s).unwrap_or_else(|e| panic!("{e}\n{src}"));
    let rls = Sql::new(&s).emit_rls().expect("the policies compile");
    let edit = rls.policies.iter().find(|p| p.name == "books_update").expect("the update policy");
    assert!(edit.using.contains("= 'move') IS TRUE AND auth.shelf_can_shift(shelf_id)"), "{}", edit.using);
}

const ESTATE: &str = "(SELECT current_setting('request.jwt.claims', true)::json ->> 'estate_id')";
const MADE: &str = "(SELECT current_setting('request.jwt.claims', true)::json ->> 'made')";

const ASKED_OF_THE_ESTATE: &str = "subject made { anchor estate; reach self; identifies made; roles none; transient }
object estate_rules {
  table estates
  scoped estate
  permission view = @scoped @rls maps select
  permission open = @within(estate) and @row(state, \"open\") @rls predicate
}
";

const ASKS_THE_ESTATE: &str = "object desk {\n  table desks\n  scoped estate\n  relation estate: estate_rules via object estate_rules->open on estate_id\n  permission view = @within(estate) and estate @rls maps select\n}\n";

fn estate_policy(relations: &str, rule: &str) -> String {
    let src = format!(
        "{HEAD}{ASKED_OF_THE_ESTATE}object book {{\n  table books\n  scoped estate\n  {relations}\n  permission view = {rule} @rls maps select\n}}\n{ASKS_THE_ESTATE}"
    );
    let s = parse(&src).unwrap_or_else(|e| panic!("{e}\n{src}"));
    demesne_emit_sql::validate(&s).unwrap_or_else(|e| panic!("{e}\n{src}"));
    let rls = Sql::new(&s).emit_rls().expect("the policies compile");
    rls.policies.iter().find(|p| p.name == "books_select").expect("the select policy").using.clone()
}

#[test]
fn a_call_on_a_column_the_same_and_holds_to_a_claim_is_asked_once() {
    let got = estate_policy("relation estate: estate_rules via object estate_rules->open on estate_id", "@within(estate) and estate");
    assert!(got.contains(&format!("(SELECT auth.estate_rules_can_open({ESTATE}))")) && !got.contains("can_open(estate_id)"), "{got}");
}

#[test]
fn a_call_stays_on_its_row_where_only_another_way_in_holds_the_column_to_the_claim() {
    let relations = "relation own: made via shelf_id\n  relation shelf: shelf via object shelf->lending on shelf_id\n  relation moved: shelf via object shelf->moving on shelf_id";
    let got = estate_policy(relations, "(own and moved) + shelf");
    assert!(got.contains(&format!("(SELECT auth.shelf_can_moving({MADE}))")), "the way in that holds the column: {got}");
    assert!(got.contains("auth.shelf_can_lending(shelf_id)") && !got.contains(&format!("shelf_can_lending({MADE})")), "the other: {got}");
}

#[test]
fn a_column_held_to_a_claim_in_one_way_in_says_nothing_beside_the_union() {
    let relations = "relation own: made via shelf_id\n  relation shelf: shelf via object shelf->lending on shelf_id";
    let got = estate_policy(relations, "(own + (@claim(\"desk\", \"front\") and @row(state, \"open\"))) and shelf");
    assert!(got.contains("auth.shelf_can_lending(shelf_id)") && !got.contains(&format!("shelf_can_lending({MADE})")), "{got}");
}

#[test]
fn a_call_under_a_not_stays_on_its_row() {
    let relations = "relation own: made via shelf_id\n  relation shelf: shelf via object shelf->lending on shelf_id";
    let got = estate_policy(relations, "own and not (@row(state, \"open\") and shelf)");
    assert!(got.contains("auth.shelf_can_lending(shelf_id)") && !got.contains(&format!("shelf_can_lending({MADE})")), "{got}");
}

#[test]
fn a_way_in_costs_no_call_where_a_cheaper_one_opens() {
    let relations = "relation shelf: shelf via object shelf->lending on shelf_id\n  relation moved: shelf via object shelf->moving on shelf_id";
    let got = policy(relations, "(@claim(\"desk\", \"front\") and @row(state, \"kept\")) + shelf + moved");
    let at = |s: &str| got.find(s).unwrap_or_else(|| panic!("{s}: {got}"));
    assert!(at("'kept'") < at("can_moving(") && at("can_moving(") < at("can_lending("), "{got}");
}

#[test]
fn a_kind_of_caller_opens_no_way_in_sooner() {
    let relations = "relation shelf: shelf via object shelf->lending on shelf_id\n  relation moved: shelf via object shelf->lending on shelf_id";
    let got = policy(relations, "(shelf and @row(state, \"kept\")) + (moved and @kind(\"user\"))");
    assert!(got.find("'kept'") < got.find("'user'"), "{got}");
}

#[test]
fn a_way_in_by_a_claim_alone_is_asked_before_any_call_and_a_plain_test_before_a_call_beside_it() {
    let relations = "relation shelf: shelf via object shelf->lending on shelf_id\n  relation moved: shelf via object shelf->moving on shelf_id";
    let got = policy(relations, "shelf + moved + (shelf and @row(state, \"kept\")) + @claim(\"reads_all\", \"true\")");
    let at = |s: &str| got.find(s).unwrap_or_else(|| panic!("{s}: {got}"));
    assert!(at("'reads_all'") < at("can_moving(") && at("can_moving(") < at("can_lending("), "{got}");
    let kept = &got[at("'kept'")..];
    assert!(kept.contains("can_lending("), "the plain test comes before the call beside it: {got}");
}

#[test]
fn a_yes_or_no_function_keeps_its_plan_and_one_that_answers_rows_stays_as_it_was() {
    let src = format!(
        "{HEAD}object cupboard {{\n  table cupboards\n  scoped estate\n  relation shelf: shelf via object shelf->lending on shelf_id\n  permission open = @scoped and shelf @rls predicate\n}}\nobject book {{\n  table books\n  scoped estate\n  relation cupboard: cupboard via object cupboard->open on cupboard_id\n  permission view = @scoped and cupboard @rls maps select\n}}\n"
    );
    let s = parse(&src).unwrap_or_else(|e| panic!("{e}\n{src}"));
    let fns = Sql::new(&s).emit_definers().expect("the functions compile");
    let text = |name: &str| fns.iter().find(|f| f.name == name).unwrap_or_else(|| panic!("{name}")).create_sql();
    for name in ["shelf_can_lending", "cupboard_can_open"] {
        let kept = text(name);
        assert!(kept.contains("LANGUAGE plpgsql") && kept.contains("force_generic_plan") && kept.contains("  RETURN EXISTS ("), "{kept}");
    }
    let rows: Vec<_> = fns.iter().filter(|f| !f.returns.is_empty()).map(demesne_emit_sql::GenFn::create_sql).collect();
    assert!(rows.iter().all(|sql| !sql.contains("  RETURN EXISTS (")), "{rows:?}");
}
