use demesne_emit_sql::{GenFn, Security, Sql, definers_sql};
use demesne_syntax::{Spec, parse};

const LINE: &str = "outline claim act except \"plain\"\n";
const ACT: &str = "(SELECT current_setting('request.jwt.claims', true)::json ->> 'act')";
const OPEN: &str = "@row(state, \"open\")";

fn shelf(line: &str, rule: &str) -> String {
    format!(
        "topology {{ level estate }}
subject member {{ anchor estate; reach self; identifies sub; roles none }}
{line}object room {{
  table rooms
  scoped estate
  permission view = @scoped @rls maps select
  permission clearing = @claim(\"act\", \"clear\") and @within(estate) and {OPEN} @rls predicate
}}
object shelf {{
  table shelves
  scoped estate
  relation keeper: member via keeper_id
  relation room: room via object room->clearing on room_id
  permission view = {rule} @rls maps select
}}
"
    )
}

fn checked(src: &str) -> Result<Spec, String> {
    let s = parse(src).map_err(|e| e.to_string())?;
    demesne_emit_sql::validate(&s).map_err(|e| e.to_string())?;
    Ok(s)
}

fn compiled(line: &str, rule: &str) -> (String, Vec<GenFn>) {
    let src = shelf(line, rule);
    let s = parse(&src).unwrap_or_else(|e| panic!("{e}\n{src}"));
    let sql = Sql::new(&s);
    let rls = sql.emit_rls().expect("the policies compile");
    assert!(rls.unsupported.is_empty(), "{:?}", rls.unsupported);
    let using = rls.policies.iter().find(|p| p.name == "shelves_select").expect("the select policy").using.clone();
    let made = sql.emit_definers().expect("the functions compile").into_iter().filter(|f| f.name.contains("_apart_")).collect();
    (using, made)
}

fn ways() -> String {
    ["sort", "move", "tidy"].map(|act| format!("(@claim(\"act\", \"{act}\") and @claim(\"desk\", \"front\") and {OPEN})")).join(" + ")
}

#[test]
fn the_ways_in_of_the_other_values_are_kept_in_a_function_called_for_those_values_alone() {
    let (using, made) = compiled(LINE, &format!("@scoped and (keeper + (@claim(\"act\", \"plain\") and {OPEN}) + {})", ways()));
    let [f] = &made[..] else { panic!("one function: {made:?}") };
    let call = format!("(({ACT} = ANY (ARRAY['move', 'sort', 'tidy'])) IS TRUE AND auth.shelves_select_apart_1(shelves.*))");
    assert!(using.contains(&call), "{using}");
    assert!(using.contains("= 'plain'") && using.contains("keeper_id") && !using.contains("'front'"), "the others stay: {using}");
    assert!(f.body.contains("'front'") && !f.body.contains("'plain'") && !f.body.contains("keeper_id"), "{}", f.body);
    assert_eq!(f.body.matches("current_setting(").count(), 1, "the claims are read once a call: {}", f.body);
    assert!(
        f.body.contains("(SELECT (demesne_row::public.shelves).*) AS shelves"),
        "a parameter of the table's type would keep the table from being dropped: {}",
        f.body
    );
    assert_eq!(f.security, Security::Invoker, "it runs as the caller, as the policy does");
    let sql = definers_sql(&made);
    assert!(sql.contains("FUNCTION auth.shelves_select_apart_1(demesne_row record)\nRETURNS boolean\nLANGUAGE plpgsql"), "{sql}");
    assert!(sql.contains("GRANT EXECUTE ON FUNCTION auth.shelves_select_apart_1(record) TO PUBLIC;"), "{sql}");
}

#[test]
fn without_the_line_nothing_is_kept_apart() {
    let (using, made) = compiled("", &format!("@scoped and (keeper + {})", ways()));
    assert!(made.is_empty() && using.contains("'front'") && !using.contains("_apart_"), "{using}");
}

#[test]
fn a_way_in_that_another_caller_could_take_stays_in_the_policy() {
    for (what, way, kept) in [
        ("no value of the claim", format!("(@claim(\"desk\", \"back\") and {OPEN})"), "= 'back'"),
        (
            "the excepted value beside another",
            format!("((@claim(\"act\", \"plain\") + @claim(\"act\", \"sort\")) and @claim(\"desk\", \"back\") and {OPEN})"),
            "= 'back'",
        ),
        ("no claim", format!("(@claim(\"act\", null) and {OPEN} and keeper)"), "keeper_id"),
        ("any value but one", format!("(keeper and not @claim(\"act\", \"sort\") and {OPEN})"), "keeper_id"),
    ] {
        let (using, made) = compiled(LINE, &format!("@scoped and ({way} + {})", ways()));
        assert!(made.len() == 1 && using.contains(kept) && !made[0].body.contains(kept), "{what}: {using}\n{made:?}");
    }
}

#[test]
fn a_way_in_that_only_a_borrowed_rule_ties_to_a_value_is_kept_apart_too() {
    let (using, made) = compiled(LINE, &format!("@scoped and (keeper + room + {})", ways()));
    assert!(using.contains("ARRAY['clear', 'move', 'sort', 'tidy']") && !using.contains("room_can_clearing"), "{using}");
    assert!(made[0].body.contains("auth.room_can_clearing(room_id)"), "{}", made[0].body);
}

#[test]
fn a_function_only_the_outlined_ways_call_may_still_be_run_by_the_caller() {
    let src = shelf(LINE, &format!("@scoped and (keeper + room + {})", ways()));
    let sql = definers_sql(&Sql::new(&parse(&src).expect("parses")).emit_definers().expect("the functions compile"));
    assert!(sql.contains("GRANT EXECUTE ON FUNCTION auth.room_can_clearing(text) TO PUBLIC;"), "{sql}");
}

#[test]
fn what_stands_under_a_not_is_left_there() {
    let (using, made) = compiled(LINE, &format!("@scoped and keeper and not ({})", ways()));
    assert!(made.is_empty() && using.contains("IS NOT TRUE"), "{using}");
}

#[test]
fn a_line_that_does_nothing_or_names_a_claim_everybody_carries_is_refused() {
    let rule = format!("@scoped and (keeper + {})", ways());
    checked(&shelf(LINE, &rule)).expect("the line is taken");
    for (line, rule, want) in [
        ("outline claim sub except \"a\"\n", rule.as_str(), "says who or where the caller is"),
        ("outline claim kind except \"a\"\n", rule.as_str(), "says who or where the caller is"),
        ("outline claim act except \"\"\n", rule.as_str(), "is no value"),
        ("outline claim act except \"plain\", \"plain\"\n", rule.as_str(), "is named twice"),
        ("outline claim acts except \"plain\"\n", rule.as_str(), "the line does nothing"),
        (LINE, "@scoped", "the line does nothing"),
        ("outline claim act\n", rule.as_str(), "except"),
        ("outline claim act except \"plain\"\noutline claim desk except \"front\"\n", rule.as_str(), "duplicate outline declaration"),
    ] {
        let err = checked(&shelf(line, rule)).expect_err(line);
        assert!(err.contains(want), "{line}{err}");
    }
}

#[test]
fn a_function_with_a_name_postgres_would_cut_short_is_not_made_and_the_writer_is_told() {
    let table = "s".repeat(50);
    let src = shelf(LINE, &format!("@scoped and (keeper + {})", ways())).replace("table shelves", &format!("table {table}"));
    let s = parse(&src).expect("parses");
    let using = Sql::new(&s).emit_rls().expect("the policies compile").policies.iter().find(|p| p.table == table).expect("the policy").using.clone();
    assert!(using.contains("'front'") && !using.contains("_apart_"), "{using}");
    let told: Vec<String> = demesne_emit_sql::validate_warnings(&s).iter().map(ToString::to_string).filter(|w| w.contains("outline claim act")).collect();
    assert!(told.len() == 1 && told[0].contains(&format!("{table}_select_apart_1")), "{told:?}");
    let short = parse(&shelf(LINE, &format!("@scoped and (keeper + {})", ways()))).expect("parses");
    assert!(!demesne_emit_sql::validate_warnings(&short).iter().any(|w| w.to_string().contains("outline claim act")));
}

#[test]
fn a_question_left_in_the_policy_comes_after_the_tests_of_the_claims_it_makes_itself() {
    let src = shelf(LINE, "@scoped and (keeper + (@claim(\"act\", \"sort\") and estate and @claim(\"desk\", \"front\") and @claim(\"door\", \"shut\") and @claim(\"bell\", \"rung\") and @claim(\"hall\", \"dark\") and @row(state, \"open\")) + (@claim(\"act\", \"move\") and estate and @claim(\"desk\", \"back\") and @claim(\"door\", \"shut\") and @claim(\"bell\", \"rung\") and @claim(\"hall\", \"dark\") and @row(state, \"open\")))")
        .replace("object shelf {", "object estate_rules {\n  table estates\n  scoped estate\n  permission view = @scoped @rls maps select\n  permission open = @within(estate) and @claim(\"lamp\", \"lit\") and @row(state, \"open\") @rls predicate\n}\nobject shelf {")
        .replace("  permission view = @scoped and (keeper", "  relation estate: estate_rules via object estate_rules->open on estate_id\n  permission view = @scoped and (keeper");
    let s = checked(&src).unwrap_or_else(|e| panic!("{e}\n{src}"));
    let sql = Sql::new(&s);
    let using = sql.emit_rls().expect("the policies compile").policies.into_iter().find(|p| p.name == "shelves_select").expect("the select policy").using;
    let asked = format!("({} = 'lit') IS TRUE AND (SELECT auth.estate_rules_can_open({}))", sql.claim("lamp"), sql.claim("estate_id"));
    assert_eq!(using.matches(&asked).count(), 1, "the call isn't made where its own test of the claims fails: {using}");
}

/// The brackets that `at` stands in, and what is inside them.
fn enclosed(text: &str, at: usize) -> &str {
    let step = |depth: &mut i32, c: char, opens: char, closes: char| {
        *depth += i32::from(c == opens) - i32::from(c == closes);
        *depth > 0
    };
    let (mut back, mut on) = (0, 0);
    let open = text[..at].char_indices().rev().find(|(_, c)| step(&mut back, *c, '(', ')')).expect("an open bracket").0;
    let close = text[at..].char_indices().find(|(_, c)| step(&mut on, *c, ')', '(')).expect("a closed bracket").0;
    &text[open..=at + close]
}

#[test]
fn an_or_with_a_some_in_it_keeps_its_brackets_beside_a_question_left_in_the_policy() {
    let src = shelf(LINE, "@scoped and (keeper + (@claim(\"act\", \"sort\") and estate and ((@row(state, \"open\") and keeper) + some r in tags (keeper)) and @claim(\"desk\", \"front\") and @claim(\"door\", \"shut\") and @claim(\"bell\", \"rung\") and @claim(\"hall\", \"dark\") and @claim(\"lamp\", \"lit\")))")
        .replace("object shelf {", "object estate_rules {\n  table estates\n  scoped estate\n  permission view = @scoped @rls maps select\n  permission open = @within(estate) and @row(state, \"open\") @rls predicate\n}\nobject shelf {")
        .replace("  permission view = @scoped and (keeper", "  relation estate: estate_rules via object estate_rules->open on estate_id\n  permission view = @scoped and (keeper");
    let s = checked(&src).unwrap_or_else(|e| panic!("{e}\n{src}"));
    let made = Sql::new(&s).emit_definers().expect("the functions compile");
    let body = &made.iter().find(|f| f.name.contains("_apart_")).expect("the way in has a function").body;
    let at = body.find(" OR CASE WHEN ").unwrap_or_else(|| panic!("the `or` stands as written: {body}"));
    let or = enclosed(body, at);
    assert!(or.contains("state = 'open'") && or.ends_with("ELSE false END)"), "the brackets of the `or` close after its last way: {body}");
    assert!(!["desk", "door", "bell", "hall", "lamp"].iter().any(|key| or.contains(key)), "nothing else is in the brackets of the `or`: {body}");
}

#[test]
fn a_way_in_that_asks_the_claims_alone_shares_a_function_that_postgres_takes() {
    let src = shelf(LINE, "@scoped and (keeper + (@claim(\"act\", \"sort\") and estate and @claim(\"desk\", \"front\") and @claim(\"door\", \"shut\") and @claim(\"bell\", \"rung\") and @claim(\"hall\", \"dark\") and @claim(\"lamp\", \"lit\") and @row(state, \"open\")) + (@claim(\"act\", \"move\") and estate))")
        .replace("object shelf {", "object estate_rules {\n  table estates\n  scoped estate\n  permission view = @scoped @rls maps select\n  permission open = @within(estate) and @row(state, \"open\") @rls predicate\n}\nobject shelf {")
        .replace("  permission view = @scoped and (keeper", "  relation estate: estate_rules via object estate_rules->open on estate_id\n  permission view = @scoped and (keeper");
    let s = checked(&src).unwrap_or_else(|e| panic!("{e}\n{src}"));
    let made = Sql::new(&s).emit_definers().expect("the functions compile");
    assert!(
        made.iter().filter(|f| f.name.contains("_apart_")).all(|f| !f.body.contains("()) OR") && !f.body.contains("(() OR") && !f.body.contains("OR ()")),
        "{made:?}"
    );
}

#[test]
fn a_column_every_way_holds_to_a_claim_stays_in_the_policy_for_an_index() {
    let using = |other: &str| {
        let src = shelf(
            LINE,
            &format!(
                "keeper + (@self(filed_by) and @claim(\"act\", \"sort\") and @claim(\"desk\", \"front\") and @claim(\"door\", \"shut\") and @claim(\"bell\", \"rung\") and @claim(\"hall\", \"dark\") and @claim(\"lamp\", \"lit\")) + ({other}@claim(\"act\", \"move\") and keeper and @row(state, \"open\"))"
            ),
        );
        let s = checked(&src).unwrap_or_else(|e| panic!("{e}\n{src}"));
        let sql = Sql::new(&s);
        let held = format!("IS TRUE AND filed_by = {} AND auth.shelves_select_apart_1(shelves.*)", sql.claim("sub"));
        let using = sql.emit_rls().expect("the policies compile").policies.into_iter().find(|p| p.name == "shelves_select").expect("the select policy").using;
        (using.contains(&held), using)
    };
    let (both, text) = using("@self(filed_by) and ");
    assert!(both, "both ways hold it: {text}");
    let (one, text) = using("");
    assert!(!one, "one way doesn't hold it: {text}");
}

#[test]
fn what_a_way_in_asks_of_the_claims_alone_stays_in_the_policy_and_the_rest_is_kept_apart() {
    let src = shelf(LINE, "@scoped and (keeper + (@claim(\"act\", \"sort\") and estate and @claim(\"desk\", \"front\") and @claim(\"door\", \"shut\") and @claim(\"bell\", \"rung\") and @claim(\"hall\", \"dark\") and @row(state, \"open\")) + (@claim(\"act\", \"move\") and estate and @claim(\"desk\", \"back\") and @claim(\"door\", \"shut\") and @claim(\"bell\", \"rung\") and @claim(\"hall\", \"dark\") and @row(state, \"open\")) + (@claim(\"act\", \"tidy\") and @claim(\"desk\", \"front\") and @claim(\"lamp\", \"lit\") and @claim(\"door\", \"shut\") and @claim(\"bell\", \"rung\") and @row(state, \"open\")))")
        .replace("object shelf {", "object estate_rules {\n  table estates\n  scoped estate\n  permission view = @scoped @rls maps select\n  permission open = @within(estate) and @row(state, \"open\") @rls predicate\n}\nobject shelf {")
        .replace("  permission view = @scoped and (keeper", "  relation estate: estate_rules via object estate_rules->open on estate_id\n  permission view = @scoped and (keeper");
    let s = checked(&src).unwrap_or_else(|e| panic!("{e}\n{src}"));
    let sql = Sql::new(&s);
    let using = sql.emit_rls().expect("the policies compile").policies.into_iter().find(|p| p.name == "shelves_select").expect("the select policy").using;
    let made: Vec<_> = sql.emit_definers().expect("the functions compile").into_iter().filter(|f| f.name.contains("_apart_")).collect();
    let once = format!("(SELECT auth.estate_rules_can_open({}))", sql.claim("estate_id"));
    assert_eq!(using.matches(&once).count(), 1, "the two ways that ask it share it: {using}");
    assert!(using.contains(&format!("(({ACT} = ANY (ARRAY['move', 'sort'])) IS TRUE AND {once} AND auth.shelves_select_apart_")), "{using}");
    assert_eq!(made.len(), 2, "the way that asks nothing of the claims by a call has a function without it: {made:?}");
    assert!(made.iter().all(|f| !f.body.contains("estate_rules_can_open(")), "{made:?}");
}
