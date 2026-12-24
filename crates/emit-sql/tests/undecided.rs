use demesne_emit_sql::{validate, validate_warnings, validate_warnings_carrying};
use std::collections::BTreeSet;

const HEAD: &str = "topology { level estate }
subject member { anchor estate; reach self; identifies sub; roles none }
subject stand_in { anchor estate; reach self; identifies stand_in_for; roles none; transient }
subject curator { anchor estate; reach self; identifies curates; roles none; transient set }
";

const EXCEPT: &str = "none s in rule_slots(rule) where role = \"except\"";
const REQUIRE: &str = "every s in rule_slots(rule) where role = \"require\"";

fn spec(composition: &str, view: &str) -> String {
    let nested = if composition.is_empty() { "" } else { "  nested 0\n" };
    format!(
        "{HEAD}object note {{\n  table notes\n  scoped estate\n{nested}  relation owner: member via owner_id\n  relation stood: stand_in via owner_id\n  relation curated: curator via shelf\n  relation lent: member via composition note_lends(borrower_id, lender_id){composition}\n  permission view = {view} @rls maps select\n}}\n"
    )
}

const PATH: &str = " slot field from param path trail along (every h in trail_hops(trail) ((@slot(kind, \"claim\") and @slot(rule held rules_held)) + (@slot(kind, \"live\") and @holds_at(note_id, rule slot field for select))))";

fn parsed(src: &str) -> demesne_syntax::Spec {
    let s = demesne_syntax::parse(src).unwrap_or_else(|e| panic!("{e}\n{src}"));
    validate(&s).unwrap_or_else(|e| panic!("{e}\n{src}"));
    s
}

fn warned_in(src: &str) -> Vec<String> {
    validate_warnings(&parsed(src)).iter().map(ToString::to_string).collect()
}

fn warned_carrying(src: &str, carried: &[&str]) -> Vec<String> {
    let carried: BTreeSet<String> = carried.iter().map(ToString::to_string).collect();
    validate_warnings_carrying(&parsed(src), &carried).iter().map(ToString::to_string).collect()
}

fn view_line(src: &str) -> usize {
    src.lines().position(|l| l.contains("permission view")).expect("the spec has a view") + 1
}

fn warned(view: &str) -> Vec<String> {
    warned_in(&spec("", view))
}

fn owned(body: &str) -> String {
    format!("some r in rules_live ({REQUIRE} (@slot(kind, \"owner\") and owner) and {EXCEPT} ({body}))")
}

#[test]
fn an_except_names_each_transient_relation_and_claim_test_it_leaves_undecided() {
    let src =
        spec("", &owned("(@slot(kind, \"stand\") and stood) + (@slot(kind, \"tier\") and @claim(\"tier\", \"gold\")) + (@slot(kind, \"shelf\") and curated)"));
    let line = view_line(&src);
    assert_eq!(
        warned_in(&src),
        [
            format!(
                "line {line}: permission note.view: stood is undecided for a request that carries no \"stand_in_for\" claim, and here an undecided term counts as holding, so it refuses such a request"
            ),
            format!(
                "line {line}: permission note.view: @claim(\"tier\", \"gold\") is undecided for a request that carries no \"tier\" claim, and here an undecided term counts as holding, so it refuses such a request"
            ),
            format!(
                "line {line}: permission note.view: curated is undecided for a request that carries no \"curates\" claim, and here an undecided term counts as holding, so it refuses such a request"
            ),
        ]
    );
}

#[test]
fn a_bare_not_that_widens_admits_what_it_cannot_decide() {
    let src = spec("", "owner and not stood and not @claim(\"tier\", \"gold\")");
    let line = view_line(&src);
    assert_eq!(
        warned_in(&src),
        [
            format!(
                "line {line}: permission note.view: stood is undecided for a request that carries no \"stand_in_for\" claim, and the `not` over it reads an undecided term as false, so it admits such a request as if the term were false"
            ),
            format!(
                "line {line}: permission note.view: @claim(\"tier\", \"gold\") is undecided for a request that carries no \"tier\" claim, and the `not` over it reads an undecided term as false, so it admits such a request as if the term were false"
            ),
        ]
    );
    let admitted = warned("some r in rules_live (owner and not stood)");
    assert!(admitted.len() == 1 && admitted[0].contains("so it admits such a request"), "a bare not inside a some widens as the some does: {admitted:?}");
    assert_eq!(
        warned(&owned("@slot(kind, \"stand\") and owner and not stood")),
        [] as [&str; 0],
        "inside a none a bare not that passes bars, which is no admission"
    );
    assert_eq!(warned("owner and not (owner and not stood)"), [] as [&str; 0], "a bare not under another not narrows");
    assert_eq!(warned("owner and not (owner and not curated)"), [] as [&str; 0], "a list that widens refuses without its claim, as an empty one does");
}

#[test]
fn a_negated_some_refuses_what_it_cannot_decide_and_two_negations_cancel() {
    assert_eq!(warned("stood + owner + @claim(\"tier\", \"gold\")"), [] as [&str; 0], "where it widens, an undecided term refuses as false does");
    let negated_some = warned("owner and not some r in rules_live (stood)");
    assert_eq!(negated_some.len(), 1, "{negated_some:?}");
    assert!(negated_some[0].contains("stood is undecided"), "{negated_some:?}");
    assert_eq!(warned("owner and not (owner and not some r in rules_live (stood))"), [] as [&str; 0], "two negations cancel");
    assert_eq!(
        warned(&format!("owner and not some r in rules_live ({EXCEPT} (@slot(kind, \"stand\") and stood))")),
        [] as [&str; 0],
        "a none under a not counts an undecided row as not matching, so the some it sits in is decided"
    );
    let negated_every = warned(&format!("owner and not some r in rules_live ({REQUIRE} (@slot(kind, \"stand\") and stood))"));
    assert_eq!(negated_every.len(), 1, "an every under a not counts an undecided row as holding: {negated_every:?}");
}

#[test]
fn a_composition_asked_by_its_upper_bound_names_what_its_rule_leaves_undecided() {
    for (composition, kind) in [("", "a composition"), (PATH, "a chain")] {
        let barred = format!("stood + {}", owned("@slot(kind, \"lend\") and lent"));
        let src = spec(composition, &barred);
        let line = view_line(&src);
        assert_eq!(
            warned_in(&src),
            [format!(
                "line {line}: permission note.view: lent is asked by its upper bound, and in the rule it follows, stood is undecided for a request that carries no \"stand_in_for\" claim (line {line}): such a request counts as reaching every row it names, so it refuses the request"
            )],
            "{kind}"
        );
        let widened = format!("stood + some r in rules_live ({REQUIRE} ((@slot(kind, \"owner\") and owner) + (@slot(kind, \"lend\") and lent)))");
        assert_eq!(warned_in(&spec(composition, &widened)), [] as [&str; 0], "{kind} that widens is asked by its lower bound");
    }
}

#[test]
fn a_claim_every_request_carries_is_never_undecided() {
    let except = spec("", &owned("(@slot(kind, \"stand\") and stood) + (@slot(kind, \"tier\") and @claim(\"tier\", \"gold\"))"));
    let not = spec("", "owner and not stood and not @claim(\"tier\", \"gold\")");
    let lent = spec(PATH, &format!("stood + {}", owned("@slot(kind, \"lend\") and lent")));
    for src in [&except, &not, &lent] {
        assert_eq!(warned_carrying(src, &["stand_in_for", "tier"]), [] as [&str; 0], "{src}");
        let tier_only = warned_carrying(src, &["stand_in_for"]);
        assert!(tier_only.iter().all(|w| w.contains("no \"tier\" claim")), "only the claim left out is named: {tier_only:?}");
        assert_eq!(warned_carrying(src, &[]), warned_in(src), "an empty set is validate_warnings");
    }
    assert_eq!(warned_carrying(&not, &["stand_in_for"]).len(), 1);
    assert_eq!(warned_carrying(&lent, &["stand_in_for"]), [] as [&str; 0], "the chain's rule reads no tier");
}

#[test]
fn a_list_that_narrows_refuses_without_its_claim_on_a_column_and_on_a_keyed_edge() {
    let edged =
        |view: &str| spec("", view).replace("  relation lent:", "  relation marked: curator via edge marks(who_id, note_id) key rule\n  relation lent:");
    for (src, term) in [
        (spec("", "owner and not curated"), "curated"),
        (edged("some r in rules_live (owner and not marked)"), "marked"),
        (edged(&owned("@slot(kind, \"shelf\") and marked")), "marked"),
    ] {
        let line = view_line(&src);
        assert_eq!(
            warned_in(&src),
            [format!(
                "line {line}: permission note.view: {term} is undecided for a request that carries no \"curates\" claim, and here an undecided term counts as holding, so it refuses such a request"
            )]
        );
        assert_eq!(warned_carrying(&src, &["curates"]), [] as [&str; 0], "{src}");
        let s = parsed(&src);
        let using = demesne_emit_sql::Sql::new(&s)
            .emit_rls()
            .expect("the policies compile")
            .policies
            .into_iter()
            .find(|p| p.name == "notes_select")
            .expect("a policy")
            .using;
        assert!(using.contains("->> 'curates') IS NULL OR "), "{using}");
    }
    let widening = parsed(&edged("curated + some r in rules_live (marked)"));
    let using = demesne_emit_sql::Sql::new(&widening)
        .emit_rls()
        .expect("the policies compile")
        .policies
        .into_iter()
        .find(|p| p.name == "notes_select")
        .expect("a policy")
        .using;
    assert!(!using.contains("'curates') IS NULL"), "where it widens, no list admits nobody: {using}");
}

#[test]
fn a_borrow_that_narrows_names_the_lists_its_rule_reads() {
    let src = spec("", "owner and not page_curated")
        .replace("  relation lent:", "  relation page_curated: member via object page->shelved on page_id\n  relation lent:")
        + "object page {\n  table pages\n  scoped estate\n  relation owner: member via owner_id\n  relation curated: curator via shelf\n  permission shelved = owner + curated @rls predicate\n}\n";
    let line = view_line(&src);
    assert_eq!(
        warned_in(&src),
        [format!(
            "line {line}: permission note.view: the rule page_curated borrows reads the list claim \"curates\", which is empty there for a request that carries none, and here the borrow narrows, so it admits such a request where a listed value would refuse it"
        )]
    );
    assert_eq!(warned_carrying(&src, &["curates"]), [] as [&str; 0]);
    assert_eq!(
        warned_in(&src.replace("owner and not page_curated", "owner + page_curated")),
        [] as [&str; 0],
        "a borrow that widens is refused by an empty list"
    );
}

#[test]
fn a_require_clause_is_walked_as_a_permission_is() {
    let src = spec("", "owner")
        .replace(" @rls maps select\n", " @rls maps select\n  require view = @claim(\"tier\", null) + (owner and not some r in rules_live (stood))\n");
    let got = warned_in(&src);
    assert_eq!(got.len(), 1, "{got:?}");
    assert!(got[0].starts_with(&format!("line {}: require note.view: stood is undecided", view_line(&src) + 1)), "{got:?}");
}

#[test]
fn a_write_chain_asked_by_its_upper_bound_names_what_the_read_chains_it_follows_are_asked_beside() {
    let hops = |op: &str| {
        format!(
            " path trail along (every h in trail_hops(trail) ((@slot(kind, \"claim\") and @slot(rule held rules_held)) + (@slot(kind, \"live\") and @holds_at(note_id, rule{} for {op}))))",
            if op == "select" { " slot field" } else { "" }
        )
    };
    let read = format!(
        "some r in rules_live prefix \"read.\" ({REQUIRE} ((@slot(kind, \"owner\") and owner) + (@slot(kind, \"lend\") and @claim(\"tier\", \"gold\") and lent)))"
    );
    let src = format!(
        "{HEAD}object note {{\n  table notes\n  scoped estate\n  nested 0\n  relation owner: member via owner_id\n  relation lent: member via composition note_lends(borrower_id, lender_id) slot field from param{}\n  relation fixed: member via composition note_tree(below_id, above_id){}\n  permission view = {read} @rls maps select\n  permission edit = some r in rules_live prefix \"write.\" ({REQUIRE} (@slot(kind, \"owner\") and owner) and {EXCEPT} (@slot(kind, \"tree\") and fixed)) and {read} @rls maps update blind\n}}\n",
        hops("select"),
        hops("update"),
    );
    let line = src.lines().position(|l| l.contains("permission edit")).expect("the spec has an edit") + 1;
    let warned: Vec<String> = warned_in(&src).into_iter().filter(|w| !w.contains("`blind`")).collect();
    assert_eq!(
        warned,
        [format!(
            "line {line}: permission note.edit: fixed is asked by its upper bound, and in the rule it follows, @claim(\"tier\", \"gold\") is undecided for a request that carries no \"tier\" claim (line {line}): such a request counts as reaching every row it names, so it refuses the request"
        )]
    );
}

#[test]
fn a_projection_and_an_admit_arm_name_what_a_not_over_them_leaves_undecided() {
    let plain = spec("", "owner");
    let view = plain.lines().find(|l| l.contains("permission view")).expect("the spec has a view");
    let with = |line: &str| plain.replacen(view, &format!("{view}\n{line}"), 1);
    let widened = "and the `not` over it reads an undecided term as false, so it admits such a request as if the term were false";
    for (line, warning) in [
        (
            "  projection shown(id text) = owner and not stood",
            format!("projection note.shown: stood is undecided for a request that carries no \"stand_in_for\" claim, {widened}"),
        ),
        (
            "  admit select = @kind(\"robot\") and @within(estate) and not @claim(\"tier\", \"gold\")",
            format!("admit select on note: @claim(\"tier\", \"gold\") is undecided for a request that carries no \"tier\" claim, {widened}"),
        ),
    ] {
        let src = with(line);
        assert_eq!(warned_in(&src), [format!("line {}: {warning}", view_line(&src) + 1)], "{line}");
        assert!(warned_carrying(&src, &["stand_in_for", "tier"]).is_empty(), "{line}: a claim every request carries is never undecided");
    }
    for line in ["  projection shown(id text) = owner and stood", "  projection shown(id text) = owner and not @claim(\"tier\", null)"] {
        assert!(warned_in(&with(line)).is_empty(), "{line}: nothing is let in by a term left undecided");
    }
}

#[test]
fn a_borrow_that_narrows_names_the_claim_its_rule_lets_nobody_in_without() {
    let page = |shelved: &str| {
        format!(
            "object page {{\n  table pages\n  scoped estate\n  relation owner: member via owner_id\n  relation stood: stand_in via owner_id\n  permission shelved = {shelved} @rls predicate\n}}\n"
        )
    };
    let with = |view: &str, shelved: &str| {
        spec("", view).replace("  relation lent:", "  relation page_shelved: member via object page->shelved on page_id\n  relation lent:") + &page(shelved)
    };
    let src = with("owner and not page_shelved", "owner and stood");
    let line = view_line(&src);
    let named = format!(
        "line {line}: permission note.view: the rule page_shelved borrows lets nobody in without the claim \"stand_in_for\", and here the borrow narrows, so it admits a request that carries none where the claim's value could refuse it"
    );
    assert_eq!(warned_in(&src), std::slice::from_ref(&named));
    assert_eq!(
        warned_in(&with("owner and not page_shelved", "(owner and stood) + (stood and @claim(\"tier\", \"gold\"))")),
        [named],
        "a claim every way in asks for"
    );
    assert!(warned_carrying(&src, &["stand_in_for"]).is_empty(), "a claim every request carries");
    for (view, shelved, why) in [
        ("stood and not page_shelved", "owner and stood", "the asking rule lets nobody in without it either"),
        ("(owner and stood) + (stood and not page_shelved)", "stood", "each of the asking rule's ways in asks for it"),
        ("owner and not page_shelved", "owner + stood", "the lender has a way in without it"),
        ("owner + page_shelved", "stood", "a borrow that widens is refused without it"),
    ] {
        assert!(warned_in(&with(view, shelved)).is_empty(), "{why}: {:?}", warned_in(&with(view, shelved)));
    }
}

#[test]
fn rules_that_borrow_one_another_many_ways_are_each_read_once() {
    const RUNGS: usize = 40;
    let rung = |n: usize| {
        let (lent, seen) = if n == RUNGS {
            (String::new(), "owner and stood")
        } else {
            let next = n + 1;
            (
                format!("  relation left: member via object rung{next}->seen on left_id\n  relation right: member via object rung{next}->seen on right_id\n"),
                "left + right",
            )
        };
        format!(
            "object rung{n} {{\n  table rungs{n}\n  scoped estate\n  relation owner: member via owner_id\n  relation stood: stand_in via owner_id\n{lent}  permission seen = {seen} @rls predicate\n}}\n"
        )
    };
    let src = spec("", "owner and not climbed").replace("  relation lent:", "  relation climbed: member via object rung0->seen on rung_id\n  relation lent:")
        + &(0..=RUNGS).map(rung).collect::<String>();
    let warned = warned_in(&src);
    assert!(matches!(warned.as_slice(), [one] if one.contains("the rule climbed borrows lets nobody in without the claim \"stand_in_for\"")), "{warned:?}");
}

const BENEATH: &str = "  relation beneath: member via closure shelf_tree(above_id, below_id) on shelf_id from claim at_shelf missing deny\n  relation lent:";

#[test]
fn a_claim_the_whole_rule_needs_is_not_named_under_a_not() {
    for needed in [
        "owner and @claim(\"tier\", \"gold\") and not @claim(\"tier\", \"silver\")",
        "owner and not stood and not @claim(\"stand_in_for\", null)",
        "owner and beneath and not @claim(\"at_shelf\", \"top\")",
    ] {
        let src = spec("", needed).replace("  relation lent:", BENEATH);
        assert!(warned_in(&src).is_empty(), "{needed}: a request without it is let in by nothing: {:?}", warned_in(&src));
    }
    let open =
        spec("", "owner and beneath and not @claim(\"at_shelf\", \"top\")").replace("  relation lent:", &BENEATH.replace("missing deny", "missing allow"));
    assert_eq!(warned_in(&open).len(), 1, "a closure that lets a request in without its claim doesn't need it");
    assert_eq!(
        warned("(owner and @claim(\"tier\", \"gold\")) + (owner and not @claim(\"tier\", \"silver\"))").len(),
        1,
        "one way in needs it, the other doesn't"
    );
}

#[test]
fn a_hold_on_one_purpose_is_not_named_for_a_request_of_no_purpose() {
    let with = |clause: &str| {
        spec("", "owner")
            .replace(" @rls maps select\n", &format!(" @rls maps select\n  permission edit = owner @rls maps update\n  require written update = {clause}\n"))
    };
    for held in [
        "not @claim(\"act\", \"stamp\") + @kept(shelf)",
        "(not @claim(\"act\", \"stamp\") and not @claim(\"act\", \"file\")) + @kept(all except shelf)",
        "(not @claim(\"act\", \"stamp\") + @kept(shelf)) and (not @claim(\"act\", \"file\") + @kept(all except shelf))",
    ] {
        assert!(warned_in(&with(held)).is_empty(), "{held}: {:?}", warned_in(&with(held)));
    }
    for named in [
        "owner and (not @claim(\"act\", \"stamp\") + curated)",
        "owner and ((not @claim(\"act\", \"stamp\") and not stood) + @kept(shelf))",
        "owner and (not stood + @kept(shelf))",
        "not @claim(\"act\", \"stamp\") and @kept(shelf)",
    ] {
        assert!(!warned_in(&with(named)).is_empty(), "{named}: it says more than which purpose is held");
    }
}

#[test]
fn a_claim_one_way_in_needs_is_not_named_in_that_way_alone() {
    let gold = "@claim(\"tier\", \"gold\")";
    let silver = "not @claim(\"tier\", \"silver\")";
    for quiet in [format!("owner + (owner and {gold} and {silver})"), format!("owner + (owner and (({gold} and curated) + {gold}) and (stood + {silver}))")] {
        assert!(warned(&quiet).is_empty(), "{quiet}: {:?}", warned(&quiet));
    }
    for named in [
        format!("(owner and {gold}) + (owner and {silver})"),
        format!("owner and ({gold} + {silver})"),
        "owner and not (owner and curated and not stood)".to_string(),
        "owner and not (stood and not @claim(\"stand_in_for\", \"ann\"))".to_string(),
    ] {
        assert!(!warned(&named).is_empty(), "{named}: a request without the claim is let in by it");
    }
}
