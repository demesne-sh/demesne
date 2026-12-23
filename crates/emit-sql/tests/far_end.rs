mod hoisted;

use demesne_emit_sql::{GenFn, Sql};

const HEAD: &str = "topology { level estate }\nsubject member { anchor estate; reach self; identifies sub; roles none }\n";
const HOPS: &str = "(every h in trail_hops(trail) ((@slot(kind, \"claim\") and @slot(rule held rules_held)) + (@slot(kind, \"live\") and @holds_at(doc_id, rule slot field for select))))";
const ASKS: &str = "asks may_pass for select";

fn org(lent: &str) -> String {
    format!(
        "some r in rules_live prefix \"org.\" held rules_held (every s in rule_slots(rule) where role = \"require\" ((@slot(kind, \"edge\") and shared) + (@slot(kind, \"lend\") and {lent})) and none s in rule_slots(rule) where role = \"except\" (@slot(kind, \"lend\") and {lent}))"
    )
}

fn passes(rule: &str) -> String {
    format!("  permission may_pass = {rule} @rls predicate\n")
}

fn narrowed() -> String {
    passes(&format!("@within(estate) and @claim(\"act\", \"open\") and {}", org("next_lent")))
}

fn spec(asks: &str, declared: &str) -> String {
    format!(
        "{HEAD}object doc {{\n  table docs\n  scoped estate\n  nested 0\n  relation shared: member via edge doc_shares(member_id, doc_id) key rule\n  relation lent: member via composition doc_routes(below_id, above_id) where chain = \"lent\" slot field from param path trail along {HOPS} {asks}\n  relation next_lent: member via composition doc_routes(below_id, above_id) where chain = \"next\" slot field from param\n  relation next_other: member via composition doc_routes(below_id, above_id) where chain = \"other\"\n  permission view = some r in rules_live prefix \"read.\" held rules_held (every s in rule_slots(rule) where role = \"require\" ((@slot(kind, \"edge\") and shared) + (@slot(kind, \"lend\") and lent))) @rls maps select\n  require view = @within(estate) and (@claim(\"kind\", \"staff\") + (@claim(\"act\", \"open\") and {}))\n{declared}}}\n",
        org("lent")
    )
}

fn compiled(src: &str) -> Result<Vec<GenFn>, String> {
    let s = demesne_syntax::parse(src).map_err(|e| e.to_string())?;
    demesne_emit_sql::validate(&s).map_err(|e| e.to_string())?;
    let sql = Sql::new(&s);
    sql.emit_rls().map_err(|e| e.to_string())?;
    let defs = sql.emit_definers().map_err(|e| e.to_string())?;
    Ok(defs.into_iter().map(|d| GenFn { body: hoisted::plain(&d.body), ..d }).collect())
}

fn body(defs: &[GenFn], name: &str) -> String {
    let made: Vec<&str> = defs.iter().filter(|d| d.name == name).map(|d| d.body.as_str()).collect();
    assert!(!made.is_empty(), "no {name} among {:?}", defs.iter().map(|d| &d.name).collect::<Vec<_>>());
    made.join("\n")
}

fn refusal(what: &str, src: &str) -> String {
    compiled(src).map(|_| ()).expect_err(what)
}

#[test]
fn the_far_end_is_asked_the_permission_in_place_of_its_require() {
    let src = spec(ASKS, &narrowed());
    let defs = compiled(&src).unwrap_or_else(|e| panic!("{e}\n{src}"));
    let (lower, upper) = (body(&defs, "doc_composition_lent"), body(&defs, "doc_composition_lent_upper"));
    assert!(lower.contains("AND (auth.doc_passes_may_pass_for_select(docs.id))"), "{lower}");
    assert!(upper.contains("IS NOT FALSE AND (auth.doc_passes_may_pass_for_select_upper(docs.id)) IS NOT FALSE"), "{upper}");
    let unasked = compiled(&spec("", "")).unwrap_or_else(|e| panic!("{e}"));
    let require = "'staff'";
    assert!(body(&unasked, "doc_composition_lent").contains(require), "the require stands where nothing is asked in its place");
    for text in [&lower, &upper] {
        assert!(!text.contains(require), "the require is not asked beside the permission:\n{text}");
    }
    let next = body(&defs, "doc_composition_next_lent");
    assert!(next.contains(require) && !next.contains("may_pass"), "one step on, the require is asked again and nothing goes further:\n{next}");
}

#[test]
fn the_permission_follows_one_step_further_and_its_upper_bound_follows_the_upper_one() {
    let defs = compiled(&spec(ASKS, &narrowed())).unwrap_or_else(|e| panic!("{e}"));
    let (lower, upper) = (body(&defs, "doc_passes_may_pass_for_select"), body(&defs, "doc_passes_may_pass_for_select_upper"));
    assert!(lower.contains("auth.doc_composition_next_lent(") && lower.contains("auth.doc_composition_next_lent_upper("), "{lower}");
    assert!(upper.contains("IS NOT FALSE)"), "{upper}");
    assert!(!lower.contains("auth.doc_composition_lent"), "{lower}");
}

#[test]
fn a_permission_wider_than_the_require_is_refused() {
    let wider = "admits a caller whom `require view` refuses";
    let act = "@within(estate) and @claim(\"act\", \"open\")";
    let no_except = org("next_lent").replace(" and none s in rule_slots(rule) where role = \"except\" (@slot(kind, \"lend\") and next_lent)", "");
    for (what, rule) in [
        ("a claim left out", format!("@within(estate) and {}", org("next_lent"))),
        ("an exception left out", format!("{act} and {no_except}")),
        ("a chain that binds no slot", format!("{act} and {}", org("next_other"))),
        (
            "a chain that binds no slot, in the exception alone",
            format!(
                "{act} and {}",
                org("next_lent")
                    .replace("where role = \"except\" (@slot(kind, \"lend\") and next_lent)", "where role = \"except\" (@slot(kind, \"lend\") and next_other)")
            ),
        ),
        ("one way more", format!("{act} and ({} + @claim(\"kind\", \"guest\"))", org("next_lent"))),
        ("everybody of the estate", "@within(estate) and @claim(\"kind\", \"guest\")".to_string()),
    ] {
        let err = refusal(what, &spec(ASKS, &passes(&rule)));
        assert!(err.contains("relation lent asks may_pass for select in place of `require view`") && err.contains(wider), "{what}: {err}");
    }
    let same = passes(&format!("@within(estate) and (@claim(\"kind\", \"staff\") + ({act} and {}))", org("next_lent")));
    for (what, rule) in
        [("the require whole", same), ("one of its ways", narrowed()), ("another of its ways", passes("@within(estate) and @claim(\"kind\", \"staff\")"))]
    {
        compiled(&spec(ASKS, &rule)).unwrap_or_else(|e| panic!("{what}: {e}"));
    }
}

#[test]
fn two_chains_over_one_table_and_slot_stand_for_nothing() {
    let twin = "  relation next_twin: member via composition doc_routes(below_id, above_id) where chain = \"twin\" slot field from param\n";
    let rule = format!("@within(estate) and @claim(\"act\", \"open\") and {} and {}", org("next_lent"), org("next_twin"));
    let err = refusal("which of the two stands for the require's chain can't be told", &spec(ASKS, &format!("{twin}{}", passes(&rule))));
    assert!(err.contains("admits a caller whom `require view` refuses"), "{err}");
}

#[test]
fn a_chain_asked_by_another_key_does_not_stand_for_the_requires() {
    let src = spec(ASKS, &narrowed());
    let line = src.lines().find(|l| l.contains("relation next_lent:")).expect("the chain of one step");
    let keyed = |line: &str| line.replace("slot field from param", "slot field from param on root_id or id");
    assert_ne!(keyed(line), line);
    let err = refusal("the permission's chain is asked by another key", &src.replace(line, &keyed(line)));
    assert!(err.contains("admits a caller whom `require view` refuses"), "{err}");
    let both: String =
        src.lines().map(|l| if l.contains("relation next_lent:") || l.contains("relation lent:") { keyed(l) } else { l.to_string() } + "\n").collect();
    compiled(&both).unwrap_or_else(|e| panic!("both asked by the one key: {e}"));
}

#[test]
fn a_chain_followed_for_reading_stands_for_the_requires_only_where_that_asks_reading_too() {
    let next = "where chain = \"next\" slot field from param";
    let asked = |lent: &str| format!("@within(estate) and @claim(\"act\", \"open\") and {}", org(lent));
    let changes = |asks: &str| {
        let edit = "  permission edit = some r in rules_live prefix \"read.\" held rules_held (shared) @rls maps update blind\n";
        let rule = format!("{edit}  require edit = {}\n  permission may_edit = {} @rls predicate\n", asked("lent"), asked("next_lent"));
        spec(asks, &format!("{}{rule}", narrowed()))
    };
    let (both, read) = ("asks may_pass for select, may_edit for update", format!("{next} followed for select"));
    compiled(&changes(both)).unwrap_or_else(|e| panic!("each asks who may change the far row: {e}"));
    let err = refusal("the permission asks who reads the far row and the require who may change it", &changes(both).replace(next, &read));
    assert!(err.contains("asks may_edit for update") && err.contains("admits a caller whom `require edit` refuses"), "{err}");
    assert!(!err.contains("asks may_pass for select"), "for reading the two ask alike: {err}");
    let err = refusal("the require's chain asks reading, so nothing would ask its far end who may change it", &changes(&format!("followed for select {both}")));
    assert!(err.contains("is followed for select alone, so nothing would ask it"), "{err}");
    compiled(&spec(&format!("followed for select {ASKS}"), &narrowed())).unwrap_or_else(|e| panic!("in a rule for reading the word changes nothing: {e}"));
}

#[test]
fn what_a_far_end_can_t_be_asked_is_refused() {
    let shelf = "object shelf {\n  table shelves\n  scoped estate\n  nested 0\n  relation near: member via composition shelf_lends(below_id, above_id) path trail along (every h in shelf_hops(trail) (@slot(kind, \"live\") and @holds_at(shelf_id, rule)))\n  permission see = some r in rules_live held rules_held (every s in rule_slots(rule) where role = \"require\" (@slot(kind, \"tree\") and near)) @rls maps select\n  permission reaches = near @rls predicate\n}\n";
    let borrows = spec(ASKS, "  relation over: member via object shelf->reaches on shelf_id\n  permission may_pass = over @rls predicate\n") + shelf;
    let unrequired = spec(ASKS, &narrowed()).lines().filter(|l| !l.trim_start().starts_with("require view")).collect::<Vec<_>>().join("\n");
    let pathless =
        spec("", &narrowed()).replace("where chain = \"next\" slot field from param", &format!("where chain = \"next\" slot field from param {ASKS}"));
    for (what, src, want) in [
        ("no permission", spec(ASKS, ""), "has no permission \"may_pass\""),
        ("a mapped permission", spec("asks view for select", ""), "is not marked `@rls predicate`"),
        ("another operation", spec("asks may_pass for insert", &narrowed()), "\"insert\" is not select, update or delete"),
        (
            "an operation with no require",
            spec("asks may_pass for select, may_pass for update", &narrowed()),
            "has no `require` for update for it to stand in place of",
        ),
        ("no require at all", unrequired, "has no `require` for select for it to stand in place of"),
        ("one operation twice", spec("asks may_pass for select, may_pass for select", &narrowed()), "asks two permissions for select"),
        ("no path", pathless, "has `asks`, but no `path`"),
        (
            "a permission that follows a chain",
            spec(ASKS, &passes(&format!("@within(estate) and @claim(\"act\", \"open\") and {}", org("lent")))),
            "follows a chain itself, through doc.lent",
        ),
        ("a chain behind a borrow", borrows, "follows a chain itself, through doc.over -> shelf.near"),
    ] {
        let err = refusal(what, &src);
        assert!(err.contains(want), "{what}: {err}");
    }
}

fn without_the_exception(src: &str) -> String {
    ["lent", "next_lent"].iter().fold(src.to_string(), |src, lent| {
        src.replace(&format!(" and none s in rule_slots(rule) where role = \"except\" (@slot(kind, \"lend\") and {lent})"), "")
    })
}

fn with_a_change(asks: &str, change: &str) -> String {
    let edit = "  permission edit = some r in rules_live prefix \"read.\" held rules_held (every s in rule_slots(rule) where role = \"require\" ((@slot(kind, \"edge\") and shared) + (@slot(kind, \"lend\") and lent))) @rls maps update\n";
    let require = format!(
        "  require edit = @within(estate) and @claim(\"pen\", \"held\") and (@claim(\"kind\", \"staff\") + (@claim(\"act\", \"open\") and {}))\n",
        org("lent")
    );
    let passes = if asks.is_empty() { String::new() } else { narrowed() };
    without_the_exception(&spec(asks, &format!("{passes}{edit}{require}{change}")))
}

#[test]
fn a_change_is_shown_to_read_only_where_its_far_end_is() {
    let change = |rule: &str| format!("  permission may_change = @within(estate) and @claim(\"pen\", \"held\") and {rule} @rls predicate\n");
    let both = "asks may_pass for select, may_change for update";
    let open = change(&format!("@claim(\"act\", \"open\") and {}", org("next_lent")));
    compiled(&with_a_change(both, &open)).unwrap_or_else(|e| panic!("a change's far end that asks all that reading asks: {e}"));
    let staff = change("@claim(\"kind\", \"staff\")");
    for (what, src) in [
        ("a change's far end that admits whom the reading's doesn't", with_a_change(both, &staff)),
        ("a change that asks the require, where reading asks less than its require lets in", with_a_change(ASKS, "")),
    ] {
        let err = refusal(what, &src);
        assert!(err.contains("does not reach"), "{what}: {err}");
    }
    compiled(&with_a_change("", "")).unwrap_or_else(|e| panic!("with nothing asked, a change reads as before: {e}"));
}

#[test]
fn a_chain_in_what_the_markers_are_lent_to_is_refused() {
    let space = "closure paths(anc, des) base spaces(id, parent_id)\nobject space {\n  table spaces\n  level space\n  scoped estate > space\n  marker made_by from claim job_id confines update\n  permission see = @scoped @rls maps select\n}\nobject doc {";
    let change = "  permission may_change = @within(estate) and @claim(\"pen\", \"held\") and @claim(\"kind\", \"staff\") @rls predicate\n  permission past = lent @rls predicate\n  lend markers for update to past\n";
    let src = with_a_change("asks may_pass for select, may_change for update", change)
        .replace("level estate }", "level estate level space parent estate }")
        .replace("object doc {", space)
        .replace("  scoped estate\n  nested", "  scoped estate > space\n  nested");
    let err = refusal("the far end would ask the chain again", &src);
    assert!(err.contains("asks may_change for update, but what the markers for update are lent to follows a chain, through doc.lent"), "{err}");
}

#[test]
fn a_composition_followed_for_select_asks_reading_in_every_rule() {
    let change = |asks: &str| {
        let edit = "  permission edit = @claim(\"pen\", \"held\") and some r in rules_live prefix \"read.\" held rules_held (every s in rule_slots(rule) where role = \"require\" ((@slot(kind, \"edge\") and shared) + (@slot(kind, \"lend\") and lent))) @rls maps update\n";
        let require = format!("  require edit = @within(estate) and @claim(\"act\", \"open\") and {}\n", org("lent"));
        spec(asks, &format!("{}{edit}{require}", narrowed()))
    };
    let src = change("followed for select asks may_pass for select");
    let s = demesne_syntax::parse(&src).expect("parses");
    demesne_emit_sql::validate(&s).unwrap_or_else(|e| panic!("a change that repeats an exception reads as the read rule does: {e}"));
    let policies = Sql::new(&s).emit_rls().expect("the policies compile").policies;
    let update: String = policies.iter().filter(|p| p.name.contains("update")).map(|p| p.using.as_str()).collect();
    assert!(update.contains("doc_composition_lent(docs.id, 'read', ") && !update.contains("(docs.id, 'write', "), "{update}");
    let defs = compiled(&src).unwrap_or_else(|e| panic!("{e}"));
    assert!(!body(&defs, "doc_composition_lent").contains("p_access = 'write'"), "nothing follows it for a change");
    let err = refusal("followed as a change, the exception bars only who may change the lender", &change(ASKS));
    assert!(err.contains("refuses") || err.contains("does not reach"), "{err}");
}

#[test]
fn what_a_composition_is_followed_for_is_held_to_what_it_can_be() {
    for (what, asks, want) in [
        ("another operation", "followed for update", "only `followed for select` can be written"),
        ("no operation", "followed for reading", "only `followed for select` can be written"),
        (
            "a permission for an operation it is never followed for",
            "followed for select asks may_pass for select, may_pass for update",
            "asks may_pass for update, but is followed for select alone",
        ),
    ] {
        let err = refusal(what, &with_a_change(asks, ""));
        assert!(err.contains(want), "{what}: {err}");
    }
    let one_path = |followed: &str| with_a_change(&format!("{followed}asks may_pass for select"), "").replace("path trail along", "path select trail along");
    compiled(&one_path("followed for select ")).unwrap_or_else(|e| panic!("it needs a path for reading alone: {e}"));
    let err = refusal("followed for a change too, it needs that path", &one_path(""));
    assert!(err.contains("names no path column for update"), "{err}");
}

#[test]
fn a_permission_that_is_one_way_of_a_long_require_is_compared_as_it_is_written() {
    let long = |n: usize| {
        (0..n).map(|i| format!("(@claim(\"a{i}\", \"open\") + (@claim(\"b{i}\", \"open\") and @claim(\"c{i}\", \"open\")))")).collect::<Vec<_>>().join(" and ")
    };
    let of = |rule: &str| {
        let src = spec(ASKS, &passes(&format!("@within(estate) and @claim(\"act\", \"open\") and {rule} and {}", org("next_lent"))));
        let asked = format!("(@claim(\"act\", \"open\") and {})", org("lent"));
        assert_eq!(src.matches(&asked).count(), 1, "{src}");
        src.replace(&asked, &format!("(@claim(\"act\", \"open\") and {} and {})", long(12), org("lent")))
    };
    compiled(&of(&long(12))).unwrap_or_else(|e| panic!("one way of the require, but for the chain it follows: {e}"));
    let less = refusal("a part left out", &of(&long(11)));
    assert!(less.contains("relation lent asks may_pass for select in place of `require view`"), "{less}");
    let wider = refusal("one way more in a part", &of(&long(12).replacen("@claim(\"b5\", \"open\") and ", "", 1)));
    assert!(wider.contains("relation lent asks may_pass for select in place of `require view`"), "{wider}");
}
