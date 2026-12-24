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

const RULED: &str = r#"  relation ruled_by: member via composition doc_routes(below_id, above_id) where chain = "tree" path trail along (every h in trail_hops(trail) (@holds_at(doc_id, rule for update))) followed for update judged by ruled
  permission edit = @scoped and some r in rules_live prefix "write." held rules_held (shared) @rls maps update blind
  permission ruled = @scoped and some r in rules_live prefix "write." held rules_held (shared + ruled_by) @rls predicate
"#;

#[test]
fn what_a_chain_is_judged_by_is_a_predicate_asked_where_it_lets_in() {
    let with = |ruled: &str| {
        format!(
            "{ruled}}}\nobject copy {{\n  table copies\n  scoped estate\n  relation of: doc via object doc->ruled on doc_id\n  permission add = @scoped and of @rls maps insert\n"
        )
    };
    let src = |ruled: &str| spec(ASKS, &format!("{}{}", narrowed(), with(ruled)));
    let defs = compiled(&src(RULED)).unwrap_or_else(|e| panic!("{e}"));
    let far: Vec<&GenFn> = defs.iter().filter(|d| d.name.starts_with("doc_composition_ruled_by")).collect();
    let said = far.iter().map(|d| format!("{}: {}", d.name, d.text())).collect::<Vec<_>>().join("\n");
    assert!(said.contains("doc_shared_keyed"), "the far end is asked the predicate:\n{said}");
    let slots = |lets_in: &str| {
        RULED.replace(
            "(shared + ruled_by) @rls predicate",
            &format!("(every s in rule_slots(rule) where role = \"require\" nonempty and none where role = \"except\" (shared + {lets_in})) @rls predicate"),
        )
    };
    compiled(&src(&slots("(@slot(role, \"require\") and ruled_by)"))).unwrap_or_else(|e| panic!("asked of what a rule requires alone: {e}"));
    let defs = compiled(&src(&slots("ruled_by"))).unwrap_or_else(|e| panic!("asked of what a rule excepts too: {e}"));
    let lent = body(&defs, "doc_can_ruled");
    assert!(lent.contains("doc_composition_ruled_by(") && lent.contains("doc_composition_ruled_by_upper("), "an exception asks the upper bound: {lent}");
    for (what, from, to, want) in [
        ("no operation", "followed for update judged by ruled", "judged by ruled", "has no `path` with `followed for update`"),
        ("a permission that isn't there", "judged by ruled", "judged by nothing", "has no such permission"),
        ("the operation's own permission", "judged by ruled", "judged by edit", "isn't an `@rls predicate`"),
        (
            "in the rule to change",
            "held rules_held (shared) @rls maps update",
            "held rules_held (shared + ruled_by) @rls maps update",
            "by an `@rls predicate` alone",
        ),
    ] {
        assert!(RULED.contains(from), "{what}: nothing to change");
        let err = refusal(what, &src(&RULED.replace(from, to)));
        assert!(err.contains(want), "{what}: {err}");
    }
    let borrowed = src(RULED);
    let lent = "  permission lent = @scoped and of @rls predicate\n  permission add = @scoped @rls maps insert\n}\nobject note {\n  table notes\n  scoped estate\n  relation of: copy via object copy->lent on copy_id\n  permission add = @scoped and of @rls maps insert\n";
    let twice = borrowed.replace("  permission add = @scoped and of @rls maps insert\n", lent);
    compiled(&twice).unwrap_or_else(|e| panic!("borrowed of a borrow: {e}"));
    for (what, lets_in) in [("borrowed", &borrowed), ("borrowed of a borrow", &twice)] {
        let (kept, last) = lets_in.rsplit_once("@scoped and of @rls").expect("the borrow is asked");
        let defs = compiled(&format!("{kept}@scoped and not of @rls{last}")).unwrap_or_else(|e| panic!("{what}, under a `not`: {e}"));
        let twin = body(&defs, "doc_can_ruled_upper");
        assert!(twin.contains("doc_composition_ruled_by_upper(") && !twin.contains("doc_composition_ruled_by("), "{what}: {twin}");
        assert!(compiled(lets_in).expect(what).iter().all(|d| d.name != "doc_can_ruled_upper"), "{what}: no twin where it lets in");
    }
}

#[test]
fn a_judged_chain_that_a_borrow_asks_beside_its_permission_is_asked_by_its_upper_bound_under_a_not() {
    let space = "closure paths(anc, des) base spaces(id, parent_id)\nobject space {\n  table spaces\n  level space\n  scoped estate > space\n  marker made_by from claim job_id confines update\n  permission see = @scoped @rls maps select\n}\nobject doc {";
    let lent = "  lend markers for update to ruled\n";
    let copy = "}\nobject copy {\n  table copies\n  scoped estate\n  relation of: doc via object doc->edit on doc_id\n  permission add = @scoped and not of @rls maps insert\n";
    let src = spec(ASKS, &format!("{}{RULED}{lent}{copy}", narrowed()))
        .replace("level estate }", "level estate level space parent estate }")
        .replace("object doc {", space)
        .replace("  scoped estate\n  nested", "  scoped estate > space\n  nested");
    let twin = body(&compiled(&src).unwrap_or_else(|e| panic!("{e}")), "doc_can_edit_upper");
    assert!(twin.contains("doc_composition_ruled_by_upper(") && !twin.contains("doc_composition_ruled_by("), "{twin}");
    let listed = "  projection docs_ruled(id text) = @scoped and @claim(\"act\", \"close\")\n  permission told = @scoped and @listed(docs_ruled, id) @rls predicate\n}\nobject copy {\n  table copies\n  scoped estate\n  relation of: doc via object doc->told on doc_id\n  permission add = @scoped and not of @rls maps insert\n";
    let err = refusal("a listing under a `not`", &spec(ASKS, &format!("{}{RULED}{listed}", narrowed())));
    assert!(err.contains("asks a listing"), "{err}");
}

#[test]
fn a_twin_whose_name_postgres_would_cut_is_refused_only_where_a_not_asks_it() {
    let named = |bytes: usize, rule: &str| {
        let ruled = format!("ruled{}", "x".repeat(bytes - "doc_can_ruled_upper".len()));
        let copy = format!(
            "}}\nobject copy {{\n  table copies\n  scoped estate\n  relation of: doc via object doc->{ruled} on doc_id\n  permission add = @scoped and {rule} @rls maps insert\n"
        );
        let predicate = RULED.replace("judged by ruled", &format!("judged by {ruled}")).replace("permission ruled =", &format!("permission {ruled} ="));
        compiled(&spec(ASKS, &format!("{}{predicate}{copy}", narrowed())))
    };
    named(63, "not of").unwrap_or_else(|e| panic!("a name kept whole: {e}"));
    let err = named(64, "not of").map(|_| ()).expect_err("a name that is cut");
    assert!(err.contains("_upper, whose name is 64 bytes, and Postgres cuts a name at 63"), "{err}");
    named(64, "of").unwrap_or_else(|e| panic!("no twin is asked: {e}"));
}

#[test]
fn a_predicate_that_only_judges_a_chain_is_used() {
    let counted = RULED.to_owned() + "  permission counted = @scoped and ruled_by @rls predicate\n";
    let copy = "}\nobject copy {\n  table copies\n  scoped estate\n  relation of: doc via object doc->counted on doc_id\n  permission add = @scoped and of @rls maps insert\n";
    let src = spec(ASKS, &format!("{}{counted}{copy}", narrowed()));
    compiled(&src).unwrap_or_else(|e| panic!("asked by the chain another rule follows: {e}"));
    let err = refusal("asked by its own chain alone", &src.replace("and ruled_by @rls predicate", "and shared @rls predicate"));
    assert!(err.contains("doc.ruled is `predicate` (predicate-only) but no"), "{err}");
}
