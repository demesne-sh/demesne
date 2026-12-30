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
fn an_exception_goes_on_barring_whom_the_far_row_is_hidden_from() {
    let chain = |without: &str| {
        format!(
            "  relation hidden: doc_hiding via object doc_hiding->hides on id\n  relation lent_plain: member via composition doc_routes(below_id, above_id) where chain = \"lent\" slot field from param path trail along {HOPS} {without}\n"
        )
    };
    let read = "((@slot(kind, \"edge\") and shared) + (@slot(kind, \"lend\") and lent))) @rls maps select";
    let except = "where role = \"except\" (@slot(kind, \"lend\") and lent)";
    let with = |without: &str, hides: &str, bar: &str| {
        let src = spec("", &chain(without))
            + "object doc_hiding {\n  table docs\n  scoped estate\n  permission hides = @within(estate) and @row(kind, \"kept\") @rls predicate\n}\n";
        assert!(src.contains(read) && src.contains(except), "{src}");
        src.replace(read, &read.replace(" @rls", &format!(" and {hides} @rls"))).replace(except, bar)
    };
    let both = "where role = \"except\" (@slot(kind, \"lend\") and (lent + lent_plain))";
    let excepted = with("without hidden", "not hidden", both);
    let defs = compiled(&excepted).unwrap_or_else(|e| panic!("{e}\n{excepted}"));
    assert!(body(&defs, "doc_composition_lent_upper").contains("doc_hiding"), "a chain that says nothing asks it");
    assert!(!body(&defs, "doc_composition_lent_plain_upper").contains("doc_hiding"), "and one that says so does not");
    let said = |what: &str, src: &str, why: &str| {
        let err = refusal(what, src);
        assert!(err.contains("relation \"lent_plain\"") && err.contains(why), "{what}: {err}");
    };
    said("it lets in as well", &excepted.replacen("and lent)", "and (lent + lent_plain))", 1), "outside an exception");
    said("the relation lets somebody in", &with("without hidden", "(not hidden + hidden)", both), "lets somebody in");
    said("no such relation", &with("without hiding", "not hidden", both), "no relation of the object");
    let bracketed = "some r in rules_live prefix \"all.\" held rules_held (none s in rule_slots(rule) where role = \"bar\" (@slot(kind, \"hide\") and hidden))";
    said("a way in that nobody has without it", &with("without hidden", &format!("(not hidden + {bracketed})"), both), "inside brackets");
    said("asked of the session", &with("without hidden", "not @session(hidden)", both), "`@session`");
    let predicate = excepted.replacen("  permission view", "  permission seen = @within(estate) and hidden @rls predicate\n  permission view", 1)
        + "object note {\n  table notes\n  scoped estate\n  relation of: doc via object doc->seen on doc_id\n  permission add = @scoped and of @rls maps insert\n}\n";
    said("a predicate lets somebody in by it", &predicate, "lets somebody in");
    said("a composition", &with("without next_lent", "not hidden", both), "a composition");
}

#[test]
fn what_an_exception_is_asked_without_is_asked_by_a_rule_it_is_judged_by() {
    let staff = "@within(estate) and @claim(\"kind\", \"staff\")";
    let grant = "  relation shut: member via grant acl(resource_id, kind, principal_id, access) where resource_type = \"doc\"\n";
    let made = |without: &str, view: &str, require: &str, may_pass: &str| {
        let shut = if view.contains("shut") { grant } else { "" };
        let own = format!(
            "  relation hidden: doc_hiding via object doc_hiding->hides on id\n{shut}  relation lent_plain: member via composition doc_routes(below_id, above_id) where chain = \"lent\" slot field from param path trail along {HOPS} {without}\n  permission seen = @within(estate) and not hidden @rls predicate\n  permission may_pass = {may_pass} @rls predicate\n"
        );
        let hiding = "object doc_hiding {\n  table docs\n  scoped estate\n  permission hides = @within(estate) and @row(kind, \"kept\") @rls predicate\n}\nobject note {\n  table notes\n  scoped estate\n  relation of: doc via object doc->seen on doc_id\n  relation passed: doc via object doc->may_pass on doc_id\n  permission add = @scoped and (of + passed) @rls maps insert\n}\n";
        let mut src = spec("", &own) + hiding;
        for (from, to) in [
            ("and lent))) @rls maps select", format!("and lent))){view} @rls maps select")),
            ("where role = \"except\" (@slot(kind, \"lend\") and lent)", "where role = \"except\" (@slot(kind, \"lend\") and (lent + lent_plain))".to_string()),
            ("  require view = @within(estate) and ", format!("  require view = @within(estate){require} and ")),
        ] {
            assert_eq!(src.matches(from).count(), 1, "{from}: {src}");
            src = src.replace(from, &to);
        }
        src
    };
    let (any, kept) = ("", " and not hidden");
    let kept_there = format!("{staff}{kept}");
    let asking = format!("{ASKS} without hidden");
    for (what, src) in [
        ("the row's own permission asks it", made("without hidden", kept, any, staff)),
        ("the `require` alone asks it", made("without hidden", any, kept, staff)),
        ("the permission asks it, and what the chain asks at the far row does not", made(&asking, kept, any, staff)),
        ("the `require` that what the chain asks stands in place of", made(&asking, any, kept, &kept_there)),
    ] {
        let defs = compiled(&src).unwrap_or_else(|e| panic!("{what}: {e}\n{src}"));
        assert!(body(&defs, "doc_composition_lent_upper").contains("doc_hiding"), "{what}: a chain that says nothing asks it");
        assert!(!body(&defs, "doc_composition_lent_plain_upper").contains("doc_hiding"), "{what}: and one that says so does not");
    }
    for (what, src, why) in [
        ("another permission alone asks it", made("without hidden", any, any, staff), "no rule it judges a row by asks"),
        ("what the chain asks alone asks it", made(&asking, any, any, &kept_there), "\"hidden\", which may_pass alone asks"),
        ("a grant asked by its access", made("without shut", " and not shut:read", any, staff), "a grant that a rule asks by its access"),
    ] {
        let err = refusal(what, &src);
        assert!(err.contains("relation \"lent_plain\"") && err.contains(why), "{what}: {err}");
    }
}

const BARRED: &str = "exclusion barred {\n  table bars\n  scoped estate\n  covers what what_id\n  principal who who_id\n  access read stops_read\n  person member\n  kind \"member\" named\n}\n";
const OPEN: &str = "@within(estate) and @claim(\"act\", \"open\")";

/// A document kept from whom an exclusion names, whose own rule bars whoever reads what it is lent from, by `lent_plain`.
#[derive(Clone, Copy)]
struct Kept<'a> {
    /// What `lent_plain` says after its `path`.
    plain: &'a str,
    /// What `lent` says after its `path`.
    lent: &'a str,
    /// More of the document's own lines.
    own: &'a str,
    /// More objects.
    beside: &'a str,
}

impl Kept<'_> {
    fn spec(&self) -> String {
        let own = format!(
            "  excluded by barred covers \"doc\" id\n  relation lent_plain: member via composition doc_routes(below_id, above_id) where chain = \"lent\" slot field from param path trail along {HOPS} {}\n{}",
            self.plain, self.own
        );
        let mut src = spec(self.lent, &own);
        for (from, to) in [
            ("object doc {", format!("{BARRED}object doc {{")),
            ("  require view = @within(estate) and ", "  require view = not @excluded(barred, read) and @within(estate) and ".to_string()),
            ("where role = \"except\" (@slot(kind, \"lend\") and lent)", "where role = \"except\" (@slot(kind, \"lend\") and (lent + lent_plain))".to_string()),
        ] {
            assert_eq!(src.matches(from).count(), 1, "{from}: {src}");
            src = src.replace(from, &to);
        }
        src + self.beside
    }
}

/// What an exception asks at the far row, which follows the chain one step further by `next_plain` alone.
fn asked_plain(also: &str) -> String {
    format!(
        "  relation next_plain: member via composition doc_routes(below_id, above_id) where chain = \"next\" slot field from param without barred\n  permission may_bar = {OPEN} and {}{also} @rls predicate\n  unexcluded barred for may_bar \"only an exception asks it\"\n",
        org("next_plain")
    )
}

#[test]
fn an_exclusion_that_keeps_somebody_from_the_far_row_goes_on_barring_them() {
    let plain = Kept { plain: "without barred", lent: "", own: "", beside: "" };
    let defs = compiled(&plain.spec()).unwrap_or_else(|e| panic!("{e}\n{}", plain.spec()));
    assert!(body(&defs, "doc_composition_lent_upper").contains("docs_barred("), "a chain that says nothing asks the exclusion");
    assert!(!body(&defs, "doc_composition_lent_plain_upper").contains("docs_barred("), "and one that says so does not");

    let unnamed = Kept { plain: "without locked", ..plain };
    let err = refusal("no such exclusion", &unnamed.spec());
    assert!(err.contains("no relation of the object and no exclusion"), "{err}");
    let twice = Kept { own: "  relation barred: member via barred_id\n", ..plain };
    let err = refusal("a name of both", &twice.spec());
    assert!(err.contains("which is a relation of the object and an exclusion"), "{err}");
    let unasked = plain
        .spec()
        .replace("not @excluded(barred, read) and ", "")
        .replace("  permission view", "  unexcluded barred \"nobody is kept from it\"\n  permission view");
    let err = refusal("an exclusion no rule asks", &unasked);
    assert!(err.contains("\"barred\", which no rule it judges a row by asks"), "{err}");
}

#[test]
fn what_an_exception_asks_leaves_out_what_its_chain_is_asked_without_and_nothing_more() {
    let staff = "  permission may_bar = @within(estate) and @claim(\"kind\", \"staff\") @rls predicate\n  unexcluded barred for may_bar \"only an exception asks it\"\n";
    let asks = "asks may_bar for select without barred";
    let named = Kept { plain: asks, lent: "", own: staff, beside: "" };
    compiled(&named.spec()).unwrap_or_else(|e| panic!("{e}\n{}", named.spec()));
    let wider = "asks may_bar for select in place of `require view`, but may_bar admits a caller whom `require view` refuses";
    let guest = staff.replace("staff", "guest");
    for (what, src, whose) in [
        ("a chain that leaves nothing out", Kept { plain: "without barred", lent: "asks may_bar for select", ..named }, "relation lent "),
        ("another term left out", Kept { own: &guest, ..named }, "relation lent_plain "),
    ] {
        let err = refusal(what, &src.spec());
        assert!(err.contains(&format!("{whose}{wider}")), "{what}: {err}");
    }
}

#[test]
fn a_chain_for_exceptions_may_let_in_where_only_an_exception_asks() {
    let asks = "asks may_bar for select without barred";
    let own = asked_plain("");
    let steps = Kept { plain: asks, lent: "", own: &own, beside: "" };
    let defs = compiled(&steps.spec()).unwrap_or_else(|e| panic!("{e}\n{}", steps.spec()));
    let asked = body(&defs, "doc_passes_may_bar_for_select_upper");
    assert!(asked.contains("doc_composition_next_plain_upper(") && !asked.contains("docs_barred("), "{asked}");
    assert!(!body(&defs, "doc_composition_next_plain_upper").contains("docs_barred("), "one step further it is cut too");

    let shaped = asked_plain("").replace("and next_plain)", "and (next_lent + (@slot(role, \"require\") and next_plain)))");
    let own_exception = shaped.replace(
        "where role = \"except\" (@slot(kind, \"lend\") and (next_lent + (@slot(role, \"require\") and next_plain)))",
        "where role = \"except\" (@slot(kind, \"lend\") and next_lent)",
    );
    assert_ne!(own_exception, shaped);
    for (what, own) in [("the one shape in both", &shaped), ("its own exception by the ordinary step", &own_exception)] {
        let both = Kept { own, ..steps }.spec().replace("and (lent + lent_plain))", "and (lent + (@slot(role, \"except\") and lent_plain)))");
        compiled(&both).unwrap_or_else(|e| panic!("{what}: {e}\n{both}"));
    }
    let forgotten = own.replace("and next_plain)", "and next_lent)");
    let err = refusal("the step of the exception forgotten", &Kept { own: &forgotten, ..steps }.spec());
    assert!(err.contains("asks may_bar for select in place of `require view`, but may_bar admits a caller"), "{err}");

    let hop = |spec: String| spec.replace("slot field for select))))", "slot field for select)) and @required_at(doc_id, between)))");
    let between = own.clone()
        + "  relation barring: doc via object doc->may_bar on id\n  permission between = @within(estate) and barring @rls predicate\n  unexcluded barred for between \"only an exception asks it\"\n";
    let only_plain = |src: String| {
        let (before, after) = src.split_once("relation lent_plain:").expect("the chain of the exception");
        format!("{before}relation lent_plain:{}", hop(after.to_string()))
    };
    let at_a_hop = Kept { own: &between, ..steps };
    compiled(&only_plain(at_a_hop.spec())).unwrap_or_else(|e| panic!("asked at a hop, through a relation of its own: {e}"));

    let note = "object note {\n  table notes\n  scoped estate\n  relation of: doc via object doc->may_bar on doc_id\n  permission add = @scoped and of @rls maps insert\n}\n";
    let checked = own.clone() + "  check may_bar as doc_bars(id text)\n";
    let borrowed = own.clone() + "  relation barring: doc via object doc->may_bar on id\n";
    let lets_in = Kept { own: &borrowed, ..steps }.spec().replace("  require view = not", "  require view = (barring + @within(estate)) and not");
    let ruled = steps.spec().replace("lend\") and lent))) @rls maps select", "lend\") and (lent + next_plain)))) @rls maps select");
    for (what, src, by) in [
        ("another chain asks it", Kept { lent: "asks may_bar for select", ..steps }.spec(), "relation \"lent\" asks may_bar"),
        ("another chain asks it at a hop", hop(at_a_hop.spec()), "relation \"barring\" of object \"doc\" asks may_bar"),
        ("a check asks it", Kept { own: &checked, ..steps }.spec(), "asks may_bar"),
        ("another object borrows it", Kept { beside: note, ..steps }.spec(), "relation \"of\" of object \"note\" asks may_bar"),
        ("a rule of the object borrows it", lets_in, "relation \"barring\" of object \"doc\" asks may_bar"),
        ("a rule of the object follows the step itself", ruled, "outside an exception"),
    ] {
        let err = refusal(what, &src);
        assert!(err.contains("relation \"next_plain\" is asked `without`") && err.contains(by), "{what}: {err}");
    }
}

/// What an exception's far row and its hops are judged by, which follows `kin` by a chain for exceptions where a rule requires it.
fn judged_plain(required: &str) -> String {
    let chain = |name: &str, says: &str| {
        format!(
            "  relation {name}: member via composition doc_routes(below_id, above_id) where chain = \"kin\" slot field from param path trail along {HOPS} {says}\n"
        )
    };
    format!(
        "{}{}  permission view_plain = some r in rules_live prefix \"read.\" held rules_held (every s in rule_slots(rule) where role = \"require\" ((@slot(kind, \"edge\") and shared) + (@slot(kind, \"lend\") and (lent + lent_barring)) + (@slot(kind, \"kin\") and {required}))) @rls predicate\n  unexcluded barred for view_plain \"only an exception asks it\"\n",
        chain("kin", ""),
        chain("kin_plain", "without barred")
    ) + &chain("lent_barring", "without barred").replace("\"kin\"", "\"lent\"")
}

#[test]
fn a_chain_for_exceptions_judges_a_row_by_the_chains_for_exceptions_of_its_judge() {
    let judged = "followed for select judged by view_plain asks may_bar for select without barred";
    let judged_plain = |required: &str| {
        judged_plain(required)
            + "  permission may_bar = @within(estate) and @claim(\"kind\", \"staff\") @rls predicate\n  unexcluded barred for may_bar \"only an exception asks it\"\n"
    };
    let own = judged_plain("(kin + kin_plain)");
    let kept = Kept { plain: judged, lent: "", own: &own, beside: "" };
    // The rule that reads names the other chain too, so that it is followed at a far row at all.
    let read = |src: String| {
        let from = "(@slot(kind, \"lend\") and lent))) @rls maps select";
        assert_eq!(src.matches(from).count(), 1, "{src}");
        src.replace(from, "(@slot(kind, \"lend\") and lent) + (@slot(kind, \"kin\") and kin))) @rls maps select")
    };
    let defs = compiled(&read(kept.spec())).unwrap_or_else(|e| panic!("{e}\n{}", read(kept.spec())));
    let upper = body(&defs, "doc_composition_lent_plain_upper");
    let asked = upper.matches("doc_composition_kin_plain_upper(").count();
    assert!(asked >= 2, "the far row and each hop follow the other chain without the exclusion, not {asked} of them:\n{upper}");
    assert!(!upper.contains("docs_barred("), "{upper}");
    let shown = judged.replace("judged by view_plain ", "");
    let own = judged_plain("kin") + "  relation barring: doc via object doc->view_plain on id\n";
    let shown = read(Kept { plain: &shown, own: &own, ..kept }.spec().replace(" + lent_barring", "").replace("(kin + kin_plain)", "kin"));
    let shown = shown.replace("  relation lent_barring:", "  relation unused:");
    let defs = compiled(&shown).unwrap_or_else(|e| panic!("{e}\n{shown}"));
    assert!(!body(&defs, "doc_composition_lent_plain_upper").contains("doc_composition_kin_plain"), "without a judge it asks the chain that is shown");

    let note = "object note {\n  table notes\n  scoped estate\n  relation of: doc via object doc->view_plain on doc_id\n  permission add = @scoped and of @rls maps insert\n}\n";
    let own_wider = judged_plain("kin").replace(" + lent_barring", "").replace("held rules_held (every", "held rules_held (shared + every");
    let checked = own.replace("  relation barring: doc via object doc->view_plain on id\n", "  check view_plain as doc_bars(id text)\n");
    for (what, src, want) in [
        (
            "a chain asked without nothing",
            read(Kept { plain: "followed for select judged by view_plain asks may_bar for select", ..kept }.spec()),
            "is judged by view_plain for reading, but is asked `without` nothing",
        ),
        ("another object borrows the judge", read(Kept { beside: note, ..kept }.spec()), "relation \"of\" of object \"note\" asks view_plain"),
        (
            "a judge that is wider by a word of its own",
            read(Kept { own: &own_wider, beside: note, ..kept }.spec()),
            "asks view_plain too: only what an exception follows may",
        ),
        ("a check asks the judge", read(Kept { own: &checked, ..kept }.spec()), "asks view_plain too: only what an exception follows may"),
        (
            "the chain followed outside an exception",
            read(kept.spec())
                .replace("and lent) + (@slot(kind, \"kin\") and kin))) @rls maps", "and (lent + lent_plain)) + (@slot(kind, \"kin\") and kin))) @rls maps"),
            "outside an exception",
        ),
    ] {
        let err = refusal(what, &src);
        assert!(err.contains(want), "{what}: {err}");
    }

    let gone = "  permission drop = some r in rules_live prefix \"drop.\" held rules_held (every s in rule_slots(rule) where role = \"require\" ((@slot(kind, \"edge\") and shared) + (@slot(kind, \"lend\") and dropped)) and none s in rule_slots(rule) where role = \"except\" (@slot(kind, \"lend\") and (dropped + dropped_plain))) @rls maps delete blind\n  require drop = not @excluded(barred, read) and @within(estate)\n  permission drop_plain = some r in rules_live prefix \"drop.\" held rules_held (every s in rule_slots(rule) where role = \"require\" ((@slot(kind, \"edge\") and shared) + (@slot(kind, \"lend\") and (dropped + dropped_plain))) and none s in rule_slots(rule) where role = \"except\" (@slot(kind, \"lend\") and dropped)) @rls predicate\n  unexcluded barred for drop_plain \"only an exception asks it\"\n  permission may_drop = @within(estate) @rls predicate\n  unexcluded barred for may_drop \"only an exception asks it\"\n";
    let chain = |name: &str, says: &str| {
        let hops = HOPS.replace("for select", "for delete");
        format!("  relation {name}: member via composition doc_routes(below_id, above_id) where chain = \"drop\" slot field from param path trail along {hops} followed for delete {says}\n").replace(if says.is_empty() { " followed for delete " } else { "\0" }, "")
    };
    let own = chain("dropped", "") + &chain("dropped_plain", "judged by drop_plain asks may_drop for delete without barred") + gone;
    let deletes = Kept { plain: "without barred", lent: "", own: &own, beside: "" };
    let defs = compiled(&deletes.spec()).unwrap_or_else(|e| panic!("{e}\n{}", deletes.spec()));
    let upper = body(&defs, "doc_composition_dropped_plain_upper");
    assert!(!upper.contains("docs_barred("), "a delete's exception is judged so too, in a rule of its own:\n{upper}");
}

#[test]
fn a_chain_for_exceptions_is_compared_with_one_for_exceptions() {
    let both = |ordinary: &str, plain: &str| {
        org(ordinary).replace(
            &format!("where role = \"except\" (@slot(kind, \"lend\") and {ordinary})"),
            &format!("where role = \"except\" (@slot(kind, \"lend\") and ({ordinary} + {plain}))"),
        )
    };
    let own = |without: &str, rule: &str| {
        format!(
            "  relation next_plain: member via composition doc_routes(below_id, above_id) where chain = \"next\" slot field from param {without}\n  permission may_pass = {OPEN} and {rule} @rls predicate\n  require may_pass = not @excluded(barred, read)\n"
        )
    };
    let two = own("without barred", &both("next_lent", "next_plain"));
    let kept = Kept { plain: "without barred", lent: ASKS, own: &two, beside: "" };
    compiled(&kept.spec()).unwrap_or_else(|e| panic!("{e}\n{}", kept.spec()));

    let forgotten = own("without barred", &both("next_plain", "next_lent"));
    let one = two.replace("(next_lent + next_plain)", "next_lent");
    let hidden = "  relation hidden: doc_hiding via object doc_hiding->hides on id\n";
    let hiding = "object doc_hiding {\n  table docs\n  scoped estate\n  unexcluded barred \"it says only what hides a document\"\n  permission hides = @within(estate) and @row(kind, \"kept\") @rls predicate\n}\n";
    let fewer = two.clone() + hidden;
    let fewer = Kept { plain: "without barred, hidden", own: &fewer, beside: hiding, ..kept }
        .spec()
        .replace("lent))) @rls maps select", "lent))) and not hidden @rls maps select");
    for (what, src, want) in [
        ("the exception without its own chain", Kept { own: &one, ..kept }.spec(), "admits a caller whom `require view` refuses"),
        ("the chain of the exception where it lets in", Kept { own: &forgotten, ..kept }.spec(), "outside an exception"),
        ("a chain that leaves out less", fewer, "admits a caller whom `require view` refuses"),
    ] {
        let err = refusal(what, &src);
        assert!(err.contains(want), "{what}: {err}");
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
