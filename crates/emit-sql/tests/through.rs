use demesne_emit_sql::{GenFn, Sql};

const HEAD: &str = "topology { level estate }\nsubject member { anchor estate; reach self; identifies sub; roles none }\n";
const WINDOW: &str = "through lent window by made timestamptz descending, id text";

fn spec(projection: &str) -> String {
    format!(
        "{HEAD}object doc {{\n  table docs\n  scoped estate\n  relation owner: member via owner_id\n  relation lent: member via composition doc_routes(below_id, above_id) where chain = \"lent\"\n  permission view = @scoped and (owner + lent) @rls maps select\n{projection}\n}}\n"
    )
}

fn projection(head: &str) -> String {
    spec(&format!("  projection {head} = @kind(\"member\") and @row(alone, \"true\")"))
}

fn compiled(src: &str) -> Result<Vec<GenFn>, String> {
    let s = demesne_syntax::parse(src).map_err(|e| e.to_string())?;
    demesne_emit_sql::validate(&s).map_err(|e| e.to_string())?;
    Sql::new(&s).emit_definers().map_err(|e| e.to_string())
}

fn made(defs: &[GenFn], name: &str) -> GenFn {
    defs.iter().find(|d| d.name == name).unwrap_or_else(|| panic!("no {name} among {:?}", defs.iter().map(|d| &d.name).collect::<Vec<_>>())).clone()
}

#[test]
fn a_window_is_taken_by_the_rule_before_a_far_row_is_judged_in_each_order() {
    let src = projection(&format!("lent_ids(id text) given (shelf text) where shelf_id = shelf {WINDOW}"));
    let defs = compiled(&src).unwrap_or_else(|e| panic!("{e}\n{src}"));
    let (forwards, back) = (made(&defs, "lent_ids"), made(&defs, "lent_ids_back"));
    for f in [&forwards, &back] {
        assert_eq!(f.sig(), "p_shelf text, p_from_made timestamptz, p_from_id text, p_most integer");
        assert_eq!(f.returns, "TABLE(ids text[], far_ids text[], ended boolean, stopped_made timestamptz, stopped_id text)");
        let (looked, rest) = f.body.split_once("demesne_routes AS").expect("the rows looked at, then their routes");
        for kept in ["docs.shelf_id = p_shelf", "estate_id = ", "alone = 'true'", "LIMIT p_most"] {
            assert_eq!(looked.matches(kept).count(), 2, "{kept}, from the start and from a place:\n{looked}");
        }
        assert!(!looked.contains("doc_routes") && rest.contains("doc_routes e ON e.below_id = l.demesne_child AND e.chain = 'lent'"), "{}", f.body);
        assert!(rest.contains("(owner_id = (SELECT"), "the far row is asked the object's own rule:\n{rest}");
    }
    for (f, order, place) in [
        (
            &forwards,
            "ORDER BY docs.made DESC, docs.id LIMIT",
            "docs.made <= p_from_made AND (docs.made < p_from_made OR (docs.made = p_from_made AND (docs.id > p_from_id)))",
        ),
        (
            &back,
            "ORDER BY docs.made, docs.id DESC LIMIT",
            "docs.made >= p_from_made AND (docs.made > p_from_made OR (docs.made = p_from_made AND (docs.id < p_from_id)))",
        ),
    ] {
        assert!(f.body.contains(order) && f.body.contains(place), "{}", f.body);
    }
}

#[test]
fn a_window_that_runs_one_way_goes_on_by_comparing_the_whole_place() {
    let defs = compiled(&projection("lent_ids(id text) through lent window by made timestamptz, id text")).unwrap_or_else(|e| panic!("{e}"));
    let (forwards, back) = (made(&defs, "lent_ids"), made(&defs, "lent_ids_back"));
    assert!(forwards.body.contains("(docs.made, docs.id) > (p_from_made, p_from_id)") && forwards.body.contains("ORDER BY docs.made, docs.id LIMIT"));
    assert!(back.body.contains("(docs.made, docs.id) < (p_from_made, p_from_id)") && back.body.contains("ORDER BY docs.made DESC, docs.id DESC LIMIT"));
}

#[test]
fn a_sample_answers_one_word_of_its_first_rows_by_the_key() {
    let defs = compiled(&projection("lent_word(id text) through lent sample 200")).unwrap_or_else(|e| panic!("{e}"));
    let word = made(&defs, "lent_word");
    assert_eq!((word.sig().as_str(), word.returns.as_str()), ("", "text"));
    assert!(word.body.contains("ORDER BY docs.id LIMIT 200") && word.body.contains("< 200 THEN 'few'"), "{}", word.body);
    assert!(!defs.iter().any(|d| d.name == "lent_word_back"), "a sample has one order");
}

#[test]
fn what_a_projection_through_a_chain_can_t_be_is_refused() {
    let listed = |with: &str| {
        let own = projection(&format!("lent_ids(id text) {WINDOW}"));
        own.replacen("\n}\n", &format!("\n  projection theirs(id text) = @kind(\"member\") and {with}\n}}\n"), 1)
    };
    for (what, src, want) in [
        ("a relation nobody declares", projection("ids(id text) through stranger sample 5"), "goes through \"stranger\", which the object doesn't declare"),
        (
            "a relation that is no chain",
            projection("ids(id text) through owner sample 5"),
            "goes through \"owner\", which is no `via composition` or `via object` of the object",
        ),
        ("a column beside the key", projection("ids(id text, label text) through lent sample 5"), "so it returns \"id\" and nothing else"),
        ("the key by another name", projection("ids(id text as doc) through lent sample 5"), "so it returns \"id\" and nothing else"),
        ("no key in the order", projection("ids(id text) through lent window by made timestamptz"), "takes a window that doesn't end by \"id\""),
        (
            "no key in the order, by a column of its type",
            projection("ids(id text) through lent window by made timestamptz, shelf_id text"),
            "takes a window that doesn't end by \"id\"",
        ),
        ("a key of another type", projection("ids(id text) through lent window by made timestamptz, id uuid"), "takes a window that doesn't end by \"id\""),
        ("one column twice", projection("ids(id text) through lent window by id text, id text"), "takes its window by \"id\" twice"),
        ("an unknown type", projection("ids(id text) through lent window by made moment, id text"), "of unsupported type \"moment\""),
        (
            "a value by the window's name",
            projection("ids(id text) given (most text) where shelf_id = most through lent window by id text"),
            "the name of a parameter its window has",
        ),
        ("a sample of nothing", projection("ids(id text) through lent sample 0"), "looks at a sample of no rows"),
        ("a listing of candidates", listed("@listed(lent_ids, id)"), "goes through a chain"),
        ("the other order's name, taken", listed("owner").replace("theirs", "lent_ids_back"), "lent_ids_back"),
    ] {
        let err = compiled(&src).map(|_| ()).expect_err(what);
        assert!(err.contains(want), "{what}: {err}");
    }
    for src in ["ids(id text) through lent", "ids(id text) through lent window made timestamptz", "ids(id text) through lent sample"] {
        demesne_syntax::parse(&projection(src)).expect_err(src);
    }
}

#[test]
fn a_function_whose_name_postgres_would_cut_is_refused_in_either_order() {
    let named = |bytes: usize, rest: &str| compiled(&projection(&format!("{}(id text) {rest}", "n".repeat(bytes))));
    let defs = named(58, WINDOW).unwrap_or_else(|e| panic!("58 bytes, and 63 with `_back`, are kept whole: {e}"));
    assert_eq!((made(&defs, &"n".repeat(58)).name.len(), made(&defs, &format!("{}_back", "n".repeat(58))).name.len()), (58, 63));
    for (bytes, cut) in [(59, 64), (63, 68)] {
        let refused = named(bytes, WINDOW).expect_err("a window whose second name is cut");
        assert!(refused.contains(&format!("_back\", whose name is {cut} bytes, and Postgres cuts one at 63")), "{bytes}: {refused}");
        assert!(!refused.contains(&format!("whose name is {bytes} bytes")), "its first name is kept whole: {refused}");
    }
    let both = named(64, WINDOW).expect_err("a name that is cut itself");
    assert!(both.contains("whose name is 64 bytes") && both.contains("whose name is 69 bytes"), "{both}");
    named(63, "through lent sample 20").unwrap_or_else(|e| panic!("a sample makes one function, whose name is kept whole: {e}"));
    named(64, "through lent sample 20").expect_err("a sample whose name is cut");
    named(63, "").unwrap_or_else(|e| panic!("a plain projection's name is kept whole: {e}"));
    named(64, "").expect_err("a plain projection whose name is cut");
}

const KEYED: &str = "ids_by_key(doc_id text) given (field text) where field_id = field through doc window by key bytea, doc_id text";

fn keyed(projection: &str) -> String {
    let docs = spec("");
    format!(
        "{docs}object doc_key {{\n  table doc_keys\n  pk (doc_id, field_id)\n  scoped estate\n  relation doc: member via object doc->view on doc_id\n  permission view = @scoped and doc @rls maps select\n  projection {projection} = @kind(\"member\") and @within(estate)\n}}\n"
    )
}

#[test]
fn a_window_through_a_borrow_looks_first_and_judges_what_it_looked_at_together() {
    let src = keyed(KEYED);
    let defs = compiled(&src).unwrap_or_else(|e| panic!("{e}\n{src}"));
    for (name, order, answered, past) in [
        ("ids_by_key", "ORDER BY doc_keys.key, doc_keys.doc_id LIMIT p_most", "ORDER BY l.demesne_by_0, l.demesne_by_1)", ">"),
        ("ids_by_key_back", "ORDER BY doc_keys.key DESC, doc_keys.doc_id DESC LIMIT p_most", "ORDER BY l.demesne_by_0 DESC, l.demesne_by_1 DESC)", "<"),
    ] {
        let f = made(&defs, name);
        assert_eq!(f.sig(), "p_field text, p_from_key bytea, p_from_doc_id text, p_most integer");
        assert_eq!(f.returns, "TABLE(ids text[], ended boolean, stopped_key bytea, stopped_doc_id text)");
        let (looked, rest) = f.body.split_once("demesne_shown(demesne_row) AS").expect("the rows looked at, then those shown");
        assert_eq!(looked.matches("LIMIT p_most").count(), 2, "{looked}");
        assert!(looked.contains(order) && looked.contains(&format!("(doc_keys.key, doc_keys.doc_id) {past} (p_from_key, p_from_doc_id)")), "{looked}");
        assert!(!looked.contains("FROM docs") && !looked.contains("doc_can_view"), "no document is judged before the keys are taken:\n{looked}");
        assert!(rest.contains("docs.id = ANY(ARRAY(SELECT l.demesne_row FROM demesne_looked l))") && rest.contains("owner_id"), "{rest}");
        assert!(rest.contains("doc_composition_lent_among") && rest.contains(answered), "{rest}");
    }
}

#[test]
fn what_a_window_through_a_borrow_can_t_be_is_refused() {
    for (what, projection, want) in [
        ("a part of the key left open", KEYED.replace(" given (field text) where field_id = field", ""), "with the key's \"field_id\" open"),
        ("a sample", "ids(doc_id text) given (field text) where field_id = field through doc sample 5".into(), "which only a window is taken through"),
        ("another column", KEYED.replace("(doc_id text)", "(field_id text)"), "so it returns \"doc_id\" and nothing else"),
        ("the borrowed key not last", KEYED.replace("key bytea, doc_id text", "doc_id text, key bytea"), "doesn't end by \"doc_id\""),
    ] {
        let err = compiled(&keyed(&projection)).map(|_| ()).expect_err(what);
        assert!(err.contains(want), "{what}: {err}");
    }
    let loose = keyed(KEYED).replace("  pk (doc_id, field_id)\n", "");
    let err = compiled(&loose).map(|_| ()).expect_err("a borrow on a column that is no part of the key");
    assert!(err.contains("\"doc_id\" is no column of the object's key"), "{err}");
}

/// A set leaves a row out by saying nothing of it, so it may be asked only where leaving out refuses.
#[test]
fn a_set_is_asked_only_where_a_row_it_leaves_out_is_refused() {
    const REQUIRE: &str = "every s in rule_slots(rule) where role = \"require\" (@slot(kind, \"lend\") and lent)";
    const EXCEPT: &str = "none s in rule_slots(rule) where role = \"except\" (@slot(kind, \"lend\") and lent)";
    let asked = |rule: &str| {
        let src = keyed(KEYED)
            .replace("chain = \"lent\"", "chain = \"lent\" slot field from param")
            .replace("@scoped and (owner + lent)", &format!("@scoped and some r in rules_live held rules_held ({rule})"));
        let defs = compiled(&src).unwrap_or_else(|e| panic!("{e}\n{src}"));
        made(&defs, "ids_by_key").body
    };
    for (what, rule, sets, alone) in [
        ("what a rule requires", REQUIRE.to_owned(), 1, 0),
        ("what a rule excepts", format!("owner and {EXCEPT}"), 0, 1),
        ("both", format!("{REQUIRE} and {EXCEPT}"), 1, 1),
    ] {
        let body = asked(&rule);
        assert_eq!(
            (
                body.matches("IN (SELECT s.demesne_row, s.demesne_slot FROM doc_composition_lent_among s)").count(),
                body.matches("doc_composition_lent_upper(").count()
            ),
            (sets, alone),
            "{what}:\n{body}"
        );
    }
}

/// The many-row form of a chain for exceptions is cut as its one-row form is, whether or not an answer rests on it.
#[test]
fn a_set_asked_of_a_chain_for_exceptions_leaves_out_what_the_chain_does() {
    let hiding = "  relation locked: member via locked_id\n";
    let src = keyed(KEYED)
        .replace("chain = \"lent\"\n", &format!("chain = \"lent\" slot field from param\n  relation lent_plain: member via composition doc_routes(below_id, above_id) where chain = \"lent\" slot field from param without locked\n{hiding}"))
        .replace(
            "@scoped and (owner + lent)",
            "@scoped and not locked and (owner + some r in rules_live held rules_held (every s in rule_slots(rule) where role = \"require\" (@slot(kind, \"lend\") and (lent + (@slot(role, \"except\") and lent_plain))) and none s in rule_slots(rule) where role = \"except\" (@slot(kind, \"lend\") and (lent + (@slot(role, \"except\") and lent_plain)))))",
        );
    let defs = compiled(&src).unwrap_or_else(|e| panic!("{e}\n{src}"));
    let (whole, cut) = (made(&defs, "doc_composition_lent_among"), made(&defs, "doc_composition_lent_plain_among"));
    assert!(cut.body.contains("owner_id"), "{}", cut.body);
    assert!(whole.body.contains("locked_id") && !cut.body.contains("locked_id"), "{}", cut.body);
}
