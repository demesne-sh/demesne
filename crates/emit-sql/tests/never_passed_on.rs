const HEAD: &str = "topology { level estate }\nsubject member { anchor estate; reach self; identifies sub; roles none }\n";
const PART: &str = "  relation part: member via composition doc_parts(part_id, whole_id)\n";
const OPENED: &str = "  relation opened: member via opened_for never passed on\n";

fn doc(clauses: &str) -> String {
    format!("{HEAD}object doc {{\n  table docs\n  scoped estate\n  relation owner: member via owner_id\n{clauses}}}\n")
}

fn refusal(src: &str) -> Option<String> {
    let s = match demesne_syntax::parse(src) {
        Ok(s) => s,
        Err(e) => return Some(e.to_string()),
    };
    demesne_emit_sql::validate(&s).err().map(|e| e.to_string())
}

fn definers(src: &str) -> String {
    let s = demesne_syntax::parse(src).unwrap_or_else(|e| panic!("{e}\n{src}"));
    demesne_emit_sql::definers_sql(&demesne_emit_sql::Sql::new(&s).emit_definers().unwrap_or_else(|e| panic!("{e}\n{src}")))
}

#[test]
fn a_hop_asks_the_rule_without_the_relation_and_the_row_asks_it_whole() {
    let view = "  permission view = owner + opened + part @rls maps select\n";
    let marked = doc(&format!("{PART}{OPENED}{view}"));
    assert_eq!(refusal(&marked), None);
    let s = demesne_syntax::parse(&marked).expect("parses");
    let rls = demesne_emit_sql::Sql::new(&s).emit_rls().expect("the policies compile");
    assert!(rls.policies.iter().any(|p| p.using.contains("opened_for")), "the row's own rule asks it");
    assert!(!definers(&marked).contains("opened_for"), "{}", definers(&marked));

    let unmarked = marked.replace(" never passed on", "");
    assert!(definers(&unmarked).contains("opened_for"), "a hop asks a relation that isn't marked");
    let never_there = unmarked.replace("  relation opened: member via opened_for\n", "").replace(" + opened", "");
    assert_eq!(definers(&marked), definers(&never_there), "at a hop the rule is the one without the relation");
}

#[test]
fn beside_another_term_it_answers_no_and_a_rule_split_in_two_asks_it_in_neither_part() {
    let beside = doc(&format!("{PART}{OPENED}  permission view = owner + (@row(kind, \"open\") and opened) + part @rls maps select\n"));
    let without = beside.replace(OPENED, "").replace(" + (@row(kind, \"open\") and opened)", "");
    assert_eq!(definers(&beside), definers(&without), "the whole `and` goes with it, and what stood beside it lets nobody in");

    let ways: Vec<String> = (0..60).map(|n| format!("@claim(\"act\", \"a{n}\")")).collect();
    let long = |last: &str| doc(&format!("{PART}{OPENED}  permission view = owner + {}{last} + part @rls maps select\n", ways.join(" + ")));
    let marked = definers(&long(" + opened"));
    assert!(marked.contains("doc_view_rest"), "a long rule is asked in two parts at a hop: {marked}");
    assert!(!marked.contains("opened_for"), "{marked}");
    assert!(definers(&long(" + opened").replace(" never passed on", "")).contains("opened_for"), "unmarked, it is asked");
}

#[test]
fn only_the_words_themselves_are_taken() {
    let words =
        |words: &str| refusal(&doc(&format!("{PART}{}  permission view = owner + opened + part @rls maps select\n", OPENED.replace("never passed on", words))));
    assert_eq!(words("never passed on"), None);
    for other in ["never", "never passed", "never at a hop", "never on", "passed on"] {
        assert!(words(other).is_some(), "`{other}` is taken: it could mean less than the rule was written for");
    }
}

#[test]
fn a_mark_that_would_let_somebody_in_or_do_nothing_is_refused() {
    let with = |clauses: &str| doc(&format!("{PART}{OPENED}{clauses}"));
    let slotted = "  nested 0\n  relation lent: member via composition doc_routes(below_id, above_id) slot field from param path trail along (every h in trail_hops(trail) (@slot(kind, \"live\"))) asks may_pass for select\n  permission view = some r in rules_live prefix \"read.\" held rules_held (every s in rule_slots(rule) where role = \"require\" nonempty (@slot(kind, \"lend\") and lent)) @rls maps select\n";
    let cases = [
        ("a `not`", with("  permission view = (owner and not opened) + part @rls maps select\n"), "asks it under a `not`"),
        ("a `not` in the `require`", with("  permission view = owner + part @rls maps select\n  require view = not opened\n"), "asks it under a `not`"),
        (
            "brackets",
            with("  permission view = part + some r in rules_live prefix \"read.\" held rules_held (opened) @rls maps select\n"),
            "asks it inside brackets",
        ),
        (
            "a permission a hop asks by name",
            with(&format!("{slotted}  require view = opened\n  permission may_pass = opened @rls predicate\n")),
            "a hop asks may_pass by name",
        ),
        ("no composition", doc(&format!("{OPENED}  permission view = owner + opened @rls maps select\n")), "no hop reaches the object"),
        (
            "a composition",
            doc(&format!("{}  permission view = owner + part @rls maps select\n", PART.replace('\n', " never passed on\n"))),
            "it is a composition",
        ),
    ];
    for (what, src, why) in cases {
        let refused = refusal(&src).unwrap_or_else(|| panic!("{what} is taken: {src}"));
        assert!(refused.contains("never passed on") && refused.contains(why), "{what}: {refused}");
    }
}

const LENDER: &str = "  relation opened: member via opened_for never passed on\n  permission view = owner + opened @rls maps select\n  permission edit = owner + opened @rls maps update\n";

fn beside(relation: &str, rule: &str) -> String {
    format!(
        "{}object page {{\n  table pages\n  scoped estate\n  relation on_doc: doc via object {relation} on doc_id\n  permission view = {rule} @rls maps select\n}}\n",
        doc(LENDER)
    )
}

fn of_the_page(src: &str) -> String {
    let s = demesne_syntax::parse(src).expect("parses");
    let rls = demesne_emit_sql::Sql::new(&s).emit_rls().expect("the policies compile");
    rls.policies.iter().find(|p| p.table.ends_with("pages")).expect("the page's own rule").using.clone()
}

#[test]
fn another_object_asks_the_rule_without_the_relation_unless_it_says_with_the_marked() {
    for lent in ["doc->view", "doc->edit", "doc admits select"] {
        let shut = beside(lent, "@scoped and on_doc");
        assert_eq!(refusal(&shut), None, "{lent}");
        assert!(!definers(&shut).contains("opened_for"), "{lent}: {}", definers(&shut));
        let page = of_the_page(&shut);
        assert!(!page.contains("demesne_borrowed") && !page.contains("opened_for"), "{lent}: the row's own rule would lend the opening: {page}");
        assert!(definers(&shut).contains("(owner_id = "), "{lent}: the other ways in are asked as before: {}", definers(&shut));

        let open = beside(&format!("{lent} with the marked"), "@scoped and on_doc");
        assert_eq!(refusal(&open), None, "{lent}");
        let page = of_the_page(&open);
        let by_the_rows_own_rule = page.contains("docs AS demesne_borrowed") && !definers(&open).contains("doc_can_view(");
        let by_a_function = page.contains("_with_the_marked(") && definers(&open).contains("opened_for");
        assert!(by_the_rows_own_rule || by_a_function, "{lent}: {}\n{}", page, definers(&open));
    }
}

#[test]
fn a_grant_table_asks_who_may_edit_without_the_relation() {
    let store = |mark: &str| {
        let lender = LENDER.replace(" never passed on", mark);
        let granted = "  relation grantee: member via grant acl(resource_id, kind, principal_id, access) where resource_type = \"doc\"\n";
        let grants = "object acl_row {\n  table acl\n  scoped estate\n  permission create = @store_manage @rls maps insert\n}\n";
        format!("{}{grants}", doc(&format!("{granted}{lender}")))
    };
    assert!(definers(&store("")).contains("opened_for"), "unmarked, whoever opened the row to edit it may share it");
    let src = store(" never passed on");
    let made = demesne_emit_sql::Sql::new(&demesne_syntax::parse(&src).expect("parses")).emit_definers().expect("the definers compile");
    let asks: Vec<&str> = made.iter().filter(|f| f.body.contains("opened_for")).map(|f| f.name.as_str()).collect();
    assert_eq!(asks, ["docs_accessors", "docs_admits", "docs_accessors_shown"], "only what answers for the row itself");
    assert!(made.iter().any(|f| f.name == "acl_manage" && f.body.contains("doc_can_edit(")), "{src}");
}

#[test]
fn every_object_that_passes_the_marked_on_is_told_in_one_list() {
    let told = |src: &str| -> Vec<String> {
        let s = demesne_syntax::parse(src).expect("parses");
        demesne_emit_sql::validate_warnings(&s).iter().map(ToString::to_string).filter(|w| w.contains("passes on")).collect()
    };
    assert_eq!(told(&beside("doc->view", "@scoped and on_doc")), [] as [String; 0]);
    let list = told(&beside("doc->view with the marked", "@scoped and on_doc"));
    assert_eq!(list.len(), 1, "{list:?}");
    assert!(list[0].contains("object \"page\"") && list[0].contains("\"doc\"") && list[0].ends_with(": opened"), "{list:?}");
}

#[test]
fn a_borrow_that_would_let_in_by_leaving_the_relation_out_is_refused() {
    let barred = refusal(&beside("doc->view", "@scoped and not on_doc")).expect("whoever opened the row would pass the `not`");
    assert!(barred.contains("under a `not`") && barred.contains("with the marked"), "{barred}");
    assert_eq!(refusal(&beside("doc->view with the marked", "@scoped and not on_doc")), None);
    let idle = beside("doc->view with the marked", "@scoped and on_doc").replace(" never passed on", "");
    assert!(refusal(&idle).expect("nothing is marked").contains("marks no relation"));
}

#[test]
fn a_write_a_hop_admits_is_held_against_the_read_as_the_hop_asks_it() {
    let rules = "  relation keeper: member via keeper_id KEEPER\n  relation keeping: member via keeper_id\n  permission view = owner + keeper + part @rls maps select\n  permission edit = owner + keeping + part @rls maps update\n";
    let with = |mark: &str| doc(&format!("{PART}{}", rules.replace(" KEEPER", mark)));
    assert_eq!(refusal(&with("")), None, "whoever keeps the whole reads and edits its parts");
    let hidden = refusal(&with(" never passed on")).expect("the keeper of the whole would edit parts they can't read");
    assert!(hidden.contains("permission doc.edit maps update") && hidden.contains("`keeping`"), "{hidden}");
}

#[test]
fn a_listing_of_a_projection_that_asks_the_relation_is_refused_wherever_it_is_asked() {
    let told = |asks: &str, mark: &str, rule: &str| {
        let opened = OPENED.replace(" never passed on", mark);
        let lists = doc(&format!("{PART}{opened}  permission view = owner + opened + part @rls maps select\n  projection docs_shown(id text) = {asks}\n"));
        refusal(&format!("{lists}object note {{\n  table notes\n  scoped estate\n{rule}}}\n"))
    };
    let view = "  permission view = @scoped and @listed(docs_shown, doc_id) @rls maps select\n";
    let plain = "  permission view = @scoped @rls maps select\n";
    let elsewhere = format!("{plain}  projection notes_shown(id text) = @within(estate) and @listed(docs_shown, doc_id)\n");
    let required = format!("{plain}  require view = @listed(docs_shown, doc_id)\n");
    let marked = " never passed on";
    for rule in [view, &elsewhere, &required] {
        for asks in ["@within(estate) and opened", "owner + (@row(kind, \"open\") and opened)"] {
            let why = told(asks, marked, rule).unwrap_or_else(|| panic!("taken: {asks}, {rule}"));
            assert!(why.contains("asks \"opened\", which \"doc\" marks `never passed on`"), "{why}");
            assert_eq!(told(asks, "", rule), None, "an unmarked relation is listed");
        }
        assert_eq!(told("@within(estate) and owner", marked, rule), None, "a projection that leaves it out is listed");
    }
    assert_eq!(told("@within(estate) and opened", marked, plain), None, "a caller may ask the projection itself");
    let in_brackets = told("@within(estate) and some r in tags (@element prefix \"a\" and opened)", marked, view);
    assert!(in_brackets.is_some_and(|why| why.contains("opened")), "brackets hide nothing");
}

#[test]
fn a_listing_of_a_projection_that_borrows_the_rule_asks_it_without_the_relation() {
    let lent = |marked: &str| {
        let page = format!(
            "object page {{\n  table pages\n  scoped estate\n  relation on_doc: doc via object doc->view{marked} on doc_id\n  permission view = @scoped @rls maps select\n  projection pages_shown(id text) = @within(estate) and on_doc\n}}\n"
        );
        let note = "object note {\n  table notes\n  scoped estate\n  permission view = @scoped and @listed(pages_shown, page_id) @rls maps select\n}\n";
        let src = format!("{}{page}{note}", doc(LENDER));
        assert_eq!(refusal(&src), None);
        definers(&src)
    };
    assert!(!lent("").contains("opened_for"), "the borrow answers no for it");
    assert!(lent(" with the marked").contains("opened_for"), "unless it says it passes it on");
}

#[test]
fn a_borrow_of_a_permission_that_only_the_relation_gives_is_refused() {
    let src = |lender: &str, relation: &str| beside(relation, "@scoped and on_doc").replace(LENDER, lender);
    let plain = "  relation opened: member via opened_for never passed on\n";
    let arm = "  admit select = @within(estate) and @row(kind, \"open\")\n";
    for only in [
        "  permission view = opened @rls maps select\n".to_owned(),
        "  permission view = owner @rls maps select\n  require view = opened\n".to_owned(),
        "  permission view = owner @rls maps select\n  require view = opened and @within(estate)\n".to_owned(),
        format!("  permission view = owner @rls maps select\n  require view = opened\n{arm}"),
    ] {
        for lent in ["doc->view", "doc admits select"] {
            let why = refusal(&src(&format!("{plain}{only}"), lent)).unwrap_or_else(|| panic!("taken: {lent}, {only}"));
            assert!(why.contains("nobody gets \"view\" of \"doc\""), "{lent}, {only}: {why}");
            assert_eq!(refusal(&src(&format!("{plain}{only}"), &format!("{lent} with the marked"))), None, "{lent}, {only}");
            let other = only.replace("= opened", "= (owner + opened)");
            assert_eq!(refusal(&src(&format!("{plain}{other}"), lent)), None, "{lent}, {other}");
        }
    }
}

#[test]
fn a_grant_table_of_a_row_that_only_the_relation_lets_edit_is_refused() {
    let store = |edit: &str| {
        let granted = "  relation grantee: member via grant acl(resource_id, kind, principal_id, access) where resource_type = \"doc\"\n";
        let grants = "object acl_row {\n  table acl\n  scoped estate\n  permission create = @store_manage @rls maps insert\n}\n";
        let rules = format!("{PART}{OPENED}  permission view = owner + opened + part @rls maps select\n  permission edit = {edit} @rls maps update\n");
        refusal(&format!("{}{grants}", doc(&format!("{granted}{rules}"))))
    };
    assert_eq!(store("owner + opened"), None);
    assert!(store("opened").is_some_and(|why| why.contains("@store_manage on \"acl_row\" asks who may edit the row")));
}

#[test]
fn the_relation_named_in_a_session_is_refused_in_every_rule_of_its_object() {
    let opened = |mark: &str| format!("  relation opened: member via opened_for{mark}\n");
    let view = |rule: &str| format!("  permission view = {rule} @rls maps select\n");
    let listed = "  projection docs_shown(id text) = @within(estate) and @session(opened)\n";
    let borrows = |lender: &str| beside("doc->view", "@scoped and on_doc").replace(LENDER, lender);
    for (what, src) in [
        ("a borrow", (&|mark: &str| borrows(&format!("{}{}", opened(mark), view("owner + @session(opened)")))) as &dyn Fn(&str) -> String),
        ("a composition", &|mark| doc(&format!("{PART}{}{}", opened(mark), view("owner + @session(opened) + part")))),
        ("a projection", &|mark| borrows(&format!("{}{}{listed}", opened(mark), view("owner")))),
        ("a requirement", &|mark| borrows(&format!("{}{}  require view = owner + @session(opened)\n", opened(mark), view("owner")))),
        ("under a `not`", &|mark| borrows(&format!("{}{}", opened(mark), view("owner and not @session(opened)")))),
    ] {
        let why = refusal(&src(" never passed on")).unwrap_or_else(|| panic!("{what} is taken"));
        assert!(why.contains("a rule names it in `@session`"), "{what}: {why}");
        assert!(refusal(&src("")).is_none_or(|why| !why.contains("`@session`")), "{what}: an unmarked relation may be named there");
    }
    let plain = borrows(&format!("{}{}", opened(""), view("owner + @session(opened)")));
    assert_eq!(refusal(&plain), None);
}
