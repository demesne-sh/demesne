use demesne_emit_sql::Sql;
use std::fmt::Write as _;

const HEAD: &str = "topology { level estate level space parent estate }\nsubject member { anchor estate; reach self; identifies sub; roles none }\nclosure paths(anc, des) base spaces(id, parent_id)\n";
const BARRED: &str = "exclusion barred {\n  table bars\n  scoped estate\n  covers what what_id\n  principal who who_id\n  access read stops_read\n  person member\n  kind \"member\" named\n}\n";
const COVERS: &str = "  excluded by barred covers \"doc\" id\n";
const READS: &str = "  require view = not @excluded(barred, read)\n";

fn spec(declared: &str, clauses: &str) -> String {
    format!(
        "{HEAD}{declared}object doc {{\n  table docs\n  scoped estate\n  relation owner: member via owner_id\n{clauses}  permission view = owner @rls maps select\n}}\n"
    )
}

fn shelf(clauses: &str) -> String {
    format!(
        "object shelf {{\n  table docs\n  scoped estate\n  relation owner: member via owner_id\n  permission known = owner @rls predicate\n  check known as doc_known(id text)\n{clauses}}}\n"
    )
}

fn refusal(src: &str) -> Option<String> {
    let s = match demesne_syntax::parse(src) {
        Ok(s) => s,
        Err(e) => return Some(e.to_string()),
    };
    demesne_emit_sql::validate(&s).err().map(|e| e.to_string())
}

#[test]
fn an_exclusion_stands_in_the_restrictive_policy_and_asks_first_whether_one_names_the_caller() {
    let src = spec(BARRED, &format!("{COVERS}{READS}"));
    assert_eq!(refusal(&src), None);
    let s = demesne_syntax::parse(&src).expect("parses");
    let sql = Sql::new(&s);
    let rls = sql.emit_rls().expect("the policies compile");
    let policy = rls.policies.iter().find(|p| p.name == "docs_select_require").expect("the read's restrictive policy");
    let elsewhere = format!("(estate_id = {}) IS NOT TRUE", sql.id_claim("estate_id"));
    assert!(policy.restrictive);
    assert_eq!(policy.using, format!("((((SELECT auth.barred_any()) OR {elsewhere}) AND auth.docs_barred('read', estate_id, id))) IS NOT TRUE"));

    let kinds = "  kind \"team\" held teams_held\n  kind \"crew\" member via crew_members(person_id, crew_id)\n}\n";
    let src = spec(&BARRED.replace("  access read", "  until ends_at\n  access read").replace("}\n", kinds), &format!("{COVERS}{READS}"));
    let s = demesne_syntax::parse(&src).unwrap_or_else(|e| panic!("{e}\n{src}"));
    demesne_emit_sql::validate(&s).unwrap_or_else(|e| panic!("{e}\n{src}"));
    let defs = Sql::new(&s).emit_definers().expect("the definers compile");
    let body = |name: &str| defs.iter().find(|f| f.name == name).unwrap_or_else(|| panic!("no function {name}")).body.as_str();
    let (gate, judged) = (body("barred_any"), body("docs_barred"));
    let names = &judged[judged.find("((x.who = 'member'").unwrap_or_else(|| panic!("{judged}"))..judged.rfind(')').expect("a bracket")];
    for held in ["teams_held", "crew_members"] {
        assert!(names.contains(held), "{held}: {names}");
    }
    let ends = "(x.ends_at IS NULL OR x.ends_at > now())";
    for part in [names, ends] {
        assert!(gate.contains(part) && judged.contains(part), "the gate and the check ask the same of whom it names: {part}\n{gate}\n{judged}");
    }
}

#[test]
fn the_scopes_that_keep_the_caller_out_are_asked_with_the_gates_own_words() {
    let narrowed = BARRED.replace("  access read", "  narrowed topic_id\n  access read");
    let covers =
        "  excluded by barred covers \"doc\" id, \"doc\" root_id, \"space\" space_id through closure paths narrowed topic scopes for read as barred_scopes\n";
    let src = spec(&narrowed, &format!("{covers}{READS}"));
    assert_eq!(refusal(&src), None);
    let s = demesne_syntax::parse(&src).expect("parses");
    let sql = Sql::new(&s);
    let defs = sql.emit_definers().expect("the definers compile");
    let named = |name: &str| defs.iter().find(|f| f.name == name).unwrap_or_else(|| panic!("no function {name}"));
    let (scopes, gate) = (named("barred_scopes"), &named("barred_any").body);
    let gates = gate.split_once(" WHERE ").and_then(|(_, rest)| rest.strip_suffix(')')).unwrap_or_else(|| panic!("{gate}"));
    let arms: Vec<&str> = scopes.body.split("\n  UNION\n").collect();
    assert_eq!(arms.len(), 2, "{}", scopes.body);
    for arm in &arms {
        for part in [gates, "x.stops_read", "(x.topic_id IS NULL OR x.topic_id = p_topic)"] {
            assert!(arm.contains(part), "{part}\n{arm}");
        }
    }
    assert!(arms[0].contains("x.what IN ('doc', 'space')") && arms[1].contains("JOIN paths c ON c.anc = x.what_id"), "{}", scopes.body);
    assert_eq!(scopes.execute, demesne_emit_sql::Execute::Public, "a query runs it as the caller it narrows for");
    let lists = sql.manifest().expect("the manifest is made").execute.expect("it says who may run each function");
    let of = |list: &std::collections::BTreeSet<String>| list.iter().filter(|f| f.contains("barred_scopes")).cloned().collect::<Vec<_>>();
    assert_eq!(of(&lists.callable), ["auth.barred_scopes(text)"], "a spec line makes it yours to call");
    assert!([&lists.grantable, &lists.internal, &lists.revoked].into_iter().all(|list| of(list).is_empty()), "{lists:?}");
    assert_eq!(scopes.params.iter().map(|p| p.name.as_str()).collect::<Vec<_>>(), ["p_topic"], "it takes nobody's id");
}

#[test]
fn the_scopes_are_refused_under_a_name_or_an_access_that_is_not_theirs() {
    let asked = |scopes: &str, more: &str| spec(BARRED, &format!("  excluded by barred covers \"doc\" id scopes for {scopes}\n{READS}{more}"));
    let long = "s".repeat(64);
    for (what, src, want) in [
        ("an access it does not take", asked("sell as barred_scopes", ""), "takes away no \"sell\""),
        (
            "a projection's name",
            asked("read as found", "  projection found(id text) = owner and not @excluded(barred, read)\n"),
            "another function of the spec has that name",
        ),
        ("a check's own name", asked("read as docs_barred", ""), "another function of the spec has that name"),
        ("a name Postgres cuts", asked(&format!("read as {long}"), ""), "cuts a name at 63"),
    ] {
        let err = refusal(&src).or_else(|| Sql::new(&demesne_syntax::parse(&src).expect("parses")).emit_definers().err().map(|e| e.to_string()));
        let err = err.unwrap_or_else(|| panic!("{what} is accepted\n{src}"));
        assert!(err.contains(want), "{what}: {err}");
    }
}

#[test]
fn a_spec_that_could_not_exclude_as_it_says_is_refused() {
    let with = |from: &str, to: &str| {
        let changed = BARRED.replace(from, to);
        assert_ne!(changed, BARRED, "{from}");
        spec(&changed, &format!("{COVERS}{READS}"))
    };
    let whole = |clauses: &str| spec(BARRED, clauses);
    let cases = [
        ("the term without `not`", whole(&format!("{COVERS}  require view = owner and @excluded(barred, read)\n")), "without `not`"),
        (
            "the term in a permission",
            whole(&format!("{COVERS}{READS}  permission seen = owner and not @excluded(barred, read) @rls maps update\n")),
            "only in a `require` clause",
        ),
        ("the term with nothing it covers", whole(READS), "says no `excluded by barred`"),
        ("an access it does not take", whole(&format!("{COVERS}  require view = not @excluded(barred, sell)\n")), "takes away no \"sell\""),
        ("a cover no require asks", whole(COVERS), "asked by no `require` and no projection"),
        ("an access nothing asks", with("read stops_read", "read stops_read, write stops_write"), "takes away \"write\", which nothing in the spec asks"),
        ("a cover twice", whole(&format!("{COVERS}{COVERS}{READS}")), "is declared twice"),
        ("an unknown exclusion", whole("  excluded by shunned covers \"doc\" id\n"), "names no `exclusion` of the spec"),
        (
            "an undeclared closure",
            whole(&format!("  excluded by barred covers \"space\" space_id through closure trails\n{READS}")),
            "reads closure \"trails\"",
        ),
        ("a narrowing the exclusion lacks", whole(&format!("  excluded by barred covers \"doc\" id narrowed topic_id\n{READS}")), "the exclusion has none"),
        ("a level the object is not scoped at", with("scoped estate", "scoped estate > space"), "which the object is not scoped at"),
        ("a level that may be null", with("scoped estate", "scoped estate wildcard"), "`wildcard` or `exact`"),
        ("a person who is no subject", with("person member", "person guest"), "judges person \"guest\""),
        ("a kind twice", with("named\n", "named\n  kind \"member\" named\n"), "names kind \"member\" twice"),
        ("an access twice", with("read stops_read", "read stops_read, read stops_write"), "names access \"read\" twice"),
        ("no kind", with("  kind \"member\" named\n", ""), "names no `kind`"),
        ("an unknown rolestore", with("named\n", "named\n  kind \"team\" held teams_held by staff\n"), "from rolestore \"staff\""),
        ("a kind matched by nothing", with("named\n", "named\n  kind \"team\" guessed\n"), "needs `named`, `held <claim>`"),
        ("two declarations of one name", spec(&BARRED.repeat(2), &format!("{COVERS}{READS}")), "is declared more than once"),
    ];
    for (what, src, want) in cases {
        let err = refusal(&src).unwrap_or_else(|| panic!("{what} is accepted"));
        assert!(err.contains(want), "{what}: {err}");
    }
}

#[test]
fn a_read_of_an_excluded_table_that_neither_asks_nor_says_why_is_refused() {
    let whole = |clauses: &str| spec(BARRED, clauses);
    let second = |clauses: &str| format!("{}{}", whole(&format!("{COVERS}{READS}")), shelf(clauses));
    let cases = [
        (
            "a projection that does not ask",
            whole(&format!("{COVERS}{READS}  projection ids(id text) = @claim(\"act\", \"find\")\n")),
            "projection \"ids\" reads table \"docs\"",
        ),
        (
            "a projection that asks on one path of two",
            whole(&format!("{COVERS}{READS}  projection ids(id text) = @claim(\"act\", \"find\") or (owner and not @excluded(barred, read))\n")),
            "projection \"ids\" reads table \"docs\"",
        ),
        (
            "a projection that borrows another row's read",
            second(
                "  relation above: member via object doc->view on parent_id\n  unexcluded barred for known \"a verdict\"\n  projection ids(id text) = above\n",
            ),
            "projection \"ids\" reads table \"docs\"",
        ),
        (
            "a projection that gives no reason",
            whole(&format!("{COVERS}{READS}  projection ids(id text) unexcluded barred \" \" = @claim(\"act\", \"find\")\n")),
            "gives no reason",
        ),
        (
            "a projection admitting by the exclusion",
            whole(&format!("{COVERS}{READS}  projection ids(id text) = owner and @excluded(barred, read)\n")),
            "without `not`",
        ),
        (
            "a reason for an exclusion the table's read does not ask",
            whole(&format!("{COVERS}{READS}  unexcluded shunned \"no need\"\n")),
            "whose read asks no such exclusion",
        ),
        ("a reason for a permission that does not read", whole(&format!("{COVERS}{READS}  unexcluded barred for sell \"no need\"\n")), "speaks for \"sell\""),
        (
            "a projection of whatever is covered, with no grant",
            whole(&format!("{COVERS}{READS}  projection ids(id text) unexcluded barred \"a yes or no\" = @excluded(barred, read, anyone)\n")),
            "admit a caller by itself",
        ),
        (
            "a projection of nothing but exclusions",
            whole(&format!("{COVERS}{READS}  projection ids(id text) = @excluded(barred, read, anyone) and not @excluded(barred, read)\n")),
            "admit a caller by itself",
        ),
        (
            "a projection of covered rows that says no reason",
            whole(&format!("{COVERS}{READS}  projection ids(id text) = @claim(\"act\", \"find\") and @excluded(barred, read, anyone)\n")),
            "projection \"ids\" reads table \"docs\"",
        ),
        ("a require that admits whom it names", whole(&format!("{COVERS}  require view = owner and @excluded(barred, read, anyone)\n")), "without `not`"),
        ("a second object that does not ask", second(""), "permission shelf.known reads table \"docs\""),
        (
            "a second object that speaks for another permission",
            second("  permission other = owner @rls predicate\n  unexcluded barred for other \"a verdict\"\n"),
            "permission shelf.known reads",
        ),
    ];
    for (what, src, want) in cases {
        let err = refusal(&src).unwrap_or_else(|| panic!("{what} is accepted"));
        assert!(err.contains(want), "{what}: {err}");
    }
}

#[test]
fn a_read_of_an_excluded_table_asks_borrows_or_says_why_not() {
    let doc = spec(
        BARRED,
        &format!(
            "{COVERS}{READS}  projection asked(id text) = @claim(\"act\", \"find\") and not @excluded(barred, read)\n  projection said(id text) unexcluded barred \"a count\" = @claim(\"act\", \"count\")\n"
        ),
    );
    let borrowing =
        shelf("  relation same: member via object doc->view on id\n  unexcluded barred for known \"a verdict\"\n  projection borrowed(id text) = same\n");
    let covered = shelf(&format!("{COVERS}  require known = not @excluded(barred, read)\n"));
    for (what, other) in [
        ("nothing else", String::new()),
        ("a reason", shelf("  unexcluded barred for known \"a verdict\"\n")),
        ("a reason for all", shelf("  unexcluded barred \"a verdict\"\n")),
        ("asking", covered),
        (
            "a reason for a projection by name",
            shelf("  unexcluded barred for known, listed \"a verdict\"\n  projection listed(id text) = @claim(\"act\", \"find\")\n"),
        ),
        ("one reason for the whole object", shelf("  unexcluded barred \"a verdict\"\n  projection listed(id text) = @claim(\"act\", \"find\")\n")),
        ("borrowing the row's read", borrowing),
    ] {
        assert_eq!(refusal(&format!("{doc}{other}")), None, "{what}");
    }
    let s = demesne_syntax::parse(&doc).expect("parses");
    let defs = Sql::new(&s).emit_definers().expect("the definers compile");
    let body = |name: &str| defs.iter().find(|d| d.name == name).unwrap_or_else(|| panic!("no {name}")).body.clone();
    assert!(body("asked").contains("auth.docs_barred('read', estate_id, id))) IS NOT TRUE"), "{}", body("asked"));
    assert!(!body("said").contains("barred"), "{}", body("said"));
}

#[test]
fn an_update_that_does_not_ask_the_reads_exclusion_is_refused() {
    let declared = BARRED.replace("read stops_read", "read stops_read, write stops_write");
    let edit = "  permission edit = owner @rls maps update\n";
    assert_eq!(
        refusal(&spec(&declared, &format!("{COVERS}{READS}{edit}  require edit = not @excluded(barred, read) and not @excluded(barred, write)\n"))),
        None
    );
    let err = refusal(&spec(&declared, &format!("{COVERS}{READS}{edit}  require edit = not @excluded(barred, write)\n"))).expect("a silent write is accepted");
    assert!(err.contains("edit"), "{err}");
}

#[test]
fn an_access_one_object_asks_and_another_forgets_is_named() {
    let declared = BARRED.replace("read stops_read", "read stops_read, write stops_write");
    let edits = "  permission edit = owner @rls maps update\n";
    let doc = spec(&declared, &format!("{COVERS}{READS}{edits}  require edit = not @excluded(barred, read) and not @excluded(barred, write)\n"));
    let sheet = |maps: &str, more: &str| {
        format!(
            "object sheet {{\n  table sheets\n  scoped estate\n  relation owner: member via owner_id\n  excluded by barred covers \"sheet\" id\n  permission view = owner @rls maps select\n  require view = not @excluded(barred, read)\n{maps}{more}}}\n"
        )
    };
    let writes = "  permission edit = owner @rls maps update\n  require edit = not @excluded(barred, read)\n";
    let err = refusal(&format!("{doc}{}", sheet(writes, ""))).expect("a forgotten access is accepted");
    assert!(err.contains("object \"sheet\": excluded by \"barred\" never asks \"write\""), "{err}");
    assert_eq!(refusal(&format!("{doc}{}", sheet(writes, "  unexcluded barred for write \"a job alone writes it\"\n"))), None, "a reason");
    assert_eq!(refusal(&format!("{doc}{}", sheet("", ""))), None, "an object nobody writes through its rules");
}

#[test]
fn each_object_over_a_table_is_judged_by_its_own_covers() {
    let doc = spec(BARRED, &format!("{COVERS}{READS}"));
    let names = |covers: &str| {
        let src = format!("{doc}{}", shelf(&format!("  excluded by barred {covers}\n  require known = not @excluded(barred, read)\n")));
        assert_eq!(refusal(&src), None, "{covers}");
        let s = demesne_syntax::parse(&src).expect("parses");
        let defs = Sql::new(&s).emit_definers().expect("the definers compile");
        let judges: Vec<(String, String)> = defs.iter().filter(|d| d.sig().starts_with("p_access")).map(|d| (d.name.clone(), d.body.clone())).collect();
        let asks = defs.iter().find(|d| d.name == "doc_known").expect("the check").body.clone();
        (judges, asks)
    };
    let (same, asks) = names("covers \"doc\" id");
    assert_eq!(same.iter().map(|(name, _)| name.as_str()).collect::<Vec<_>>(), ["docs_barred"], "the same covers share one check");
    assert!(asks.contains("auth.docs_barred('read'"), "{asks}");
    let (apart, asks) = names("covers \"sheet\" id");
    assert_eq!(apart.iter().map(|(name, _)| name.as_str()).collect::<Vec<_>>(), ["docs_barred", "docs_shelf_barred"], "other covers have their own");
    assert!(apart[0].1.contains("'doc'") && !apart[0].1.contains("'sheet'") && apart[1].1.contains("'sheet'") && !apart[1].1.contains("'doc'"), "{apart:?}");
    assert!(asks.contains("auth.docs_shelf_barred('read'"), "{asks}");
}

#[test]
fn an_alternative_that_says_why_leaves_every_other_to_ask() {
    let read = |rule: &str| spec(BARRED, &format!("{COVERS}  require view = {rule}\n"));
    let moving = "@claim(\"act\", \"merge\") and @unexcluded(barred, \"a merge moves every row\")";
    let excused = read(&format!("{moving} or owner and not @excluded(barred, read)"));
    assert_eq!(refusal(&excused), None, "one alternative excused, the other asks");
    let borrowing = "  relation same: member via object doc->view on id\n  unexcluded barred for known \"a verdict\"\n  projection borrowed(id text) = same\n";
    assert_eq!(refusal(&format!("{excused}{}", shelf(borrowing))), None, "a projection borrowing that read needs no reason of its own");

    let s = demesne_syntax::parse(&excused).expect("parses");
    let sql = Sql::new(&s);
    let rls = sql.emit_rls().expect("the policies compile");
    let policy = rls.policies.iter().find(|p| p.name == "docs_select_require").expect("the read's restrictive policy");
    assert!(policy.using.starts_with(&format!("({} = 'merge') OR (", sql.claim("act"))), "the reason compiles to nothing: {}", policy.using);

    let cases = [
        (
            "the other alternative does not ask",
            read(&format!("{moving} or owner or @claim(\"act\", \"x\") and not @excluded(barred, read)")),
            "permission doc.view reads table",
        ),
        ("a reason alone", read("@unexcluded(barred, \"why\") or not @excluded(barred, read)"), "stands alone"),
        ("a reason beside a reason", read("(@unexcluded(barred, \"a\") and @unexcluded(barred, \"b\")) or not @excluded(barred, read)"), "stands alone"),
        ("a reason under `not`", read("owner and not @unexcluded(barred, \"why\") or not @excluded(barred, read)"), "stands alone"),
        ("no reason", read("owner and @unexcluded(barred, \" \") or not @excluded(barred, read)"), "gives no reason"),
        ("a reason for another exclusion", read("owner and @unexcluded(shunned, \"why\") or not @excluded(barred, read)"), "the table's read does not ask"),
        (
            "a reason in a permission",
            spec(BARRED, &format!("{COVERS}{READS}  permission seen = owner and @unexcluded(barred, \"why\") @rls maps update\n")),
            "only in a `require` clause or a projection's rule",
        ),
    ];
    for (what, src, want) in cases {
        let err = refusal(&src).unwrap_or_else(|| panic!("{what} is accepted"));
        assert!(err.contains(want), "{what}: {err}");
    }
}

#[test]
fn within_claims_asks_the_requests_levels_and_needs_none_of_the_rows() {
    let person = "object person {\n  table people\n  scoped platform\n  excluded by barred covers \"doc\" id within claims\n  projection people_open(id text) = @claim(\"act\", \"find\") and not @excluded(barred, read)\n}\n";
    let declared = |object: &str| {
        format!("{}{object}", spec(BARRED, &format!("{COVERS}{READS}"))).replacen("level estate ", "level platform virtual level estate parent platform ", 1)
    };
    let src = declared(person);
    assert_eq!(refusal(&src), None);
    let s = demesne_syntax::parse(&src).expect("parses");
    let defs = Sql::new(&s).emit_definers().expect("the definers compile");
    let check = defs.iter().find(|f| f.name == "people_barred").expect("the check over people");
    assert_eq!(check.params.len(), 2, "the access and the id, and no level of the row");
    assert!(refusal(&declared(&person.replace(" within claims", ""))).is_some_and(|e| e.contains("which the object is not scoped at")));
}

fn listed(declared: &str) -> String {
    let given = "  relation grantee: member via grant doc_grants(doc_id, principal_kind, principal_id, access)\n";
    spec(declared, &format!("{given}{COVERS}{READS}")).replace("permission view = owner @rls", "permission view = owner + grantee:read @rls")
}

#[test]
fn a_listing_whose_exclusion_only_claims_answer_has_no_empty_group() {
    let held = BARRED.replace("  kind \"member\" named\n", "  kind \"team\" held teams_held\n  kind \"crew\" held crews_held\n");
    assert_ne!(held, BARRED);
    let src = listed(&held);
    let s = demesne_syntax::parse(&src).unwrap_or_else(|e| panic!("{e}\n{src}"));
    demesne_emit_sql::validate(&s).unwrap_or_else(|e| panic!("{e}\n{src}"));
    let all = demesne_emit_sql::definers_sql(&Sql::new(&s).emit_definers().expect("the definers compile"));
    assert!(all.contains("a.principal_kind IN ('member') AND (false))") && !all.contains("AND ())"), "{all}");
}

#[test]
fn a_listing_whose_exclusion_judges_a_passing_person_has_no_empty_list() {
    let held = BARRED.replace("  kind \"member\" named\n", "  kind \"team\" held teams_held\n").replace("person member", "person caller");
    let src = listed(&format!("subject caller {{ anchor estate; reach self; identifies visitor_id; roles none; transient }}\n{held}"));
    let s = demesne_syntax::parse(&src).unwrap_or_else(|e| panic!("{e}\n{src}"));
    demesne_emit_sql::validate(&s).unwrap_or_else(|e| panic!("{e}\n{src}"));
    let all = demesne_emit_sql::definers_sql(&Sql::new(&s).emit_definers().expect("the definers compile"));
    assert!(all.contains("(false AND (false))") && !all.contains("IN ()"), "{all}");
}

#[test]
fn a_kind_only_a_claim_answers_is_warned_of_where_a_read_is_listed() {
    let held = BARRED.replace("named\n", "named\n  kind \"team\" held teams_held\n");
    let warned = |src: &str| -> Vec<String> {
        let s = demesne_syntax::parse(src).unwrap_or_else(|e| panic!("{e}\n{src}"));
        demesne_emit_sql::validate_warnings(&s).iter().map(ToString::to_string).filter(|w| w.contains("a listing of who may read")).collect()
    };
    assert_eq!(warned(&spec(&held, &format!("{COVERS}{READS}"))), [] as [String; 0], "nobody lists who may read it");
    let asked = warned(&listed(&held));
    assert_eq!(asked.len(), 1, "{asked:#?}");
    assert!(asked[0].contains("exclusion \"barred\" kind \"team\": a listing of who may read docs keeps whom it names"), "{asked:#?}");
}

const KEPT: &str = "  kept at space_id through closure paths from claim space_id or claim reach \"estate\"\n  access read stops_read";

#[test]
fn an_exclusion_kept_beneath_the_caller_is_left_out_only_where_the_rule_says_so() {
    let kept = BARRED.replace("  access read stops_read", KEPT);
    let src = spec(&kept, &format!("{COVERS}{}", READS.replace("read)", "read, except beneath)")));
    assert_eq!(refusal(&src), None);
    let s = demesne_syntax::parse(&src).expect("parses");
    let defs = Sql::new(&s).emit_definers().expect("the definers compile");
    let body = |name: &str| defs.iter().find(|f| f.name == name).unwrap_or_else(|| panic!("no function {name}")).body.as_str();
    assert!(!defs.iter().any(|f| f.name == "docs_barred"), "nothing asks the check that counts every one");
    assert!(body("docs_barred_except_beneath").contains("x.space_id::text <> "), "the caller's own counts: {}", body("docs_barred_except_beneath"));

    let plain = Sql::new(&demesne_syntax::parse(&spec(&kept, &format!("{COVERS}{READS}"))).expect("parses")).emit_definers().expect("the definers compile");
    let before = Sql::new(&demesne_syntax::parse(&spec(BARRED, &format!("{COVERS}{READS}"))).expect("parses")).emit_definers().expect("the definers compile");
    assert_eq!(demesne_emit_sql::definers_sql(&plain), demesne_emit_sql::definers_sql(&before), "saying where one is kept changes nothing by itself");

    let unsaid = spec(BARRED, &format!("{COVERS}{}", READS.replace("read)", "read, except beneath)")));
    assert!(refusal(&unsaid).is_some_and(|e| e.contains("does not say where it is kept")));
    let lost = src.replace("kept at space_id through closure paths", "kept at space_id through closure trails");
    assert!(refusal(&lost).is_some_and(|e| e.contains("is kept through closure \"trails\", which the spec does not declare")));
}

#[test]
fn a_write_that_leaves_out_what_the_read_counts_is_refused() {
    let kept = BARRED.replace("  access read stops_read", &format!("{KEPT}, write stops_write"));
    let with = |view: &str| {
        let clauses = format!(
            "{COVERS}  require view = {view}\n  permission edit = owner @rls maps update\n  require edit = not @excluded(barred, read, except beneath) and not @excluded(barred, write, except beneath)\n"
        );
        spec(&kept, &clauses)
    };
    let hidden = refusal(&with("not @excluded(barred, read)")).expect("the read hides the row");
    assert!(hidden.contains("doc.edit uses @excluded(barred, read, except beneath), but the object's read counts every exclusion"), "{hidden}");
    assert_eq!(refusal(&with("not @excluded(barred, read, except beneath)")), None);
    let named = with("not @excluded(barred, read) or @claim(\"act\", \"write\") and owner and @unexcluded(barred, \"a row the rule let be written\")");
    let unnamed = refusal(&named).expect("the read shows the row to whoever says what they are about, and the write lets in others");
    assert!(unnamed.contains("its term `owner` admits callers that doc's `require view` refuses"), "{unnamed}");
    let same = named.replace("permission edit = owner", "permission edit = owner and @claim(\"act\", \"write\")");
    assert_ne!(same, named);
    assert_eq!(refusal(&same), None, "a write is let past the exclusion where the read has a way in for that write alone");
    let of_writes_alone =
        with("not @excluded(barred, read)").replace("edit = not @excluded(barred, read, except beneath)", "edit = not @excluded(barred, read)");
    assert_eq!(refusal(&of_writes_alone), None, "the read shows a row whose exclusion stops writes alone");
}

#[test]
fn a_list_of_scopes_counts_as_the_read_does_and_a_list_of_readers_knows_where_they_stand() {
    let kept = BARRED.replace("  access read stops_read", KEPT);
    let warned = |src: &str| -> Vec<String> {
        let s = demesne_syntax::parse(src).unwrap_or_else(|e| panic!("{e}\n{src}"));
        demesne_emit_sql::validate(&s).unwrap_or_else(|e| panic!("{e}\n{src}"));
        demesne_emit_sql::validate_warnings(&s).iter().map(ToString::to_string).filter(|w| w.contains("narrower than the rule")).collect()
    };
    let plain = listed(&kept).replace("covers \"doc\" id\n", "covers \"doc\" id scopes for read as barred_scopes\n");
    assert_eq!(warned(&plain), [] as [String; 0], "the read counts every one too");
    let knowing_all = plain.replace("@excluded(barred, read)", "@excluded(barred, read, except beneath)");
    assert_eq!(warned(&knowing_all), [] as [String; 0], "the list leaves out what the read does");
    let both = "(not @excluded(barred, read, except beneath) and not @excluded(barred, read))";
    let named = warned(&plain.replace("not @excluded(barred, read)", both));
    assert_eq!(named.len(), 1, "{named:#?}");
    assert!(named[0].contains("barred_scopes lists the scopes of every exclusion"), "{named:#?}");

    let lists_beneath = |src: &str| {
        let s = demesne_syntax::parse(src).unwrap_or_else(|e| panic!("{e}\n{src}"));
        let made = Sql::new(&s).emit_definers().unwrap_or_else(|e| panic!("{e}\n{src}"));
        !made.iter().find(|f| f.name == "barred_scopes").expect("the list").body.contains("IS NOT TRUE")
    };
    assert_eq!([&plain, &knowing_all, &plain.replace("not @excluded(barred, read)", both)].map(|src| lists_beneath(src)), [true, false, true]);

    let accessors = |src: &str| -> Vec<String> {
        let s = demesne_syntax::parse(src).unwrap_or_else(|e| panic!("{e}\n{src}"));
        Sql::new(&s).emit_definers().unwrap_or_else(|e| panic!("{e}\n{src}")).into_iter().map(|f| f.name).filter(|n| n.contains("_accessors")).collect()
    };
    assert_eq!(accessors(&plain), ["docs_accessors", "docs_accessors_shown"]);
    let knowing = accessors(&knowing_all);
    assert_eq!(knowing, ["docs_accessors_conditional", "docs_accessors_conditional_shown"], "who asks for the old name is told so by its absence");
}

#[test]
fn a_listing_that_takes_readers_from_the_row_a_row_is_part_of_cannot_say_where_they_stand() {
    let kept = BARRED.replace("  access read stops_read", KEPT);
    let part = "  relation part: member via composition doc_parts(part_id, whole_id)\n  relation grantee: ";
    let with = |way: &str, words: &str| {
        let src = listed(&kept).replace("  relation grantee: ", part).replace("owner + grantee:read @rls", &format!("owner + grantee:read + {way} @rls"));
        src.replace("@excluded(barred, read)", &format!("@excluded(barred, read{words})"))
    };
    let (by_itself, in_brackets) = ("part", "(some r in ways_live prefix \"read.\" held ways_held (owner + (@row(state, \"open\") and part)))");
    assert_eq!([by_itself, in_brackets].map(|way| refusal(&with(way, ""))), [None, None], "each is listed where every exclusion counts");
    let refused = refusal(&with(by_itself, ", except beneath")).expect("the listing asks the readers of the other row, wherever they stand");
    assert!(refused.contains("takes readers from the row it is part of"), "{refused}");

    let src = with(in_brackets, ", except beneath");
    assert_eq!(refusal(&src), None, "the listing names nobody for what only the brackets ask");
    let made = Sql::new(&demesne_syntax::parse(&src).expect("parses")).emit_definers().expect("the definers compile");
    let listing = &made.iter().find(|f| f.name == "docs_accessors_conditional").expect("the listing").body;
    assert!(listing.contains("s.here") && !made.iter().any(|f| f.name == "docs_direct_accessors"), "{listing}");
}

/// Asked in one condition, the kinds hide from an index: a caller's lists are held against every exclusion of the scope.
#[test]
fn a_spec_that_keeps_its_rules_whole_asks_the_gate_of_each_kind_by_itself() {
    let kinds = "  kind \"team\" held teams_held\n  kind \"crew\" member via crew_members(person_id, crew_id)\n  kind \"guild\" member via guild_members(person_id, space_id) where status = \"active\" through closure paths\n}\n";
    let declared = BARRED.replace("  access read", "  until ends_at\n  access read").replace("}\n", kinds);

    let mut ways = String::new();
    for n in 0..12 {
        write!(ways, r#" + @claim("way_{n}", "open")"#).expect("writing to a string succeeds");
    }
    let src = spec(&declared, &format!("{COVERS}{READS}"))
        .replace(BARRED.lines().next().expect("a line"), "outline whole claim act except \"plain\"\nexclusion barred {")
        .replace("permission view = owner @rls", &format!("permission view = owner{ways} @rls"));
    let s = demesne_syntax::parse(&src).unwrap_or_else(|e| panic!("{e}\n{src}"));
    demesne_emit_sql::validate(&s).unwrap_or_else(|e| panic!("{e}\n{src}"));
    let defs = Sql::new(&s).emit_definers().expect("the definers compile");
    let gate = &defs.iter().find(|f| f.name == "barred_any").expect("the gate").body;
    let last = gate.rsplit_once("  RETURN ").expect("the last answer").1;
    let asked = |kind: &str| last.matches(&format!("AND (x.ends_at IS NULL OR x.ends_at > now()) AND x.who = '{kind}'")).count();
    assert_eq!(["member", "team", "crew", "guild"].map(asked), [1, 2, 1, 1], "a list that isn't one counts every exclusion of its kind: {gate}");
    assert!(last.contains("x.who_id::text = ANY (ARRAY(SELECT e.v #>> '{}' FROM jsonb_array_elements(CASE WHEN jsonb_typeof("), "{gate}");
    assert!(last.contains("WHERE jsonb_typeof(e.v) = 'string'))"), "a number in the list is nobody's id: {gate}");
    assert!(last.contains("x.who_id = ANY (ARRAY(SELECT m.crew_id FROM crew_members m WHERE m.person_id = "), "{gate}");
    assert!(last.contains(" UNION ALL SELECT c.anc FROM guild_members m JOIN paths c ON c.des = m.space_id WHERE m.person_id = "), "{gate}");
    assert_eq!(last.matches("AND m.status = 'active'").count(), 2, "{gate}");
}
