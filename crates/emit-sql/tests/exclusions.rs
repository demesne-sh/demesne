use demesne_emit_sql::Sql;

const HEAD: &str = "topology { level estate level space parent estate }\nsubject member { anchor estate; reach self; identifies sub; roles none }\nclosure paths(anc, des) base spaces(id, parent_id)\n";
const BARRED: &str = "exclusion barred {\n  table bars\n  scoped estate\n  covers what what_id\n  principal who who_id\n  access read stops_read, write stops_write\n  person member\n  kind \"member\" named\n}\n";
const COVERS: &str = "  excluded by barred covers \"doc\" id\n";
const READS: &str = "  require view = not @excluded(barred, read)\n";

fn spec(declared: &str, clauses: &str) -> String {
    format!(
        "{HEAD}{declared}object doc {{\n  table docs\n  scoped estate\n  relation owner: member via owner_id\n{clauses}  permission view = owner @rls maps select\n}}\n"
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
fn an_exclusion_stands_in_the_restrictive_policy_and_asks_first_whether_the_scope_has_any() {
    let src = spec(BARRED, &format!("{COVERS}{READS}"));
    assert_eq!(refusal(&src), None);
    let s = demesne_syntax::parse(&src).expect("parses");
    let sql = Sql::new(&s);
    let rls = sql.emit_rls().expect("the policies compile");
    let policy = rls.policies.iter().find(|p| p.name == "docs_select_require").expect("the read's restrictive policy");
    let elsewhere = format!("estate_id IS DISTINCT FROM {}", sql.id_claim("estate_id"));
    assert!(policy.restrictive);
    assert_eq!(policy.using, format!("((((SELECT auth.barred_any()) OR {elsewhere}) AND auth.docs_barred('read', estate_id, id))) IS NOT TRUE"));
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
        ("a cover no require asks", whole(COVERS), "asked by no `require`"),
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
        ("an access twice", with("write stops_write", "read stops_write"), "names access \"read\" twice"),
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
