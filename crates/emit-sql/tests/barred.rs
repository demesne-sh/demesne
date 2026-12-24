use demesne_emit_sql::Sql;
use demesne_syntax::{Spec, parse, parse_files};

const HEAD: &str = "topology { level estate }
subject member { anchor estate; reach self; identifies sub; roles none }
subject curator { anchor estate; reach self; identifies shelves; roles none; transient set }
";
const PAIRS: &str = "claim reads_all barred by reads_all_there\nclaim shelves barred by shelves_there\nclaim roles_held barred by roles_there\n";

fn source(pairs: &str, view: &str) -> String {
    format!(
        "{HEAD}{pairs}object shelf {{
  table shelves
  scoped estate
  relation owner: member via owner_id
  relation curated: curator via label
  relation granted: member via grant acl(shelf_id, principal_kind, principal_id, access)
    role \"role\" held roles_held
    anyone \"anyone\"
  permission view = owner + curated + granted + (owner and @claim(\"reads_all\", \"true\")) @rls maps select
}}
object book {{
  table books
  scoped estate
  relation owner: member via owner_id
  relation shelf: member via object shelf->view on shelf_id
  permission view = {view} @rls maps select
}}
"
    )
}

fn spec(src: &str) -> Spec {
    parse(src).unwrap_or_else(|e| panic!("{e}\n{src}"))
}

fn refusals(src: &str) -> String {
    demesne_emit_sql::validate(&spec(src)).err().map(|e| e.to_string()).unwrap_or_default()
}

fn texts(src: &str) -> Vec<(String, String)> {
    assert_eq!(refusals(src), "");
    let s = spec(src);
    let sql = Sql::new(&s);
    let policies = sql.emit_rls().expect("the policies compile").policies;
    let functions = sql.emit_definers().expect("the functions compile");
    policies.into_iter().map(|p| (p.name, p.using)).chain(functions.into_iter().map(|f| (f.name.clone(), f.create_sql()))).collect()
}

fn text_of<'t>(texts: &'t [(String, String)], name: &str) -> &'t str {
    texts.iter().find(|(n, _)| n == name).map_or_else(|| panic!("no {name} in {:?}", texts.iter().map(|(n, _)| n).collect::<Vec<_>>()), |(_, text)| text)
}

#[test]
fn a_rule_that_lets_in_reads_as_it_did_and_asks_no_second() {
    let (without, with) = (texts(&source("", "owner and shelf")), texts(&source(PAIRS, "owner and shelf")));
    assert_eq!(without, with, "nothing keeps a caller out here, so nothing moves");
    let kept_out = texts(&source(PAIRS, "owner and not shelf"));
    for (name, text) in &without {
        if name != "books_select" {
            assert_eq!(text, text_of(&kept_out, name), "{name} lets callers in, and is the same function");
        }
    }
}

#[test]
fn a_borrow_under_a_not_asks_each_second_in_a_function_of_its_own() {
    let kept_out = texts(&source(PAIRS, "owner and not shelf"));
    assert!(text_of(&kept_out, "books_select").contains("shelf_can_view_upper("), "{kept_out:?}");
    let twin = text_of(&kept_out, "shelf_can_view_upper");
    for second in ["reads_all_there", "shelves_there", "roles_there"] {
        assert!(twin.contains(&format!("'{second}')")) && twin.contains(&format!("/* {second} is asked only to keep out */")), "{second}: {twin}");
    }
    let by_the_second = kept_out.iter().filter(|(name, _)| name.ends_with("_roles_there")).collect::<Vec<_>>();
    let [(name, text)] = by_the_second.as_slice() else { panic!("one function of the second: {by_the_second:?}") };
    assert!(twin.contains(&format!("{name}(")) && !text.contains("'anyone'") && !text.contains("'roles_held'"), "{text}");
}

#[test]
fn a_test_for_a_no_is_not_asked_of_the_second() {
    let kept = texts(&source(PAIRS, "owner and not (owner and not @claim(\"reads_all\", \"true\"))"));
    let policy = text_of(&kept, "books_select");
    assert!(policy.contains("reads_all") && !policy.contains("reads_all_there"), "a longer list there would let more in: {policy}");
}

#[test]
fn a_pair_that_would_be_asked_nowhere_or_where_it_cannot_is_refused() {
    for (pairs, more, want) in [
        ("claim reads_all barred by reads_all\n", "", "a claim is no second to itself"),
        ("claim reads_al barred by reads_there\n", "", "no rule goes by claim \"reads_al\""),
        ("claim sub barred by sub_there\n", "", "it says who the caller is"),
        ("claim estate_id barred by estate_there\n", "", "it says where the caller is"),
        ("claim kind barred by kind_there\n", "", "it says what kind of caller asks"),
        ("claim reads_all barred by shelves\n", "", "the spec names claim \"shelves\" elsewhere"),
        ("claim reads_all barred by a\nclaim reads_all barred by b\n", "", "claim \"reads_all\" has a second already"),
        ("claim reads_all barred by a\nclaim shelves barred by a\n", "", "claim \"a\" stands in another pair"),
        ("claim reads_all barred by shelves_there\nclaim shelves barred by reads_all\n", "", "claim \"reads_all\" stands in another pair"),
        ("claim reads_all barred by all_there\n", "prove claim reads_all = \"true\" by shelf->view at claim estate_id\n", "it is proven"),
    ] {
        let told = refusals(&source(&format!("{pairs}{more}"), "owner and shelf"));
        assert!(told.contains(want), "{pairs}{more}: wanted {want:?}, told {told:?}");
    }
}

#[test]
fn a_call_that_goes_by_two_claims_with_a_second_is_refused_where_it_keeps_out() {
    let of = |require: &str| {
        let src = source(PAIRS, "owner and shelf").replace(
            "permission view = owner and shelf @rls maps select",
            &format!("permission view = owner @rls maps select\n  permission edit = owner @rls maps update\n  require edit = {require}"),
        );
        refusals(&src.replace("object shelf {", "external predicate in_stock(text, text)\nobject shelf {"))
    };
    let call = "@external(in_stock, @reads_all, @shelves)";
    assert_eq!(of(call), "", "where it lets in each claim is asked as it is named");
    let told = of(&format!("not {call}"));
    assert!(told.contains("goes by claims \"reads_all\" and \"shelves\" at once"), "{told}");
}

#[test]
fn a_seconds_function_has_a_name_of_its_own_that_postgres_keeps_whole() {
    let barring = "owner and not shelf";
    let of = |second: &str| source(&PAIRS.replace("roles_there", second), barring);
    let sql = Sql::new(&spec(&of("roles_there"))).emit_definers().map(|defs| defs.into_iter().map(|f| f.name).collect::<Vec<_>>()).expect("it compiles");
    assert!(sql.iter().any(|name| name == "acl_grants_by_roles_there"), "{sql:?}");
    let at = |bytes: usize| "r".repeat(bytes - "acl_grants_by_".len());
    assert_eq!(refusals(&of(&at(63))), "");
    let told = refusals(&of(&at(64)));
    assert!(told.contains("is 64 bytes, and Postgres cuts a name at 63"), "{told}");
    let taken = of("lent_can_view").replace(
        "  permission view = owner and not shelf",
        "  relation lender: member via object acl_grants_by_lent->view on shelf_id\n  permission view = (owner and not shelf) + lender",
    );
    let told = refusals(&format!(
        "{taken}object acl_grants_by_lent {{\n  table lenders\n  scoped estate\n  relation owner: member via owner_id\n  permission view = owner @rls maps select\n}}\n"
    ));
    assert!(told.contains("needs a second function, acl_grants_by_lent_can_view, and another function of the spec has that name"), "{told}");
}

#[test]
fn a_pair_is_read_from_any_file_and_replaced_by_none() {
    let rules = source("", "owner and not shelf");
    let of = |pair: &str| parse_files([("rules.demesne", rules.as_bytes()), ("pairs.demesne", pair.as_bytes())]);
    let files = of("claim shelves barred by shelves_there\n").expect("a pair in a file of its own");
    let twin = Sql::new(files.spec()).emit_definers().expect("compiles").into_iter().find(|f| f.name == "shelf_can_view_upper").expect("the second function");
    assert!(twin.create_sql().contains("shelves_there"), "{}", twin.create_sql());
    let told = of("replace claim shelves barred by shelves_there\n").expect_err("a replaced pair").to_string();
    assert!(told.contains("is not replaced"), "{told}");
}
