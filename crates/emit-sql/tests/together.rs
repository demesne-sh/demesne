use demesne_emit_sql::{Execute, Sql, definers_sql, validate, validate_warnings};
use demesne_syntax::{Repr, Spec};

fn spec(ids: &str, second: &str, words: &str, rule: &str) -> String {
    format!(
        "{ids}topology {{ level estate }}
subject member {{ anchor estate; reach self; identifies sub; roles none }}
object shelf {{
  table shelves
  scoped estate
  relation keeper: member via keeper_id
  permission view = @scoped @rls maps select
  permission keeping = @scoped and keeper @rls predicate
}}
object page {{
  table pages
  scoped estate
  relation shelf: member via object shelf->keeping on shelf_id{words}
{second}  permission view = {rule} @rls maps select
}}
"
    )
}

const ASKED: &str = " asked together in setting shelves_named";
const BOTH: &str = " asked once at claim shelf_written and together in setting shelves_named";
const VIEW: &str = "@scoped and shelf";

fn compile(src: &str) -> Result<Spec, String> {
    let s = demesne_syntax::parse(src).map_err(|e| e.to_string())?;
    validate(&s).map_err(|e| e.to_string())?;
    Ok(s)
}

fn emitted(src: &str) -> (String, String) {
    let s = compile(src).unwrap_or_else(|e| panic!("{e}\n{src}"));
    let sql = Sql::new(&s);
    let policies = sql.emit_rls().expect("the policies compile").policies;
    let page = policies.iter().find(|p| p.name == "pages_select").expect("a select policy").using.clone();
    (page, definers_sql(&sql.emit_definers().expect("the definers compile")))
}

fn case(cast: &str) -> String {
    format!(
        "(CASE WHEN shelf_id IN (SELECT demesne_named.id{cast} FROM jsonb_array_elements_text(NULLIF(current_setting('request.shelves_named', true), '')::jsonb) AS demesne_named(id)) THEN shelf_id IN (SELECT auth.shelf_can_keeping_named_in_shelves_named()) ELSE auth.shelf_can_keeping(shelf_id) END)"
    )
}

#[test]
fn the_words_parse_after_the_column_and_after_a_borrowed_operation() {
    let asked = |words: &str| -> Option<String> {
        let s = demesne_syntax::parse(&spec("", "", words, VIEW)).unwrap_or_else(|e| panic!("{words:?}: {e}"));
        let page = s.objects.iter().find(|o| o.name == "page").expect("the page object");
        match &page.relations[0].repr {
            Repr::Object(vo) => vo.asked(),
            other => panic!("not a borrow: {other:?}"),
        }
    };
    assert_eq!(asked(""), None);
    assert_eq!(asked(ASKED).as_deref(), Some("asked together in setting shelves_named"));
    assert_eq!(asked(" for select asked together in setting named").as_deref(), Some("asked together in setting named"));
    assert_eq!(asked(BOTH).as_deref(), Some(BOTH.trim_start()));
    for words in [" asked once at claim a and in setting b", " asked once at claim a and together", " asked together in setting b and once at claim a"] {
        assert!(demesne_syntax::parse(&spec("", "", words, VIEW)).is_err(), "{words:?}");
    }
    for words in [" asked together at claim named", " asked together in named", " asked once in setting named", " asked together in setting"] {
        assert!(demesne_syntax::parse(&spec("", "", words, VIEW)).is_err(), "{words:?}");
    }
}

#[test]
fn a_policy_asks_the_named_rows_together_and_any_other_row_as_before() {
    for (ids, cast) in [("", ""), ("identifiers uuid\n", "::uuid")] {
        let ((plain, before), (asked, now)) = (emitted(&spec(ids, "", "", VIEW)), emitted(&spec(ids, "", ASKED, VIEW)));
        assert!(asked.contains(&case(cast)), "{asked}");
        assert_eq!(asked.replace(&case(cast), "auth.shelf_can_keeping(shelf_id)"), plain, "the words change how the borrow is asked and nothing else");
        assert!(now.contains("auth.shelf_can_keeping_named_in_shelves_named()"), "{now}");
        assert!(!before.contains("named_in"), "{before}");
    }
}

#[test]
fn a_borrow_asked_both_ways_looks_at_the_claim_and_then_at_the_named() {
    let ((plain, _), (once, _), (both, now)) =
        (emitted(&spec("", "", "", VIEW)), emitted(&spec("", "", " asked once at claim shelf_written", VIEW)), emitted(&spec("", "", BOTH, VIEW)));
    let (together, each) = (case(""), "auth.shelf_can_keeping(shelf_id)");
    let named = together.strip_prefix("(CASE").and_then(|rest| rest.strip_suffix(&format!(" ELSE {each} END)"))).expect("the arm of the named");
    assert_eq!(both.replace(named, ""), once, "the claim is looked at as it is alone");
    assert!(both.find("shelf_written") < both.find(named), "and before the named: {both}");
    assert!(once != plain && now.contains("auth.shelf_can_keeping_named_in_shelves_named()"), "{once}\n{now}");
}

#[test]
fn the_named_rows_are_judged_by_the_rule_each_row_is_judged_by() {
    let (_, now) = emitted(&spec("", "", ASKED, VIEW));
    let function = |name: &str| -> String {
        let from = now.find(&format!("FUNCTION auth.{name}(")).unwrap_or_else(|| panic!("no {name} in {now}"));
        now[from..].split("$$;").next().expect("a function's text").to_string()
    };
    let one = function("shelf_can_keeping");
    let rest = one.split("shelves.id = p_shelf_id AND ").nth(1).expect("the rule of one row");
    let mut depth = 0;
    let end = rest.find(|c| {
        depth += i32::from(c == '(') - i32::from(c == ')');
        depth == 0
    });
    let judged = &rest[..=end.expect("the rule's brackets close")];
    let together = function("shelf_can_keeping_named_in_shelves_named");
    assert!(judged.contains("keeper_id") && together.contains(judged), "{judged}\n{together}");
    assert!(together.contains("RETURNS SETOF text") && together.contains("SECURITY DEFINER") && together.contains("force_generic_plan"), "{together}");
}

#[test]
fn a_borrow_is_asked_in_one_way() {
    compile(&spec("", "", " asked together in setting named asked once at claim shelf_written", VIEW)).expect_err("two ways at once");
    let e = compile(&spec("", "", " pinned asked together in setting named", VIEW)).expect_err("pinned");
    assert!(e.contains("`pinned` asks it at a claim already"), "{e}");
    let two = |words: &str| {
        compile(&spec("", &format!("  relation rack: member via object shelf->keeping on shelf_id{words}\n"), ASKED, "@scoped and shelf and rack"))
    };
    for words in [" asked once at claim shelf_written", " asked together in setting others", BOTH] {
        let e = two(words).expect_err(words);
        assert!(e.contains("a borrow on a column is asked in one way"), "{e}");
    }
    two(ASKED).expect("the same words twice compile");
}

#[test]
fn the_function_s_name_is_whole_and_its_own() {
    let asked_in = |setting: &str| format!(" asked together in setting {setting}");
    let longest = "s".repeat(63 - "shelf_can_keeping_named_in_".len());
    compile(&spec("", "", &asked_in(&longest), VIEW)).expect("63 bytes are a whole name");
    let e = compile(&spec("", "", &asked_in(&format!("{longest}s")), VIEW)).expect_err("64 bytes");
    assert!(e.contains("is 64 bytes, and Postgres cuts a name at 63"), "{e}");
    let own = spec("", "", ASKED, VIEW);
    let named = "keeping_named_in_shelves_named";
    let permission = own.replace("  permission keeping =", &format!("  permission {named} = @scoped @rls predicate\n  permission keeping ="));
    let export = format!("  export view as shelf_can_{named}(id text as row_id, estate_id text as row_estate_id, shelf_id text as row_shelf_id)\n}}\n");
    let exported = format!("{}{export}", own.strip_suffix("}\n").expect("the last object closes"));
    let two = spec(
        "",
        "  relation rack: member via object shelf->keeping_named_in_a on rack_id asked together in setting b\n",
        &asked_in("a_named_in_b"),
        "@scoped and shelf and rack",
    )
    .replace("  permission keeping =", "  permission keeping_named_in_a = @scoped @rls predicate\n  permission keeping =");
    for (what, src) in [("a permission's", permission), ("an export's", exported), ("another borrow's", two)] {
        let e = compile(&src).expect_err(what);
        assert!(e.contains("another function of the spec has that name"), "{what}: {e}");
    }
}

#[test]
fn words_no_policy_uses_are_warned_of_and_make_no_function() {
    let unused = spec("", "", ASKED, "@scoped");
    let warned = |src: &str| {
        let s = compile(src).expect("compiles");
        validate_warnings(&s).iter().any(|w| w.to_string().contains("`asked together in setting shelves_named`, and no policy"))
    };
    assert!(warned(&unused));
    assert!(!warned(&spec("", "", ASKED, VIEW)));
    assert!(!emitted(&unused).1.contains("named_in"));
}

#[test]
fn a_function_that_judges_a_set_is_nobody_s_to_call_and_its_name_nobody_s_to_choose() {
    let src = |beside: &str| {
        format!(
            "{}object room {{\n  table rooms\n  scoped estate\n  relation keeper: member via keeper_id\n  permission view = @scoped @rls maps select\n  permission open = @scoped and keeper @rls predicate\n{beside}}}\n",
            spec("", "", ASKED, VIEW).replace(
                "  permission keeping = @scoped and keeper",
                "  relation room: member via object room->open on room_id\n  permission keeping = @scoped and (keeper or room)"
            )
        )
    };
    let s = compile(&src("")).expect("the shelf borrows of its room");
    let defs = Sql::new(&s).emit_definers().expect("the definers compile");
    let sets: Vec<_> = defs.iter().filter(|f| f.name.ends_with("_among")).collect();
    assert_eq!(sets.iter().map(|f| f.name.as_str()).collect::<Vec<_>>(), ["room_can_open_among"]);
    for f in sets {
        assert_eq!(f.execute, Execute::Revoked, "{}", f.name);
        let made = f.create_sql();
        assert!(!made.contains("GRANT EXECUTE") && made.contains("REVOKE"), "{made}");
    }
    let e = compile(&src("  export view as room_can_open_among(id text as row_id, estate_id text as row_estate_id)\n"))
        .expect_err("a spec that names the function");
    assert!(e.contains("a rule needs a function room_can_open_among, and another function of the spec has that name"), "{e}");
    compile(&src("  export view as room_shown(id text as row_id, estate_id text as row_estate_id)\n")).expect("a name of its own");
}
