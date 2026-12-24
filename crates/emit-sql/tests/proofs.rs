use demesne_emit_sql::{Sql, definers_sql};
use demesne_syntax::{Spec, parse, parse_files};

const PROVE: &str = "prove claim span = \"estate\" by estates->spans at claim estate_id\n";
const HEAD: &str = r#"topology { level estate }
subject member { anchor estate; reach self; identifies sub; roles none }
subject surveyor { anchor estate; reach self; identifies surveyor_id; roles none }
object estates {
  table estates
  scoped estate
  permission view = @scoped @rls maps select
  permission spans = @claim("office", "head") and @row(state, "open") @rls predicate
}
object shelf {
  table shelves
  scoped estate
  permission view = @scoped @rls maps select
  permission across = @claim("span", "estate") and @row(state, "open") @rls predicate
}
"#;

fn spec(prove: &str, book: &str) -> Spec {
    let src =
        format!("{HEAD}{prove}object book {{\n  table books\n  scoped estate\n  relation shelf: shelf via object shelf->across on shelf_id\n  {book}\n}}\n");
    parse(&src).unwrap_or_else(|e| panic!("{e}\n{src}"))
}

fn refusals(s: &Spec) -> String {
    demesne_emit_sql::validate(s).err().map(|e| e.to_string()).unwrap_or_default()
}

fn whole(s: &Spec) -> String {
    let sql = Sql::new(s);
    let rls = sql.emit_rls().expect("the policies compile");
    let policies: Vec<String> = rls.policies.into_iter().flat_map(|p| [p.using, p.check]).collect();
    format!("{}\n{}", policies.join("\n"), definers_sql(&sql.emit_definers().expect("the functions compile")))
}

const READS: &str = "permission view = shelf + (@claim(\"span\", \"estate\") and @scoped) + (@claim(\"span\", \"beneath\") and @scoped) @rls maps select";

#[test]
fn every_reading_of_a_proven_value_asks_its_proof_and_no_other_value_does() {
    let s = spec(PROVE, READS);
    assert_eq!(refusals(&s), "");
    let sql = whole(&s);
    let read: Vec<&str> = sql.split("'span') = ").skip(1).collect();
    assert!(read.len() >= 3, "{sql}");
    for rest in read {
        let shown = &rest[..110.min(rest.len())];
        let asked = shown.contains("(SELECT auth.estates_can_spans(") || shown.starts_with("'estate') IS TRUE AND auth.shelf_can_across");
        assert_eq!(rest.starts_with("'estate'"), asked, "{shown}");
    }
    assert!(sql.contains("FUNCTION auth.estates_can_spans("), "{sql}");
}

#[test]
fn a_grant_by_a_proven_claim_asks_its_proof() {
    let src = format!(
        "{}{PROVE}grant wide at floor via claim span = \"estate\" confers select\nobject book {{\n  table books\n  scoped estate > floor\n  relation shelf: shelf via object shelf->across on shelf_id\n  permission view = @scoped @rls maps select\n  permission edit = @scoped and shelf @rls maps update\n}}\n",
        HEAD.replace("topology { level estate }", "topology { level estate level floor parent estate }")
    );
    let s = parse(&src).unwrap_or_else(|e| panic!("{e}\n{src}"));
    assert_eq!(refusals(&s), "");
    let rls = Sql::new(&s).emit_rls().expect("the policies compile");
    let book = rls.policies.iter().find(|p| p.name == "books_select").expect("the select policy");
    assert!(book.using.contains("= 'estate') IS TRUE AND (SELECT auth.estates_can_spans("), "{}", book.using);
}

#[test]
fn without_a_proof_a_claim_is_read_as_it_was() {
    let sql = whole(&spec("", READS).without_the_lent_proof());
    assert!(sql.contains("->> 'span') = 'estate'") && !sql.contains("estates_can_spans"), "{sql}");
}

trait WithoutTheLentProof {
    fn without_the_lent_proof(self) -> Self;
}

impl WithoutTheLentProof for Spec {
    fn without_the_lent_proof(mut self) -> Self {
        for o in &mut self.objects {
            o.perms.retain(|pm| pm.verb != "spans");
        }
        self
    }
}

const ITS_WORD: &str = "(/* auth.estates_can_spans is not asked here */ ";

#[test]
fn under_a_not_a_proven_value_is_taken_at_its_word() {
    for (what, rule) in [
        ("directly", "@scoped and shelf and not @claim(\"span\", \"estate\")"),
        ("inside a group", "@scoped and shelf and not (@row(state, \"shut\") and @claim(\"span\", \"estate\"))"),
        ("through a borrow", "@scoped and not shelf"),
    ] {
        let s = spec(PROVE, &format!("permission view = {rule} @rls maps select"));
        assert_eq!(refusals(&s), "", "{what}");
        assert!(whole(&s).contains(ITS_WORD), "{what}: {}", whole(&s));
    }
}

/// A shelf whose rule reads the claim and follows a chain, whose hops read it too.
const CHAINED: &str = r#"object chained {
  table chained
  scoped estate
  nested 1
  relation keeper: member via keeper_id
  relation tree: chained via composition chained_routes(below_id, above_id) where chain = "tree"
      path route along ( every h in route_hops(route) ( @holds_at(chained_id, rule for update) and @required_at(chained_id, may_pass) ) )
  permission view = @scoped @rls maps select
  permission edit = @scoped and some r in rules_live prefix "write." held rules_held (keeper + tree) @rls maps update
  permission may_pass = @scoped and (@claim("span", "estate") + (@scoped and @row(state, "open"))) @rls predicate
  permission ruled = @scoped and (@claim("span", "estate") + (@scoped and @row(state, "open"))) and some r in rules_live prefix "write." held rules_held (keeper + tree) @rls predicate
}
"#;

#[test]
fn a_twin_that_follows_a_chain_asks_the_chain_as_it_stands_under_a_not() {
    for (rule, twin) in [("not chained", true), ("chained", false)] {
        let book = format!("relation chained: chained via object chained->ruled on chained_id\n  permission view = @scoped and {rule} @rls maps select");
        let s = spec(&format!("{PROVE}{CHAINED}"), &book);
        assert_eq!(refusals(&s), "", "{rule}");
        let sql = whole(&s);
        let written = sql.split("FUNCTION auth.chained_can_ruled_upper(").nth(1).map(|rest| rest.split("$$;").next().unwrap_or_default());
        assert_eq!(written.is_some(), twin, "{rule}: {sql}");
        let asks = |f: &str| f.contains("chained_composition_tree_upper(") && !f.contains("chained_composition_tree(") && !f.contains(" IS NOT FALSE");
        assert!(written.is_none_or(asks), "{rule}: {written:?}");
    }
}

#[test]
fn a_borrow_has_a_twin_only_where_a_not_asks_it() {
    let turned = whole(&spec(PROVE, "permission view = @scoped and not shelf @rls maps select"));
    assert!(turned.contains("FUNCTION auth.shelf_can_across_upper(") && turned.contains("auth.shelf_can_across_upper(shelf_id)"), "{turned}");
    let straight = whole(&spec(PROVE, "permission view = @scoped and shelf @rls maps select"));
    assert!(!straight.contains("_upper(") && !straight.contains(ITS_WORD), "{straight}");
    let lent = format!(
        "{PROVE}object case {{\n  table cases\n  scoped estate\n  permission view = @scoped and @row(state, \"open\") @rls maps select\n  admit select = @within(estate) and @claim(\"span\", \"estate\")\n}}\n"
    );
    let s = spec(&lent, "relation case: case via object case->view on case_id\n  permission view = @scoped and shelf and not case @rls maps select");
    assert_eq!(refusals(&s), "", "a right that an `admit` opens by the claim");
    assert!(whole(&s).contains("auth.case_can_view_upper(case_id)"), "{}", whole(&s));
    let unproved = whole(&spec("", "permission view = @scoped and not shelf @rls maps select"));
    assert!(!unproved.contains("_upper(") && unproved.contains("auth.shelf_can_across(shelf_id)"), "{unproved}");
}

fn body_of(sql: &str, function: &str) -> String {
    let from = sql.find(&format!("FUNCTION auth.{function}(")).unwrap_or_else(|| panic!("no {function} in {sql}"));
    sql[from..].split("$$;").next().unwrap_or_default().to_owned()
}

#[test]
fn a_twin_is_the_borrow_without_its_proof_and_nothing_else() {
    let lent = "subject curator { anchor estate; reach self; identifies curates; roles none; transient set }
object case {
  table cases
  scoped estate
  relation curated: curator via id
  permission across = curated + (@claim(\"span\", \"estate\") and @row(state, \"open\")) + (@claim(\"admitted\", \"sweep\") and not @claim(\"span\", \"estate\")) @rls predicate
}
";
    let book = "relation case: case via object case->across on case_id\n  permission view = @scoped and shelf and not case @rls maps select";
    let proved = spec(&format!("{PROVE}{lent}"), book);
    assert_eq!(refusals(&proved), "");
    let (twin, borrow) = (body_of(&whole(&proved), "case_can_across_upper"), body_of(&whole(&spec(lent, book)), "case_can_across"));
    let asked = " AND (SELECT auth.estates_can_spans((demesne_call.claims ->> 'estate_id')))";
    assert!(twin.contains(ITS_WORD) && twin.contains(asked), "a not inside it asks the proof: {twin}");
    let tests = |body: &str| {
        let flat = body.replace(['(', ')'], "").replace(" IS TRUE", "").replace(" AND ", " OR ");
        let rule = flat.split_once("RETURN EXISTS").and_then(|(_, rule)| rule.split_once(" FROM SELECT NULLIF")).map(|(rule, _)| rule.to_owned());
        let mut out: Vec<String> = rule.expect("a rule").split(" OR ").map(str::to_owned).collect();
        out.sort();
        out
    };
    assert_eq!(tests(&twin.replace(ITS_WORD, "(").replace(asked, "")), tests(&borrow));
}

#[test]
fn a_borrow_asked_once_and_only_under_a_not_asks_its_twin_once() {
    let once = "relation once: shelf via object shelf->across on spare_id asked once at claim shown_shelf\n  permission view = @scoped and";
    let s = spec(PROVE, &format!("{once} shelf and not once @rls maps select"));
    assert_eq!(refusals(&s), "");
    assert!(whole(&s).contains("THEN (SELECT auth.shelf_can_across_upper("), "{}", whole(&s));
    let warned = |s: &Spec| demesne_emit_sql::validate_warnings(s).iter().any(|w| w.to_string().contains("so the words change nothing"));
    assert!(!warned(&s), "the twin is asked by the column");
    assert!(warned(&spec(PROVE, &format!("{once} shelf @rls maps select"))), "nothing asks it");
}

#[test]
fn a_proof_that_reads_its_own_claim_is_refused_with_the_way_there() {
    for (what, spans, extra) in [
        ("itself", "@claim(\"span\", \"estate\") and @row(state, \"open\")", ""),
        ("by a borrow", "main", "  relation main: shelf via object shelf->across on shelf_id\n"),
    ] {
        let src = format!("{HEAD}{PROVE}")
            .replace("@claim(\"office\", \"head\") and @row(state, \"open\")", spans)
            .replace("  table estates\n  scoped estate\n", &format!("  table estates\n  scoped estate\n{extra}"));
        let src = format!(
            "{src}object book {{\n  table books\n  scoped estate\n  relation shelf: shelf via object shelf->across on shelf_id\n  permission view = @scoped and shelf @rls maps select\n}}\n"
        );
        let s = parse(&src).unwrap_or_else(|e| panic!("{e}\n{src}"));
        let said = refusals(&s);
        assert!(said.contains("the proof reads the claim it proves, through auth.estates_can_spans"), "{what}: {said}");
    }
}

#[test]
fn a_proof_that_could_not_hold_what_it_says_is_refused() {
    for (prove, want) in [
        ("prove claim span = \"estat\" by estates->spans at claim estate_id\n", "no rule reads the claim for that value"),
        ("prove claim span = \"\" by estates->spans at claim estate_id\n", "it names no value"),
        ("prove claim sub = \"a\" by estates->spans at claim estate_id\n", "says who or where the caller is"),
        ("prove claim kind = \"staff\" by estates->spans at claim estate_id\n", "says who or where the caller is"),
        ("prove claim span = \"estate\" by estates->spans at claim street\n", "names no row to ask the proof of"),
        ("prove claim span = \"estate\" by manors->spans at claim estate_id\n", "there is no object"),
        ("prove claim span = \"estate\" by estates->spanning at claim estate_id\n", "has no permission"),
        ("prove claim span = \"estate\" by estates->view at claim estate_id\n", "is not an `@rls predicate`"),
    ] {
        let said = refusals(&spec(prove, READS));
        assert!(said.contains(want), "{prove}{said}");
    }
    assert!(refusals(&spec(&PROVE.repeat(2), READS)).contains("it is proved twice"));
}

#[test]
fn a_later_file_cannot_replace_a_proof() {
    let later = format!("replace {PROVE}");
    let said = parse_files([("a.demesne", PROVE.as_bytes()), ("b.demesne", later.as_bytes())]).err().map(|e| e.to_string()).unwrap_or_default();
    assert!(said.contains("a `prove` is not replaced"), "{said}");
}
