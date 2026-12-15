use demesne_emit_sql::{GenFn, Sql, validate};
use demesne_syntax::Spec;

const HEAD: &str = "topology { level estate level space parent estate }
subject member { anchor space; reach self; identifies sub; roles none }
";
const LINEAGE: &str = "closure lineage(anc, des) base teams(id, parent_id) scope space_id\n";
const TEAM: &str = "object team {
  table teams
  scoped estate > space
  permission see = @scoped @rls maps select
}
";
const GRANTEE: &str = "  relation grantee: member via grant post_acl(post_id, principal_kind, principal_id, access)";
const BENEATH: &str = "  relation beneath: member via closure lineage(anc, des) on team_id from column holder_id missing allow";
const ABOVE: &str = "  relation above: member via closure lineage(des, anc) on team_id from column holder_id strict missing deny";
const REQUIRED: &str = "  permission add = @scoped @rls maps insert\n  require add = beneath + above";

fn spec(closure: &str, relations: &str, perms: &str) -> String {
    format!(
        "{HEAD}{closure}{TEAM}object post {{\n  table posts\n  scoped estate > space\n{relations}\n  permission view = @scoped @rls maps select\n{perms}\n}}\n"
    )
}

fn compile(src: &str) -> Spec {
    let s = demesne_syntax::parse(src).unwrap_or_else(|e| panic!("{e}\n{src}"));
    validate(&s).unwrap_or_else(|e| panic!("{e}\n{src}"));
    s
}

fn refusal(src: &str) -> String {
    let s = demesne_syntax::parse(src).unwrap_or_else(|e| panic!("{e}\n{src}"));
    validate(&s).expect_err("the spec is refused").to_string()
}

fn definer<'a>(defs: &'a [GenFn], name: &str) -> &'a GenFn {
    defs.iter().find(|d| d.name == name).unwrap_or_else(|| panic!("no {name} definer: {:?}", defs.iter().map(|d| &d.name).collect::<Vec<_>>()))
}

fn policy_text(s: &Spec, name: &str) -> String {
    let res = Sql::new(s).emit_rls().expect("the policies compile");
    let p = res.policies.iter().find(|p| p.name == name).unwrap_or_else(|| panic!("no {name} policy (unsupported: {:?})", res.unsupported));
    format!("{} {}", p.using, p.check)
}

#[test]
fn the_lookup_answers_only_for_pairs_in_the_callers_own_part_of_the_closure() {
    let s = compile(&spec(LINEAGE, &format!("{BENEATH}\n{ABOVE}"), REQUIRED));
    let sql = Sql::new(&s);
    let defs = sql.emit_definers().expect("the definers compile");
    let lookup = definer(&defs, "lineage_descends");
    assert_eq!(lookup.sig(), "p_ancestor text, p_descendant text, p_strict boolean");
    let own = sql.session_claim("space_id");
    assert_eq!(
        lookup.body,
        format!("EXISTS (SELECT 1 FROM lineage WHERE anc = p_ancestor AND des = p_descendant AND (NOT p_strict OR anc <> des) AND space_id = {own})"),
        "the pair must lie in the caller's space, and a strict lookup leaves a node out of its own subtree"
    );
    assert!(lookup.strict);
    assert_eq!(
        defs.iter().map(|d| d.name.as_str()).collect::<Vec<_>>(),
        ["lineage_descends"],
        "a relation between two columns names no caller, so no per-caller lookup over the closure is emitted"
    );
}

#[test]
fn each_direction_compiles_to_the_lookup_with_the_columns_in_its_order_and_its_missing_rule() {
    let s = compile(&spec(LINEAGE, &format!("{BENEATH}\n{ABOVE}"), REQUIRED));
    let floor = policy_text(&s, "posts_insert_require");
    let down = "(holder_id IS NULL OR (team_id IS NOT NULL AND auth.lineage_descends(holder_id, team_id, false)))";
    let up = "(holder_id IS NOT NULL AND team_id IS NOT NULL AND auth.lineage_descends(team_id, holder_id, true))";
    assert!(floor.contains(down), "beneath: a row with no holder passes, and the team must sit at or beneath the holder:\n{floor}");
    assert!(floor.contains(up), "above, strict, missing deny: a row with no holder fails, and the team must sit strictly above it:\n{floor}");
}

#[test]
fn a_comparison_beside_a_term_that_grants_narrows_it() {
    let s = compile(&spec(LINEAGE, BENEATH, "  permission add = @scoped and beneath @rls maps insert"));
    let check = policy_text(&s, "posts_insert");
    assert!(check.contains("auth.lineage_descends(holder_id, team_id, false)"), "{check}");
}

#[test]
fn a_comparison_that_could_admit_alone_or_be_listed_is_refused() {
    let cases = [
        ("alone", spec(LINEAGE, BENEATH, "  permission add = beneath @rls maps insert"), "names nobody, so it only narrows another term"),
        (
            "a branch of a union",
            spec(LINEAGE, BENEATH, "  permission add = @scoped + beneath @rls maps insert"),
            "names nobody, so it only narrows another term",
        ),
        (
            "a listed permission",
            spec(LINEAGE, &format!("{BENEATH}\n{GRANTEE}"), "  permission add = @scoped @rls maps insert")
                .replace("permission view = @scoped", "permission view = grantee:read and beneath"),
            "relation \"beneath\" compares the row's \"team_id\" with its \"holder_id\" in the closure, which names no principal to enumerate",
        ),
        (
            "negated beside a term that grants",
            spec(LINEAGE, BENEATH, "  permission add = @scoped and not beneath @rls maps insert"),
            "so `not beneath` would admit there",
        ),
        (
            "negated in a require",
            spec(LINEAGE, ABOVE, "  permission add = @scoped @rls maps insert\n  require add = @row(state, \"open\") and not above"),
            "so `not above` would admit there",
        ),
        (
            "negated in an arm",
            spec(LINEAGE, BENEATH, "  permission add = @scoped @rls maps insert\n  admit insert = @kind(\"robot\") and not beneath"),
            "so `not beneath` would admit there",
        ),
    ];
    for (what, src, want) in cases {
        let err = refusal(&src);
        assert!(err.contains(want), "{what}: {err}");
    }
}

#[test]
fn a_comparison_inside_a_none_is_negated_and_inside_an_every_is_not() {
    let negated = "so `not beneath` would admit there";
    let inside = |quantifier: &str| {
        let src = spec(
            LINEAGE,
            BENEATH,
            &format!(
                "  permission add = @scoped and some r in rules_live ({quantifier} s in rule_slots(rule_id) (@slot(kind, \"edge\") and beneath)) @rls maps insert"
            ),
        );
        let s = demesne_syntax::parse(&src).unwrap_or_else(|e| panic!("{e}\n{src}"));
        match validate(&s) {
            Ok(()) => String::new(),
            Err(e) => e.to_string(),
        }
    };
    let none = inside("none");
    assert!(none.contains(negated), "a `none` admits where its brackets are false: {none}");
    let every = inside("every");
    assert!(!every.contains(negated), "an `every` refuses where its brackets are false: {every}");
}

#[test]
fn a_closure_whose_lookup_could_not_be_held_to_the_callers_part_is_refused() {
    let unbounded = "its function answers only for pairs in the caller's own part of the closure";
    let cases = [
        ("undeclared", spec("", BENEATH, REQUIRED.replace(" + above", "").as_str()), unbounded),
        ("declared with no scope", spec("closure lineage(anc, des) base teams(id, parent_id)\n", BENEATH, &REQUIRED.replace(" + above", "")), unbounded),
        ("declared with no base", spec("closure lineage(anc, des) scope space_id\n", BENEATH, &REQUIRED.replace(" + above", "")), unbounded),
        (
            "a scope the base object holds at no level",
            spec("closure lineage(anc, des) base teams(id, parent_id) scope region_id\n", BENEATH, &REQUIRED.replace(" + above", "")),
            unbounded,
        ),
        (
            "a base that is no object's table",
            spec("closure lineage(anc, des) base squads(id, parent_id) scope space_id\n", BENEATH, &REQUIRED.replace(" + above", "")),
            unbounded,
        ),
        (
            "the same column twice",
            spec(LINEAGE, &BENEATH.replace("from column holder_id", "from column team_id"), &REQUIRED.replace(" + above", "")),
            "compares \"team_id\" with itself",
        ),
        (
            "no missing rule",
            spec(LINEAGE, &BENEATH.replace("missing allow", "missing maybe"), &REQUIRED.replace(" + above", "")),
            "missing must be allow or deny, got \"maybe\"",
        ),
    ];
    for (what, src, want) in cases {
        let err = refusal(&src);
        assert!(err.contains(want), "{what}: {err}");
    }
}

#[test]
fn strict_is_read_only_after_from_column() {
    let src = spec(LINEAGE, "  relation beneath: member via closure lineage(anc, des) on team_id from claim team_id strict missing allow", REQUIRED);
    assert!(demesne_syntax::parse(&src).is_err(), "strict belongs to the column form");
}
