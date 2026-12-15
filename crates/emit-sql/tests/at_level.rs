use demesne_emit_sql::{Sql, validate};

const SPACE: &str = "topology { level estate level space parent estate }
subject member { anchor space; reach self; identifies sub; roles none; binds owner }
object space {
  table spaces
  level space
  scoped estate
  relation owner: member via owner_id
  permission view = owner @rls maps select
  permission edit = owner @rls maps update
}
";

fn spec(note: &str) -> String {
    format!(
        "{SPACE}object note {{
  table notes
  scoped estate > space
  relation writer: member via object space->edit on space_id
  relation pinned_writer: member via object space->edit on space_id pinned
  permission view = @self(author_id) @rls maps select
  permission add  = @self(author_id) @rls maps insert
  permission edit = @self(author_id) @rls maps update
{note}
}}
"
    )
}

fn policy(src: &str, name: &str) -> (String, String) {
    let s = demesne_syntax::parse(src).expect("the spec parses");
    validate(&s).expect("the spec validates");
    let p = Sql::new(&s).emit_rls().expect("the policies compile").policies.into_iter().find(|p| p.name == name).unwrap_or_else(|| panic!("no policy {name}"));
    (p.using, p.check)
}

fn refusal(src: &str) -> String {
    let s = demesne_syntax::parse(src).expect("the spec parses");
    validate(&s).expect_err("the spec is refused").to_string()
}

#[test]
fn an_arm_at_a_level_drops_that_levels_conjunct_and_keeps_the_one_above() {
    for (op, ops, name) in [("insert", "insert", "notes_insert"), ("update", "select, update", "notes_update")] {
        let (_, plain) = policy(&spec(&format!("  admit {ops} = writer")), name);
        let (using, at) = policy(&spec(&format!("  admit {ops} at space = writer")), name);
        assert_eq!(plain.matches("space_id = ").count(), 1, "the plain arm holds the space: {plain}");
        assert_eq!(plain.matches("estate_id = ").count(), 1, "the plain arm holds the estate: {plain}");
        assert_eq!(at.matches("space_id = ").count(), 0, "the arm at the space drops the space's conjunct: {at}");
        assert_eq!(at.matches("estate_id = ").count(), 1, "the arm at the space keeps the estate's: {at}");
        assert!(at.contains("space_can_edit(space_id)"), "{at}");
        if op == "update" {
            assert_eq!(using.matches("space_id = ").count(), 0, "the row an update finds is held as the row it writes: {using}");
            assert_eq!(using.matches("estate_id = ").count(), 1, "{using}");
            assert!(using.contains("space_can_edit(space_id)"), "{using}");
        }
    }
}

#[test]
fn an_arm_at_a_level_leaves_the_objects_other_arms_and_permissions_contained() {
    let contained =
        spec("  admit insert at space = writer\n  admit insert = @kind(\"robot\")").replace("permission add  = @self(author_id)", "permission add  = writer");
    let (_, check) = policy(&contained, "notes_insert");
    assert_eq!(check.matches("space_id = ").count(), 2, "the permission and the robot's arm hold the space: {check}");
    assert_eq!(check.matches("estate_id = ").count(), 3, "the permission and both arms hold the estate: {check}");
    let (with_arm, _) = policy(&spec("  admit insert at space = writer"), "notes_select");
    let (without, _) = policy(&spec(""), "notes_select");
    assert_eq!(with_arm, without, "an insert arm adds nothing to the reads");
}

#[test]
fn an_arm_at_a_level_must_bind_that_level_on_every_branch() {
    let cases = [
        ("the level below the leaf", spec("  admit insert at estate = writer"), "an arm may name only the innermost level of the object's scope"),
        ("an unbound branch", spec("  admit insert at space = writer + @kind(\"robot\")"), "the branch `@kind(\"robot\")` binds no space"),
        (
            "a pinned borrow",
            spec("  admit insert at space = pinned_writer"),
            "the branch `pinned_writer` binds no space: each branch must borrow, unpinned, from \"space\" on space_id",
        ),
        ("a negated borrow", spec("  admit insert at space = @kind(\"robot\") and not writer"), "binds no space"),
        ("an unknown level", spec("  admit insert at room = writer"), "an arm may name only the innermost level of the object's scope"),
    ];
    for (what, src, want) in cases {
        let err = refusal(&src);
        assert!(err.contains(want), "{what}: {err}");
    }
    for (what, arm) in [
        ("one borrow", "admit insert at space = writer"),
        ("a borrow beside a kind", "admit insert at space = @kind(\"robot\") and writer"),
        ("a borrow on each branch", "admit insert at space = (@kind(\"robot\") and writer) + (@self(author_id) and writer)"),
        ("a borrow beside a union", "admit insert at space = writer and (@kind(\"robot\") + @self(author_id))"),
    ] {
        let s = demesne_syntax::parse(&spec(&format!("  {arm}"))).expect("the spec parses");
        assert!(validate(&s).is_ok(), "{what}: {:?}", validate(&s).err().map(|e| e.to_string()));
    }
}

#[test]
fn an_arm_at_a_level_needs_a_level_above_it_and_an_object_for_the_level() {
    let lone = "topology { level space }
subject member { anchor space; reach self; identifies sub; roles none; binds owner }
object space {
  table spaces
  level space
  scoped space
  relation owner: member via owner_id
  permission view = owner @rls maps select
  permission edit = owner @rls maps update
}
object note {
  table notes
  scoped space
  relation writer: member via object space->edit on space_id
  permission add = @self(author_id) @rls maps insert
  admit insert at space = writer
}
";
    assert!(refusal(lone).contains("the object is scoped at no level above it"), "{}", refusal(lone));
    let own = SPACE.replace("  permission edit = owner @rls maps update\n", "  permission edit = owner @rls maps update\n  admit insert at space = owner\n");
    assert!(refusal(&own).contains("an arm may name only the innermost level of the object's scope"), "{}", refusal(&own));
    let headless = spec("  admit insert at space = writer").replace("  level space\n", "");
    assert!(refusal(&headless).contains("no object is the level's own entity"), "{}", refusal(&headless));
}

const NAMES_NOBODY: &str = "names nobody";

fn with_space(space_extra: &str, relation: &str, arm: &str) -> String {
    spec(&format!("  {arm}"))
        .replace("  permission edit = owner @rls maps update\n}", &format!("  permission edit = owner @rls maps update\n{space_extra}\n}}"))
        .replace("  relation pinned_writer:", &format!("  relation {relation}\n  relation pinned_writer:"))
}

fn validation(src: &str) -> String {
    let s = demesne_syntax::parse(src).unwrap_or_else(|e| panic!("{e}\n{src}"));
    match validate(&s) {
        Ok(()) => String::new(),
        Err(e) => e.to_string(),
    }
}

const SEER: &str = "seer: member via object space->seen on space_id";
const SPACE_ADMITS: &str = "space_admits: member via object space admits update on space_id";

#[test]
fn a_borrow_binds_the_level_only_where_what_it_asks_names_the_caller() {
    let refused = [
        (
            "a borrowed verb that tests only claims",
            with_space("  permission seen = @kind(\"robot\") @rls predicate", SEER, "admit insert at space = seer"),
            "the borrow `seer` asks space->seen, whose branch `@kind(\"robot\")` names nobody",
        ),
        (
            "an arm for the operation that names nobody",
            with_space("  admit select, update = @kind(\"robot\")", SPACE_ADMITS, "admit insert at space = space_admits"),
            "the borrow `space_admits` asks space admits update, whose branch `@kind(\"robot\")` names nobody",
        ),
        (
            "the permission mapping the operation, naming nobody",
            with_space("", SPACE_ADMITS, "admit insert at space = space_admits")
                .replace("permission edit = owner @rls maps update", "permission edit = @scoped @rls maps update"),
            "the borrow `space_admits` asks space admits update, whose branch `@scoped` names nobody",
        ),
        (
            "a closure from a claim",
            with_space(
                "  relation inside: member via closure lineage(anc, des) on id from claim space_id missing deny\n  permission seen = inside @rls predicate",
                SEER,
                "admit insert at space = seer",
            ),
            "the borrow `seer` asks space->seen, whose branch `inside` names nobody",
        ),
    ];
    for (what, src, want) in refused {
        let err = validation(&src);
        assert!(err.contains(want), "{what}: {err}");
    }
    let admitted = [
        (
            "an arm that names the caller",
            with_space("  admit select, update = @kind(\"robot\") and owner", SPACE_ADMITS, "admit insert at space = space_admits"),
        ),
        ("a verb that names the caller", with_space("  permission seen = @kind(\"robot\") and owner @rls predicate", SEER, "admit insert at space = seer")),
        (
            "a verb that names the caller as the row's column",
            with_space("  permission seen = @self(owner_id) @rls predicate", SEER, "admit insert at space = seer"),
        ),
        (
            "an admission beside a permission for another operation that names nobody",
            with_space("", SPACE_ADMITS, "admit insert at space = space_admits")
                .replace("permission view = owner @rls maps select", "permission view = @scoped @rls maps select"),
        ),
    ];
    for (what, src) in admitted {
        let err = validation(&src);
        assert!(!err.contains(NAMES_NOBODY), "{what}: {err}");
    }
}

#[test]
fn a_borrow_must_come_from_the_levels_own_object_on_its_column_and_name_no_verb() {
    let room = "object room {\n  table rooms\n  scoped estate > space\n  relation owner: member via owner_id\n  permission edit = owner @rls maps update\n}\n";
    let other_object = format!("{}{room}", with_space("", "room_writer: member via object room->edit on space_id", "admit insert at space = room_writer"));
    let walked = spec("  admit insert at space = writer->edit");
    for (what, src, want) in [
        ("a borrow from another object", other_object, "the branch `room_writer` binds no space"),
        ("a verb walked through the borrow", walked, "the branch `writer->edit` binds no space"),
    ] {
        let err = validation(&src);
        assert!(err.contains(want), "{what}: {err}");
    }
}

fn chain(links: usize, last: &str) -> String {
    let head = with_space("  permission seen = next @rls predicate", SEER, "admit insert at space = seer").replace(
        "  relation owner: member via owner_id\n",
        "  relation owner: member via owner_id\n  relation next: member via object link1->see on next_id\n",
    );
    let objects: Vec<String> = (1..=links)
        .map(|i| {
            let body = if i == links {
                format!("  relation owner: member via owner_id\n  permission see = {last} @rls predicate")
            } else {
                format!("  relation next: member via object link{}->see on next_id\n  permission see = next @rls predicate", i + 1)
            };
            format!("object link{i} {{\n  table link{i}s\n  scoped estate\n{body}\n}}\n")
        })
        .collect();
    head + &objects.concat()
}

#[test]
fn a_chain_of_borrows_is_followed_to_what_it_names_within_sixteen_borrows() {
    let nameless = "the borrow `seer` asks space->seen, whose branch `next` names nobody";
    let named = chain(15, "owner");
    assert!(!validation(&named).contains(NAMES_NOBODY), "the last link names the caller: {}", validation(&named));
    for (what, src) in [("a last link naming nobody", chain(1, "@kind(\"robot\")")), ("a chain deeper than the limit", chain(16, "owner"))] {
        let err = validation(&src);
        assert!(err.contains(nameless), "{what}: {err}");
    }
}

fn tree(space_extra: &str, relation: &str, arm: &str) -> String {
    format!(
        "topology {{ level estate level site parent estate level space parent site }}
subject member {{ anchor space; reach self; identifies sub; roles none; binds owner }}
closure lineage(anc, des)
  base spaces(id, parent_id)
object space {{
  table spaces
  level space
  scoped estate > site
  relation owner: member via owner_id
  relation beneath: member via closure lineage(anc, des) on id from claim space_id missing allow
  relation made_beneath: member via closure lineage(anc, des) on parent_id from claim space_id missing allow
  permission view   = owner @rls maps select
  permission edit   = owner @rls maps update
  permission create = owner @rls maps insert
{space_extra}
}}
object note {{
  table notes
  scoped estate > site > space
  relation {relation}
  permission add = @self(author_id) @rls maps insert
  admit insert at space = {arm}
}}
"
    )
}

const IN_REACH: &str = "in_reach: member via object space->reached on space_id";
const SPACE_MADE: &str = "space_made: member via object space admits insert on space_id";
const HELD: &str = "@within(estate) and @within(site)";

fn reached(expr: &str) -> String {
    format!("  permission reached = {expr} @rls predicate")
}

#[test]
fn a_closure_from_the_levels_own_claim_names_the_caller_where_its_branch_holds_every_level_above() {
    let admitted = [
        ("on the key", reached(&format!("{HELD} and beneath")), IN_REACH, "in_reach"),
        (
            "on the key, refusing a request without the claim",
            format!(
                "  relation beneath_only: member via closure lineage(anc, des) on id from claim space_id missing deny\n{}",
                reached(&format!("{HELD} and beneath_only"))
            ),
            IN_REACH,
            "in_reach",
        ),
        ("beside holds in an `and` of their own", reached("@within(estate) and (@within(site) and beneath)"), IN_REACH, "in_reach"),
        ("in a union the holds stand beside", reached(&format!("{HELD} and (beneath + made_beneath)")), IN_REACH, "in_reach"),
        (
            "in an arm for the borrowed operation",
            format!("  admit select, update = @kind(\"robot\") and {HELD} and beneath and @claim(\"spaces_read\", \"true\")"),
            SPACE_ADMITS,
            "space_admits",
        ),
        (
            "on the parent edge its closure walks down, in an arm for an insert",
            format!("  admit insert = @kind(\"robot\") and {HELD} and made_beneath"),
            SPACE_MADE,
            "space_made",
        ),
    ];
    for (what, space, relation, arm) in admitted {
        let src = tree(&space, relation, arm);
        assert_eq!(validation(&src), "", "{what}:\n{src}");
    }
}

#[test]
fn a_closure_from_a_claim_names_nobody_unless_the_levels_own_claim_reads_its_key_or_parent_edge_down_held_above() {
    let refused = [
        (
            "a claim other than the level's own",
            format!(
                "  relation picked: member via closure lineage(anc, des) on id from claim picked_space missing allow\n{}",
                reached(&format!("{HELD} and picked"))
            ),
            "@within(estate) and @within(site) and picked",
        ),
        ("the estate left unheld", reached("@within(site) and beneath"), "@within(site) and beneath"),
        ("the site left unheld", reached("@within(estate) and beneath"), "@within(estate) and beneath"),
        (
            "a hold inside a union beside the closure",
            reached("@within(estate) and (@within(site) + @kind(\"robot\")) and beneath"),
            "@within(estate) and @within(site) and beneath",
        ),
        (
            "a hold that lets a row with no site through",
            reached("@within(estate) and @within(site nullable) and beneath"),
            "@within(estate) and @within(site nullable) and beneath",
        ),
        (
            "a column that holds a space but is not the parent edge",
            format!(
                "  relation moved_beneath: member via closure lineage(anc, des) on moved_from from claim space_id missing allow\n{}",
                reached(&format!("{HELD} and moved_beneath"))
            ),
            "@within(estate) and @within(site) and moved_beneath",
        ),
        (
            "the parent edge read upward",
            format!(
                "  relation made_above: member via closure lineage(des, anc) on parent_id from claim space_id missing deny\n{}",
                reached(&format!("{HELD} and made_above"))
            ),
            "@within(estate) and @within(site) and made_above",
        ),
    ];
    for (what, space, branch) in refused {
        let err = validation(&tree(&space, IN_REACH, "in_reach"));
        assert!(err.contains(&format!("the borrow `in_reach` asks space->reached, whose branch `{branch}` names nobody")), "{what}: {err}");
        assert!(err.contains("through a closure from the caller's own claim \"space_id\" on \"space\"'s key"), "{what}: {err}");
    }
}

#[test]
fn a_closure_names_the_caller_only_on_the_levels_own_object_and_not_through_a_further_borrow() {
    let room = format!(
        "object room {{\n  table rooms\n  scoped estate > site\n  relation beneath: member via closure lineage(anc, des) on space_id from claim space_id missing allow\n  permission near = {HELD} and beneath @rls predicate\n}}\n"
    );
    let src =
        tree("  relation room_near: member via object room->near on room_id\n  permission reached = room_near @rls predicate", IN_REACH, "in_reach") + &room;
    let err = validation(&src);
    assert!(err.contains("the borrow `in_reach` asks space->reached, whose branch `room_near` names nobody"), "{err}");
}
