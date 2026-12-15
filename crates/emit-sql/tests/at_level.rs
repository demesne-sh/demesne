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
