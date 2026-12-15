use demesne_emit_sql::{GenFn, Sql, validate};

const SPACE: &str = "topology { level estate }
subject member { anchor estate; reach self; identifies sub; roles none; binds owner }
object space {
  table spaces
  scoped estate
  relation owner: member via owner_id
  permission view = owner @rls maps select
  permission edit = owner @rls maps update
  require edit = not @row(state, \"locked\")
  admit select, update = @kind(\"robot\") and @claim(\"spaces_write\", \"true\")
}
";

fn spec(relation: &str, permission: &str) -> String {
    format!(
        "{SPACE}object note {{
  table notes
  scoped estate
  relation {relation}
  permission view = @self(author_id) @rls maps select
  {permission}
}}
"
    )
}

fn definers(src: &str) -> Vec<GenFn> {
    let s = demesne_syntax::parse(src).expect("the spec parses");
    validate(&s).expect("the spec validates");
    Sql::new(&s).emit_definers().expect("the definers compile")
}

fn definer(src: &str, name: &str) -> String {
    let defs = definers(src);
    defs.iter().find(|d| d.name == name).unwrap_or_else(|| panic!("no {name} among {:?}", defs.iter().map(|d| &d.name).collect::<Vec<_>>())).text()
}

fn refusal(src: &str) -> String {
    let s = demesne_syntax::parse(src).expect("the spec parses");
    validate(&s).expect_err("the spec is refused").to_string()
}

const ADMITS: &str = "space_admits: member via object space admits update on space_id";
const EDIT: &str = "space_edit: member via object space->edit on space_id";

#[test]
fn a_borrow_of_an_admission_asks_the_permission_its_arms_and_its_require() {
    let src = spec(ADMITS, "permission add = space_admits @rls maps insert");
    let admission = definer(&src, "space_admission_for_update");
    assert!(admission.contains("'robot'"), "the arm admits: {admission}");
    assert!(admission.contains("'spaces_write'"), "{admission}");
    assert!(admission.contains("'locked'"), "the require holds: {admission}");
    assert!(admission.contains("owner_id"), "the permission admits: {admission}");
    let defs = definers(&src);
    let strict = defs.iter().find(|d| d.name == "space_admission_for_update").map(|d| d.strict);
    assert_eq!(strict, Some(true), "a row naming no space is admitted by none of the admission, under `not` too");
    let s = demesne_syntax::parse(&src).expect("the spec parses");
    let check = Sql::new(&s).emit_rls().expect("the policies compile").policies.into_iter().find(|p| p.name == "notes_insert").expect("an insert policy").check;
    assert!(check.contains("space_admission_for_update(space_id)"), "{check}");
}

#[test]
fn a_borrow_of_a_verb_still_asks_the_permission_alone_and_compiles_as_before() {
    let edit = spec(EDIT, "permission add = space_edit @rls maps insert");
    let both = spec(&format!("{EDIT}\n  relation {ADMITS}"), "permission add = space_edit + space_admits @rls maps insert");
    let alone = definer(&edit, "space_can_edit");
    assert!(!alone.contains("'robot'"), "a verb lends the permission, never the arms: {alone}");
    assert!(alone.contains("'locked'"), "{alone}");
    assert_eq!(definer(&both, "space_can_edit"), alone, "the verb's definer is the same beside an admission borrow");
}

#[test]
fn a_borrow_of_an_admission_is_refused_where_it_cannot_be_asked() {
    let cases = [
        ("pinned", spec("space_admits: member via object space admits update on space_id pinned", "permission add = space_admits @rls maps insert"), "cannot be `pinned`"),
        ("for", spec("space_admits: member via object space admits update on space_id for update", "permission add = space_admits @rls maps insert"), "`admits` names its operation itself"),
        ("an unknown operation", spec("space_admits: member via object space admits approve on space_id", "permission add = space_admits @rls maps insert"), "\"approve\" is not an operation"),
        ("an operation no permission maps", spec("space_admits: member via object space admits delete on space_id", "permission add = space_admits @rls maps insert"), "no @rls permission of \"space\" maps delete"),
        (
            "a listed permission",
            spec(
                "space_reads: member via object space admits select on space_id\n  relation grantee: member via grant note_acl(note_id, principal_kind, principal_id, access)",
                "permission add = @self(author_id) @rls maps insert",
            )
            .replace("permission view = @self(author_id)", "permission view = space_reads + grantee:read"),
            "relation \"space_reads\" borrows space admits select, not soundly enumerable (an admission takes in \"space\"'s admit arms and its requires",
        ),
    ];
    for (what, src, want) in cases {
        let err = refusal(&src);
        assert!(err.contains(want), "{what}: {err}");
    }
}

#[test]
fn an_arm_at_a_level_is_bound_by_a_borrow_of_the_levels_admission() {
    let src = "topology { level estate level space parent estate }
subject member { anchor space; reach self; identifies sub; roles none; binds owner }
object space {
  table spaces
  level space
  scoped estate
  relation owner: member via owner_id
  permission view = owner @rls maps select
  permission edit = owner @rls maps update
}
object note {
  table notes
  scoped estate > space
  relation writer: member via object space admits update on space_id
  permission add = @self(author_id) @rls maps insert
  admit insert at space = writer
}
";
    let s = demesne_syntax::parse(src).expect("the spec parses");
    assert!(validate(&s).is_ok(), "{:?}", validate(&s).err().map(|e| e.to_string()));
    let pinned = src.replace("admits update on space_id", "admits update on space_id pinned");
    assert!(refusal(&pinned).contains("cannot be `pinned`"), "{}", refusal(&pinned));
}
