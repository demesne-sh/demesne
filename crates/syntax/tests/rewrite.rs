use demesne_syntax::{parse, rewrite_permission};

const SPEC: &str = include_str!("../../../examples/canonical/boolean.demesne");

#[test]
fn structural_edits_preserve_the_surrounding_source_and_boolean_structure() {
    let original = parse(SPEC).expect("spec");
    let permission = &original.objects[0].perms[0];
    for replacement in ["viewer + (member and not banned)", "not (viewer + member)", "(viewer + member) and banned"] {
        let edited = rewrite_permission(SPEC, permission.pos.line, "view", &permission.tree.display(), replacement).expect("edit");
        assert_eq!(edited, SPEC.replace("viewer and member and not banned", replacement));
        let parsed = parse(&edited).expect("edited spec");
        assert_eq!(
            parsed.objects[0].perms[0].tree.display(),
            parse(&SPEC.replace("viewer and member and not banned", replacement)).expect("expected").objects[0].perms[0].tree.display()
        );
    }
}

#[test]
fn structural_edits_refuse_stale_rules_injections_and_comment_loss() {
    let parsed = parse(SPEC).expect("spec");
    let permission = &parsed.objects[0].perms[0];
    let commented = SPEC.replace("and member", "and // retained\n member");
    parse(&commented).expect("comments inside expressions are valid source");
    for (source, line, expected, replacement) in [
        (SPEC.to_string(), permission.pos.line, "viewer", "member"),
        (SPEC.to_string(), 1, permission.tree.display().as_str(), "member"),
        (SPEC.to_string(), permission.pos.line, permission.tree.display().as_str(), "viewer @rls maps delete"),
        (SPEC.replace("and member", "and // retained\n member"), permission.pos.line, permission.tree.display().as_str(), "member"),
    ] {
        assert!(rewrite_permission(&source, line, "view", expected, replacement).is_err(), "{source}: {expected} => {replacement}");
    }
}
