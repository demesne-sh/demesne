use demesne_emit_sql::{GenFn, Sql};

const PLACED: &str = "@holds(docs:read) @rls predicate anywhere absent refuses";
const BORROWED: &str = "  relation placed: staff via object space->placed on space_id\n  permission view = placed @rls maps select\n";
const ROLE: &str = "auth.staff_has_perm((demesne_call.claims ->> 'sub'), estate_id, id, 'docs:read')";

fn spec(store: &str, placed: &str, letter: &str) -> String {
    format!(
        "definers schema \"auth\"\ntopology {{ level platform virtual level estate parent platform level space parent estate }}\nvocabulary staff {{ permission docs:read permission docs:write }}\nrolestore staff {{\n  assignments role_grants\n  subject     grantee_id\n  scope       estate_id space_id\n{store}  rolejoin    role_id roles id key\n  permissions permissions\n}}\nsubject staff {{ anchor estate; reach descendants; identifies sub; roles configurable staff; binds admin }}\nobject space {{\n  table spaces\n  level space\n  scoped estate > space\n  relation keeper: staff via keeper_id\n  permission view = @holds(docs:read) @rls maps select\n  permission placed = {placed}\n}}\nobject letter {{\n  table letters\n  scoped platform\n{letter}}}\n"
    )
}

const STORE: &str = "  held claim held_here\n  within claim only_verbs\n";

fn compile(src: &str) -> Result<Vec<GenFn>, String> {
    let s = demesne_syntax::parse(src).map_err(|e| e.to_string())?;
    demesne_emit_sql::validate(&s).map_err(|e| e.to_string())?;
    Sql::new(&s).emit_definers().map_err(|e| e.to_string())
}

fn lent(store: &str, placed: &str) -> String {
    let src = spec(store, placed, BORROWED);
    let defs = compile(&src).unwrap_or_else(|e| panic!("{e}\n{src}"));
    defs.iter()
        .find(|d| d.name == "space_can_placed")
        .unwrap_or_else(|| panic!("no space_can_placed in {:?}", defs.iter().map(|d| &d.name).collect::<Vec<_>>()))
        .body
        .clone()
}

fn refused(src: &str) -> String {
    compile(src).err().unwrap_or_else(|| panic!("taken:\n{src}"))
}

#[test]
fn it_asks_the_roles_at_the_rows_own_place_and_holds_the_row_to_no_claim() {
    let body = lent(STORE, PLACED);
    assert!(body.contains(ROLE), "{body}");
    for held_to_the_call in ["'estate_id'", "'space_id'", "staff_holds_by_claim"] {
        assert!(!body.contains(held_to_the_call), "{held_to_the_call}: {body}");
    }
    let contained = lent(STORE, "@holds(docs:read) @rls predicate");
    for held_to_the_call in ["'estate_id'", "staff_holds_by_claim"] {
        assert!(contained.contains(held_to_the_call), "{held_to_the_call}: {contained}");
    }
}

#[test]
fn an_absent_list_refuses_or_counts_as_the_word_says() {
    let (refuses, counts) = (lent(STORE, PLACED), lent(STORE, "@holds(docs:read) @rls predicate anywhere absent counts"));
    assert!(refuses.contains("->> 'only_verbs') IS NOT NULL AND ("), "{refuses}");
    assert!(!counts.contains("only_verbs"), "{counts}");
    assert!(!lent("", "@holds(docs:read) @rls predicate anywhere").contains("only_verbs"));
}

#[test]
fn a_use_that_does_not_say_what_an_absent_list_means_is_refused() {
    for (store, placed, why) in [
        (STORE, "@holds(docs:read) @rls predicate anywhere", "doesn't say what a session without claim \"only_verbs\" means"),
        ("", PLACED, "no role store it reads has a `within claim`"),
    ] {
        let said = refused(&spec(store, placed, BORROWED));
        assert!(said.contains(why), "{placed}: {said}");
    }
    demesne_syntax::parse(&spec(STORE, "@holds(docs:read) @rls predicate anywhere absent", BORROWED)).expect_err("absent needs refuses or counts");
    demesne_syntax::parse(&spec(STORE, "@holds(docs:read) @rls predicate anywhere absent maybe", BORROWED)).expect_err("absent needs refuses or counts");
}

#[test]
fn every_branch_asks_a_role_and_no_term_counts_on_the_callers_place() {
    for (tree, why) in [
        ("@kind(\"member\")", "asks no @holds"),
        ("@holds(docs:read) + @claim(\"act\", \"look\")", "asks no @holds"),
        ("@row(open, \"yes\") and (@holds(docs:read) + @kind(\"member\"))", "asks no @holds"),
        ("@kind(\"member\") and not @holds(docs:read)", "asks a role under a `not`"),
        ("@holds(docs:read) and not @holds(docs:write)", "asks a role under a `not`"),
        ("@holds(docs:read) + @scoped", "may count on the caller's own place"),
        ("@holds(docs:read) + @public", "may count on the caller's own place"),
        ("@holds(docs:read) and keeper", "may count on the caller's own place"),
    ] {
        let said = refused(&spec(STORE, &format!("{tree} @rls predicate anywhere absent refuses"), BORROWED));
        assert!(said.contains(why), "{tree}: {said}");
    }
    for tree in ["@holds(docs:read) + @holds(docs:write)", "@holds(docs:read) and @claim(\"act\", \"look\") and not @row(open, \"no\")"] {
        let body = lent(STORE, &format!("{tree} @rls predicate anywhere absent refuses"));
        assert!(!body.contains("'estate_id'"), "{tree}: {body}");
    }
}

#[test]
fn only_a_levels_own_object_lends_it_and_a_borrow_asks_it_plainly() {
    let twin = "  relation placed: staff via object letter->sent on id\n  permission view = @scoped @rls maps select\n  permission sent = @holds(docs:read) @rls predicate anywhere absent refuses\n";
    let said = refused(&spec(
        STORE,
        PLACED,
        &format!("{twin}{}", BORROWED.replace("placed: ", "there: ").replace("view = placed", "seen = there").replace("maps select", "predicate")),
    ));
    assert!(said.contains("isn't a level's own"), "{said}");
    let said = refused(&spec(STORE, PLACED, &BORROWED.replace("space_id\n", "space_id for select\n")));
    assert!(said.contains("borrows it `for` an operation"), "{said}");
    let negated = BORROWED.replace("view = placed", "view = @kind(\"member\") and not placed");
    let said = refused(&spec(STORE, PLACED, &negated));
    assert!(said.contains("write it only positively"), "{said}");
}

#[test]
fn a_projection_asks_a_sum_of_roles_beside_what_the_row_and_the_caller_say() {
    let told = "  relation mine: staff via addressee_id\n  relation placed: staff via object space->placed on space_id\n  permission view = mine @rls maps select\n  projection letters_told(id text, space_id text) = @kind(\"member\") and @claim(\"estate_id\", null) and mine and placed\n";
    let src = spec(STORE, "@holds(docs:read) + @holds(docs:write) @rls predicate anywhere absent counts", told);
    let defs = compile(&src).unwrap_or_else(|e| panic!("{e}\n{src}"));
    let body = |name: &str| &defs.iter().find(|d| d.name == name).unwrap_or_else(|| panic!("no {name}")).body;
    let told = body("letters_told");
    for perm in ["'docs:read')", "'docs:write')"] {
        assert!(told.contains(&format!("estate_id, id, {perm}")) || told.contains(&format!("spaces.estate_id, spaces.id, {perm}")), "{perm}: {told}");
    }
    for unasked in ["estate_id = ", "staff_holds_by_claim", "only_verbs"] {
        assert!(!told.contains(unasked), "{unasked}: {told}");
    }
}

const PARCEL: &str = "object parcel {\n  table letters\n  scoped estate\n  permission sent = @holds(docs:read every space_ids at space) + @holds(docs:write every space_ids at space) @rls predicate anywhere absent refuses\n}\n";
const SENT: &str = "  relation sent: staff via object parcel->sent on id\n  relation placed: staff via object space->placed on space_id\n  permission view = sent + placed @rls maps select\n";

#[test]
fn a_role_at_every_place_a_row_lists_is_asked_from_an_object_that_is_no_levels_own() {
    let src = format!("{}{PARCEL}", spec(STORE, PLACED, SENT));
    let defs = compile(&src).unwrap_or_else(|e| panic!("{e}\n{src}"));
    let body = |name: &str| &defs.iter().find(|d| d.name == name).unwrap_or_else(|| panic!("no {name}")).body;
    let sent = body("parcel_can_sent");
    assert_eq!(sent.matches("auth.staff_has_perm_every_space(").count(), 2, "{sent}");
    assert!(sent.contains("estate_id, space_ids, 'docs:read')"), "{sent}");
    assert!(sent.contains("->> 'only_verbs') IS NOT NULL AND ("), "{sent}");
    for held_to_the_call in ["'estate_id'", "'space_id'", "staff_holds_by_claim"] {
        assert!(!sent.contains(held_to_the_call), "{held_to_the_call}: {sent}");
    }
    let every = body("staff_has_perm_every_space");
    assert!(every.contains("e.estate_id = check_estate_id"), "each place lies in the row's own estate: {every}");

    let unsaid = refused(&src.replace("space) @rls predicate anywhere absent refuses", "space) @rls predicate anywhere"));
    assert!(unsaid.contains("permission parcel.sent is asked `anywhere`, and doesn't say what a session without claim"), "{unsaid}");
    let plain = refused(&src.replace("@holds(docs:write every space_ids at space)", "@holds(docs:write)"));
    assert!(plain.contains("isn't a level's own"), "{plain}");
    let unscoped = refused(&src.replace("table letters\n  scoped estate", "table letters\n  scoped platform"));
    assert!(unscoped.contains("is not scoped at \"estate\""), "{unscoped}");
}

#[test]
fn it_binds_no_level_an_arm_drops() {
    let note = |lent: &str| {
        format!(
            "{}object note {{\n  table notes\n  scoped estate > space\n  relation there: staff via object space->{lent} on space_id\n  permission view = @holds(docs:read) @rls maps select\n  permission add = @holds(docs:write) @rls maps insert\n  admit insert at space = there\n}}\n",
            spec(STORE, PLACED, BORROWED)
        )
    };
    let said = refused(&note("placed"));
    assert!(said.contains("binds no space"), "{said}");
    compile(&note("view")).expect("a borrow held to the caller's estate binds it");
}

#[test]
fn a_spec_that_does_not_say_the_word_reads_columns_of_its_names() {
    let src =
        spec(STORE, PLACED, BORROWED).replace("keeper_id", "anywhere").replace("space_id\n  permission view = placed", "absent\n  permission view = placed");
    compile(&src).unwrap_or_else(|e| panic!("{e}\n{src}"));
}
