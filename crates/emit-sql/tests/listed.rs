use demesne_emit_sql::Sql;
use demesne_syntax::Spec;

const PEOPLE: &str = "object person {\n  table people\n  scoped estate\n  permission view = @scoped @rls maps select\n  projection people_here(id text) = @within(estate) and @self(id)\n  projection people_named(id text) given (word text) where note = word = @within(estate) and @self(id)\n  projection people_known(id text as person, note text) = @within(estate) and @self(id)\n  projection notes_here(note text) = @within(estate) and @self(id)\n}\nobject folk {\n  table folks\n  scoped estate\n  permission view = @scoped @rls maps select\n  projection folk_here(id text) = @within(estate) and @self(id)\n}\n";

fn src(rule: &str) -> String {
    let lent = if rule.contains("person->told") {
        "  permission told = @scoped and @listed(folk_here, id) @rls predicate\n  projection people_here"
    } else {
        "  projection people_here"
    };
    let people = PEOPLE.replace("  projection people_here", lent);
    format!(
        "topology {{ level estate }}\nsubject member {{ anchor estate; reach self; identifies sub; roles none }}\n{people}object address {{\n  table addresses\n  scoped estate\n  permission view = @scoped @rls maps select\n  {rule}\n}}\n"
    )
}

fn compile(rule: &str) -> Result<Spec, String> {
    let s = demesne_syntax::parse(&src(rule)).map_err(|e| e.to_string())?;
    demesne_emit_sql::validate(&s).map_err(|e| e.to_string())?;
    Ok(s)
}

#[test]
fn a_borrow_of_a_right_that_asks_a_listing_is_taken_but_under_a_not() {
    compile("relation shown: member via object person->told on person_id\n  require view = @within(estate) and shown").expect("compiles");
    compile("relation shown: member via object person->told on person_id\n  require view = @within(estate) and some r in tags (shown)")
        .expect("compiles in brackets");
}

const ASKED: &str = "addresses.person_id IN (SELECT demesne_listed.id FROM auth.people_here() AS demesne_listed)";

#[test]
fn a_listing_is_asked_of_the_projection_as_a_set() {
    let s = compile("projection addresses_here(id text) = @within(estate) and @listed(people_here, person_id)").unwrap_or_else(|e| panic!("{e}"));
    let made = Sql::new(&s).emit_definers().expect("the functions compile");
    let body = &made.iter().find(|f| f.name == "addresses_here").expect("the projection's function").body;
    assert!(body.contains(ASKED), "{body}");
}

#[test]
fn a_key_returned_under_another_name_is_read_by_that_name() {
    let s = compile("projection addresses_here(id text) = @within(estate) and @listed(people_known, person_id)").unwrap_or_else(|e| panic!("{e}"));
    let made = Sql::new(&s).emit_definers().expect("the functions compile");
    let body = &made.iter().find(|f| f.name == "addresses_here").expect("the projection's function").body;
    assert!(body.contains("addresses.person_id IN (SELECT demesne_listed.person FROM auth.people_known() AS demesne_listed)"), "{body}");
}

#[test]
fn a_require_can_ask_a_listing() {
    let s = compile("require view = @listed(people_here, person_id)").unwrap_or_else(|e| panic!("{e}"));
    let policies = Sql::new(&s).emit_rls().expect("the policies compile").policies;
    let rule = &policies.iter().find(|p| p.name == "addresses_select_require").expect("the clause's policy").using;
    assert!(rule.contains(ASKED), "{rule}");
}

#[test]
fn a_listing_that_cannot_be_asked_once_is_refused() {
    for (rule, why) in [
        ("require view = @listed(nobody_here, person_id)", "names no projection"),
        ("require view = @listed(people_named, person_id)", "takes values"),
        ("require view = @listed(notes_here, person_id)", "doesn't return \"id\""),
        ("require view = @within(estate) and not @listed(people_here, person_id)", "under a `not`"),
        ("projection addresses_here(id text) = @within(estate) and @listed(addresses_here, id)", "a listing may not ask another"),
        (
            "relation shown: member via object person->told on person_id\n  require view = @within(estate) and not shown",
            "asks shown under a `not` or in a `none`, and a rule of the object it borrows asks a listing",
        ),
        (
            "relation shown: member via object person->told on person_id\n  require view = @within(estate) and not some r in tags (shown)",
            "asks shown under a `not` or in a `none`",
        ),
        (
            "relation shown: member via object person->told on person_id\n  require view = @within(estate) and some r in tags (none s in setting slots where role = \"except\" (@slot(kind, \"share\") and shown))",
            "asks shown under a `not` or in a `none`",
        ),
    ] {
        let got = compile(rule).err().unwrap_or_else(|| panic!("{rule} compiles"));
        assert!(got.contains(why), "{rule}: {got}");
    }
}
