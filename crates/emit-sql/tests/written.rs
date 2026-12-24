use demesne_emit_sql::{Sql, validate, validate_warnings};
use demesne_model::analysis::asked_of_the_stored_row;

const HEAD: &str = "topology { level estate }
subject member { anchor estate; reach self; identifies sub; roles none; binds owner }
";

fn spec(clause: &str) -> String {
    format!(
        "{HEAD}object device {{
  table devices
  scoped estate
  relation owner: member via owner_id
  permission view   = owner @rls maps select
  permission add    = owner @rls maps insert
  permission edit   = owner @rls maps update
  permission remove = owner @rls maps delete
{clause}
}}
object message {{
  table messages
  scoped estate
  relation editor: member via object device->edit on device_id
  permission view = editor @rls maps select
}}
"
    )
}

fn parsed(src: &str) -> demesne_syntax::Spec {
    demesne_syntax::parse(src).expect("the spec parses")
}

fn sql(src: &str) -> String {
    let s = parsed(src);
    validate(&s).expect("the spec validates");
    let sql = Sql::new(&s);
    let rls = sql.emit_rls().expect("the policies compile");
    assert_eq!(rls.unsupported, [] as [String; 0]);
    format!("{}\n{}", rls.policy_sql("caller"), demesne_emit_sql::definers_sql(&sql.emit_definers().expect("the definers compile")))
}

fn refusal(clause: &str) -> String {
    validate(&parsed(&spec(clause))).expect_err("the spec is refused").to_string()
}

#[test]
fn the_clause_is_one_restrictive_policy_that_asks_the_written_row_alone() {
    let clause = "  require written update = @row(is_on, \"false\") + (owner and @claim(\"purpose\", \"register\"))";
    let (with, without) = (sql(&spec(clause)), sql(&spec("")));
    let at = with.find("CREATE POLICY devices_update_written ON public.devices AS RESTRICTIVE FOR UPDATE").expect("the policy is written");
    let policy = with[at..].split(";\n").next().expect("the policy ends");
    assert!(policy.contains("USING (true)\n    WITH CHECK ("), "{policy}");
    assert!(policy.contains("is_on = 'false'") && policy.contains("'register'"), "{policy}");
    assert!(!without.contains("_update_written"), "{without}");
    let rest = with.replacen(&format!("DROP POLICY IF EXISTS devices_update_written ON public.devices;\n{policy};\n\n"), "", 1);
    assert_eq!(rest, without, "a rule some written row could pass leaves everything else as it was");
}

fn policy_named(name: &str) -> String {
    let sql = sql(&spec("  require written update = @row(is_on, \"false\") + owner"));
    let at = sql.find(&format!("CREATE POLICY {name} ")).unwrap_or_else(|| panic!("{name} is written: {sql}"));
    sql[at..].split(";\n").next().expect("the policy ends").to_string()
}

#[test]
fn an_update_says_its_rule_once_where_the_written_row_is_judged_by_the_same() {
    let edit = policy_named("devices_update");
    assert!(edit.contains("\n    USING (") && !edit.contains("WITH CHECK"), "{edit}");
    let written = policy_named("devices_update_written");
    assert!(written.contains("\n    USING (") && written.contains("\n    WITH CHECK ("), "two rules that differ are both said: {written}");
    let add = policy_named("devices_insert");
    assert!(!add.contains("USING") && add.contains("\n    WITH CHECK ("), "{add}");
}

#[test]
fn a_borrow_asks_only_what_the_request_settles() {
    let by_request = sql(&spec("  require written update = not @claim(\"purpose\", \"lock\")"));
    let definers = &by_request[by_request.find("CREATE OR REPLACE FUNCTION").expect("the borrow is a function")..];
    assert!(definers.contains("device_can_edit") && definers.contains("'lock'"), "{definers}");
}

#[test]
fn a_test_of_the_row_counts_as_met_before_the_write() {
    let asked = |rule: &str| {
        let s = parsed(&spec(&format!("  require written update = {rule}")));
        asked_of_the_stored_row(&s.objects[0].written_require().expect("the clause").tree).map(|t| t.display())
    };
    let lock = asked("@claim(\"purpose\", \"lock\")");
    assert!(lock.is_some());
    for met in [
        "owner",
        "not @row(is_on, \"true\")",
        "@row(is_on, \"false\") + @claim(\"purpose\", \"lock\")",
        "not (@row(is_on, \"true\") and @claim(\"purpose\", \"lock\"))",
    ] {
        assert_eq!(asked(met), None, "{met}");
    }
    for kept in ["@row(is_on, \"false\") and @claim(\"purpose\", \"lock\")", "not owner and @claim(\"purpose\", \"lock\")"] {
        assert_eq!(asked(kept), lock, "{kept}");
    }
    let barred = asked("not @claim(\"purpose\", \"lock\")");
    assert!(barred.is_some() && barred != lock);
    assert_eq!(asked("not (@row(is_on, \"true\") + @claim(\"purpose\", \"lock\"))"), barred);
}

#[test]
fn the_clause_is_refused_where_it_would_say_nothing() {
    let term = "= not @claim(\"purpose\", \"lock\")";
    for (clause, why) in [
        (format!("  require written insert {term}"), "an insert has no stored row"),
        (format!("  require written delete {term}"), "a delete writes no row"),
        (format!("  require written edit {term}"), "only `update` does"),
        (format!("  require written update {term}\n  require written update {term}"), "more than once"),
        ("  require written update = @scoped".to_string(), "widening term"),
    ] {
        let said = refusal(&clause);
        assert!(said.contains(why), "{clause}: {said}");
    }
    let uneditable = spec(&format!("  require written update {term}")).replace("owner @rls maps update", "owner @rls predicate");
    let said = validate(&parsed(&uneditable)).expect_err("nothing to restrict").to_string();
    assert!(said.contains("no @rls permission maps update"), "{said}");
    let long = spec(&format!("  require written update {term}")).replace("table devices", &format!("table {}", "d".repeat(49)));
    let said = validate(&parsed(&long)).expect_err("too long a name").to_string();
    assert!(said.contains("Postgres cuts a name at 63"), "{said}");
}

#[test]
fn the_clause_warns_where_no_policy_shows_the_row() {
    let warned = |src: &str| validate_warnings(&parsed(src)).iter().filter(|w| w.to_string().contains("this clause is never asked")).count();
    let clause = spec("  require written update = not @claim(\"purpose\", \"lock\")");
    assert_eq!(warned(&clause), 0);
    let unshown = clause.replacen("owner @rls maps select", "owner @rls predicate", 1);
    assert_eq!(warned(&unshown), 1);
    let beside =
        |table: &str, says: &str| format!("{unshown}object beside {{\n  table {table}\n  scoped estate\n  relation owner: member via owner_id\n  {says}\n}}\n");
    let view = "permission view = owner @rls maps select";
    assert_eq!(warned(&beside("devices", view)), 0, "another object of the table shows the row");
    assert_eq!(warned(&beside("others", view)), 1, "an object of another table shows nothing of it");
    assert_eq!(
        warned(&unshown.replacen("  require written", "  admit select = @kind(\"robot\") and @within(estate)\n  require written", 1)),
        0,
        "an admit arm shows it"
    );
}

#[test]
fn a_permission_may_still_be_named_written() {
    let named =
        spec("  require written = @claim(\"purpose\", \"lock\")").replace("permission edit ", "permission written ").replace("device->edit", "device->written");
    assert!(sql(&named).contains("devices_update_require"));
}
