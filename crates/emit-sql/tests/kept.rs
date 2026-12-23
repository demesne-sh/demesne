use demesne_emit_sql::{Sql, Volatility};
use demesne_syntax::Spec;

fn src(clause: &str) -> String {
    format!(
        "topology {{ level estate }}\nsubject member {{ anchor estate; reach self; identifies sub; roles none }}\nobject badge {{\n  table badges\n  scoped estate\n  relation owner: member via owner_id\n  permission view = owner @rls maps select\n  permission edit = owner @rls maps update\n  {clause}\n}}\n"
    )
}

fn compile(clause: &str) -> Result<Spec, String> {
    let s = demesne_syntax::parse(&src(clause)).map_err(|e| e.to_string())?;
    demesne_emit_sql::validate(&s).map_err(|e| e.to_string())?;
    Ok(s)
}

#[test]
fn a_kept_column_is_held_to_the_stored_row_in_the_check_alone() {
    let s = compile("require written update = @kept(pool, grade) + (@claim(\"act\", \"move\") and @kept(grade))").expect("compiles");
    let policies = Sql::new(&s).emit_rls().expect("the policies compile").policies;
    let written = policies.iter().find(|p| p.name == "badges_update_written").expect("the clause's policy");
    assert_eq!(written.using, "true");
    for call in ["auth.badges_kept_1(id, ROW(pool, grade))", "auth.badges_kept_2(id, ROW(grade))"] {
        assert!(written.check.contains(call), "{call}: {}", written.check);
    }
    assert!(policies.iter().filter(|p| p.name != "badges_update_written").all(|p| !p.using.contains("_kept_") && !p.check.contains("_kept_")));
}

#[test]
fn the_function_reads_the_row_as_it_stands_and_not_as_the_statement_found_it() {
    let s = compile("require written update = @kept(pool, grade)").expect("compiles");
    let fns = Sql::new(&s).emit_definers().expect("the functions compile");
    let kept = fns.iter().find(|f| f.name == "badges_kept_1").expect("the function").create_sql();
    for part in [
        "auth.badges_kept_1(demesne_key text, demesne_kept record)",
        "\nVOLATILE\n",
        "SECURITY DEFINER",
        "EXISTS (SELECT 1 FROM badges WHERE badges.id = demesne_key AND ROW(badges.pool, badges.grade) *= demesne_kept)",
    ] {
        assert!(kept.contains(part), "{part}: {kept}");
    }
    assert!(fns.iter().filter(|f| f.name != "badges_kept_1").all(|f| f.volatility == Volatility::Stable), "every other function stays STABLE");
}

#[test]
fn a_kept_column_is_refused_where_no_stored_row_is_at_hand_or_the_words_say_nothing() {
    for (clause, why) in [
        ("require edit = @kept(pool)", "write it in a `require written update`"),
        ("permission move = owner and @kept(pool) @rls maps insert", "it may appear only in a `require written update`"),
        ("require written update = not @kept(pool)", "would demand that a column changes"),
        ("require written update = @kept(pool, grade, pool)", "names a column twice"),
        ("require written update = @kept(pool, id)", "names the object's key"),
    ] {
        let e = compile(clause).expect_err("refused");
        assert!(e.contains(why), "{clause}: {e}");
    }
}
