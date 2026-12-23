mod hoisted;

use demesne_emit_sql::{GenFn, Sql};

const SPEC: &str = r#"
topology { level estate }
subject member { anchor estate; reach self; identifies sub; roles none }
subject stand_in { anchor estate; reach self; identifies stand_in_for; roles none; transient }
object note {
  table notes
  scoped estate
  relation owner: member via owner_id
  relation stood: stand_in via stood_id
  relation shared: member via edge note_shares(member_id, held_id) key rule
  relation led: member via edge note_shares(member_id, held_id) key rule on team_id
  relation under: member via composition note_tree(below_id, above_id)
  permission view = owner + stood + some r in rules_live (shared + led) + (@scoped and @row(part, "true") and not under) @rls maps select
}
"#;

fn text(f: &GenFn) -> String {
    hoisted::plain(&f.create_sql())
}

fn made() -> (Vec<String>, Vec<GenFn>) {
    let s = demesne_syntax::parse(SPEC).expect("the spec parses");
    demesne_emit_sql::validate(&s).expect("the spec validates");
    let sql = Sql::new(&s);
    let policies = sql.emit_rls().expect("the policies compile").policies.into_iter().map(|p| p.using).collect();
    (policies, sql.emit_definers().expect("the definers compile"))
}

#[test]
fn only_an_upper_bound_decides_a_relation_where_the_row_names_nobody() {
    let (policies, defs) = made();
    let (upper, rest): (Vec<_>, Vec<_>) = defs.iter().map(|f| (f.name.as_str(), text(f))).partition(|(name, _)| name.contains("_upper"));
    assert!(!upper.is_empty(), "the composition under `not` has an upper bound");
    let others: Vec<(&str, String)> = policies.into_iter().map(|p| ("a policy", p)).chain(rest).collect();
    for decided in ["(owner_id IS NOT NULL AND owner_id = ", "(stood_id IS NOT NULL AND stood_id = ", "(notes.team_id IS NOT NULL AND auth.note_led_keyed("] {
        assert!(upper.iter().any(|(_, sql)| sql.contains(decided)), "missing `{decided}` in:\n{upper:#?}");
        for (name, sql) in &others {
            assert!(!sql.contains(decided), "`{decided}` in {name}:\n{sql}");
        }
    }
}
