use demesne_syntax::parse;

fn refusals(subjects: &str) -> String {
    let src = format!(
        "topology {{ level estate }}
subject member {{ anchor estate; reach self; identifies sub; roles none }}
subject guest {{ anchor estate; reach self; identifies sub; roles none }}
subject token {{ anchor estate; reach self; identifies token_id; roles none }}
object book {{
  table books
  scoped estate
  relation owner: {subjects} via owner_id
  permission view = owner @rls maps select
}}
"
    );
    let s = parse(&src).unwrap_or_else(|e| panic!("{e}\n{src}"));
    demesne_emit_sql::validate(&s).err().map(|e| e.to_string()).unwrap_or_default()
}

#[test]
fn a_subject_whose_claim_a_relation_never_compares_is_refused() {
    for subjects in ["member", "token", "member | guest"] {
        assert_eq!(refusals(subjects), "", "{subjects}");
    }
    for (subjects, never) in [("member | token", "token"), ("token | member", "member"), ("member | guest | token", "token")] {
        let said = refusals(subjects);
        assert!(said.contains(&format!("so no \"{never}\" is ever admitted by it")), "{subjects}: {said}");
    }
}
