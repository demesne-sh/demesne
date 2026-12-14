use demesne_syntax::{GrantAdmits, GrantAnyone, GrantRole, Repr, ViaGrant, parse};

fn spec(grant: &str) -> String {
    format!(
        "subject member {{ anchor workspace; reach self; identifies sub; roles none }}\nobject doc {{\n  table docs\n  scoped workspace\n  relation owner: member via owner_id\n  relation grantee: member via grant doc_acl(doc_id, principal_kind, principal_id, access){grant}\n  permission view = owner + grantee:read @rls maps select\n}}\n"
    )
}

fn admits(grant: &str) -> (Vec<GrantAdmits>, bool) {
    let s = parse(&spec(grant)).unwrap_or_else(|e| panic!("{grant:?} doesn't parse: {e}"));
    match &s.objects[0].relations[1].repr {
        Repr::Grant(vg) => (vg.admits.clone(), vg.tracked),
        other => panic!("the grantee relation is not a grant: {other:?}"),
    }
}

fn rule(access: &str, also: &[&str]) -> GrantAdmits {
    GrantAdmits { access: access.into(), also: also.iter().map(|c| (*c).to_string()).collect() }
}

#[test]
fn a_grant_relation_says_which_classes_each_class_admits() {
    assert_eq!(admits(""), (vec![], false));
    assert_eq!(admits(" read admits write, delete"), (vec![rule("read", &["write", "delete"])], false));
    assert_eq!(admits(" read admits write write admits delete tracked"), (vec![rule("read", &["write"]), rule("write", &["delete"])], true));
    assert_eq!(admits(" where kind = \"doc\" read admits delete tracked"), (vec![rule("read", &["delete"])], true));
}

#[test]
fn an_admits_clause_names_at_least_one_class() {
    for clause in [" read admits", " read admits tracked"] {
        let src = spec(clause).replace(" admits tracked", " admits\n  tracked");
        let err = parse(&src).expect_err("an admits clause naming no class parses");
        assert!(err.to_string().ends_with("\"read\" admits no class: name the classes it admits after `admits`, on its line"), "{clause:?}: {err}");
    }
}

fn grant(clauses: &str) -> ViaGrant {
    let s = parse(&spec(clauses)).unwrap_or_else(|e| panic!("{clauses:?} doesn't parse: {e}"));
    match &s.objects[0].relations[1].repr {
        Repr::Grant(vg) => vg.clone(),
        other => panic!("the grantee relation is not a grant: {other:?}"),
    }
}

#[test]
fn a_grant_relation_names_its_grants_to_a_role_and_to_anyone() {
    let plain = grant(" read admits write");
    assert_eq!((plain.role, plain.anyone), (None, None));
    let both = grant(" where kind = \"doc\" role \"role\" held held_roles anyone \"anyone\" at write, delete read admits write tracked");
    assert_eq!(both.role, Some(GrantRole { kind: "role".into(), claim: "held_roles".into() }));
    assert_eq!(both.anyone, Some(GrantAnyone { kind: "anyone".into(), at: vec!["write".into(), "delete".into()] }));
    assert_eq!((both.admits, both.tracked), (vec![rule("read", &["write"])], true));
    let everywhere = grant(" anyone \"public\"");
    assert_eq!(everywhere.anyone, Some(GrantAnyone { kind: "public".into(), at: vec![] }));
    assert!(everywhere.anyone.as_ref().is_some_and(|a| a.admits_at("read") && a.admits_at("delete")), "{everywhere:?}");
    assert!(both.anyone.as_ref().is_some_and(|a| !a.admits_at("read") && a.admits_at("write")), "{:?}", both.anyone);
}

#[test]
fn a_grant_to_a_role_names_the_claim_its_holders_carry() {
    let err = parse(&spec(" role \"role\" read admits write")).expect_err("a role grant naming no claim parses");
    assert!(err.to_string().contains("expected keyword \"held\""), "{err}");
    let err = parse(&spec(" anyone at write")).expect_err("an anyone grant naming no kind parses");
    assert!(err.to_string().contains("expected STRING"), "{err}");
}
