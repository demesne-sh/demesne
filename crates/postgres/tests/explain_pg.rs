use demesne_model::SpecExt;
use demesne_postgres::{ReadTarget, explain_read, explain_read_with_plan};
use demesne_runtime::SettingLifetime;
use postgres::{Client, NoTls};

const SPEC: &str = r#"
tables schema "demesne_explain_rows"
definers schema "demesne_explain_auth"
topology { level tenant }
subject member { anchor tenant reach self identifies uid roles none binds owner }
object document {
  table documents
  scoped tenant
  relation viewer: member via viewer_id
  relation member: member via member_id
  relation banned: member via banned_id
  relation shared: member via grant shares(document_id, principal_kind, principal_id, access)
  permission view = viewer and member and not banned @rls maps select
  require view = @row(state, "open")
}
"#;

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn explanations_observe_live_rls_without_revealing_hidden_rows() {
    let url = std::env::var("DEMESNE_PG_URL").expect("set DEMESNE_PG_URL to run explanations against Postgres");
    let mut db = Client::connect(&url, NoTls).expect("connect");
    let spec = demesne_syntax::parse(SPEC).expect("parse");
    demesne_emit_sql::validate(&spec).expect("validate");
    db.batch_execute(
        "DROP SCHEMA IF EXISTS demesne_explain_rows CASCADE; DROP SCHEMA IF EXISTS demesne_explain_auth CASCADE;
        CREATE SCHEMA demesne_explain_rows; CREATE SCHEMA demesne_explain_auth;
        DO $$ BEGIN CREATE ROLE authenticated NOLOGIN; EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$;
        CREATE TABLE demesne_explain_rows.documents (id text PRIMARY KEY, tenant_id text, viewer_id text, member_id text, banned_id text, state text);
        INSERT INTO demesne_explain_rows.documents VALUES
        ('yes', 'west', 'alice', 'alice', 'bob', 'open'),
        ('banned', 'west', 'alice', 'alice', 'alice', 'open'),
        ('closed', 'west', 'alice', 'alice', 'bob', 'closed'),
        ('public', 'west', 'bob', 'bob', 'alice', 'open');
        GRANT USAGE ON SCHEMA demesne_explain_rows, demesne_explain_auth TO authenticated;
        GRANT SELECT ON demesne_explain_rows.documents TO authenticated;
        CREATE TABLE demesne_explain_rows.shares(document_id text, principal_kind text, principal_id text, access text);
        INSERT INTO demesne_explain_rows.shares VALUES ('yes', 'member', 'alice', 'read'), ('yes', 'member', 'secret', 'read');
        GRANT SELECT ON demesne_explain_rows.shares TO authenticated;
        ALTER TABLE demesne_explain_rows.shares ENABLE ROW LEVEL SECURITY;
        CREATE POLICY visible_shares ON demesne_explain_rows.shares USING (principal_id = current_setting('request.jwt.claims')::jsonb->>'uid');",
    )
    .expect("fixture");
    let rls = demesne_emit_sql::Sql::new(&spec).emit_rls().expect("compile");
    db.batch_execute(&rls.enablement_sql()).expect("RLS");
    db.batch_execute(&rls.policy_sql("authenticated")).expect("policies");
    db.batch_execute(
        "CREATE POLICY extra ON demesne_explain_rows.documents FOR SELECT TO authenticated USING (id = 'public');
        CREATE POLICY null_arm ON demesne_explain_rows.documents FOR SELECT TO PUBLIC USING (NULL::boolean);
        CREATE POLICY other_role ON demesne_explain_rows.documents FOR SELECT TO postgres USING (true);",
    )
    .expect("live additions");
    let session = spec.session();
    let target = ReadTarget::new(spec.table_schema(), "documents", "id");
    let plan = demesne_emit_sql::Sql::new(&spec).explain_permission("document", "view").expect("plan");
    let mut passed = 0;
    let mut denied = 0;
    for uid in ["alice", "bob", "unknown"] {
        for tenant in ["west", "east"] {
            let claims = format!(r#"{{"uid":"{uid}","tenant_id":"{tenant}"}}"#);
            for id in ["yes", "banned", "closed", "public", "missing", "x' OR true --"] {
                let result = explain_read_with_plan(&mut db, &target, &session, &claims, id, Some(&plan)).expect("explain");
                let mut tx = db.transaction().expect("transaction");
                tx.batch_execute(&session.set_role_sql(SettingLifetime::Transaction)).expect("role");
                tx.execute(&session.claims_set_sql(SettingLifetime::Transaction), &[&claims]).expect("claims");
                let actual: bool =
                    tx.query_one("SELECT EXISTS (SELECT 1 FROM demesne_explain_rows.documents WHERE id = $1)", &[&id]).expect("real read").get(0);
                tx.rollback().expect("rollback");
                assert_eq!(result.visible, actual, "{uid}/{tenant}/{id}: {result:?}");
                passed += usize::from(actual);
                denied += usize::from(!actual);
                assert_evidence(&result, id);
                assert_details(&result, uid, tenant, id);
            }
        }
    }
    assert!(passed > 0 && denied > 0, "{passed} visible; {denied} absent or hidden");
    for claims in ["[]", "null", "invalid"] {
        explain_read(&mut db, &target, &session, claims, "yes").expect_err(claims);
    }
    db.batch_execute("ALTER TABLE demesne_explain_rows.documents DISABLE ROW LEVEL SECURITY").expect("disable");
    let error = explain_read(&mut db, &target, &session, "{}", "yes").expect_err("refuse disabled RLS");
    assert!(error.to_string().contains("active RLS"), "{error}");
    let current: String = db.query_one("SELECT current_user::text", &[]).expect("role").get(0);
    assert_ne!(current, "authenticated", "role escaped the transaction");
    db.batch_execute("DROP SCHEMA demesne_explain_rows CASCADE; DROP SCHEMA demesne_explain_auth CASCADE").expect("cleanup");
}

fn assert_evidence(result: &demesne_postgres::ReadExplanation, id: &str) {
    if !result.visible {
        assert!(result.policies.is_empty(), "hidden evidence: {result:?}");
        return;
    }
    assert!(result.policies.iter().any(|p| p.name == "documents_select_require" && p.result == Some(true)), "{result:?}");
    assert!(result.policies.iter().any(|p| p.name == "null_arm" && p.result.is_none()), "{result:?}");
    assert!(!result.policies.iter().any(|p| p.name == "other_role"), "{result:?}");
    if id == "public" {
        assert!(result.policies.iter().any(|p| p.name == "extra" && p.result == Some(true)), "{result:?}");
    }
}

fn assert_details(result: &demesne_postgres::ReadExplanation, uid: &str, tenant: &str, id: &str) {
    if result.visible {
        let root = &result.branches[0];
        assert_eq!(root.unavailable, None, "{uid}/{tenant}/{id}: {root:?}");
        assert_eq!(root.result, result.policies.iter().find(|p| p.name == "documents_select").expect("policy").result, "{uid}/{tenant}/{id}: {root:?}");
        let banned = result.branches.iter().find(|b| b.rule == "banned").expect("banned branch");
        assert_eq!(banned.result, Some(tenant == "west" && if id == "yes" { uid == "bob" } else { uid == "alice" }), "{uid}/{tenant}/{id}: {banned:?}");
        let shares = result.relationships.iter().find(|r| r.name == "shared").expect("shared");
        assert_eq!(shares.unavailable, None, "{shares:?}");
        assert!(shares.records.iter().all(|r| !r.contains("secret")), "{shares:?}");
        if id == "yes" && uid == "alice" {
            assert_eq!(shares.records.len(), 1, "{shares:?}");
        }
    } else {
        assert!(result.branches.is_empty() && result.relationships.is_empty(), "hidden details: {result:?}");
    }
}
