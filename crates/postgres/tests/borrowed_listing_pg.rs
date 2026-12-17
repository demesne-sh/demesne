use demesne_model::{SpecExt, SurfaceExt};
use postgres::{Client, NoTls};
use std::collections::{BTreeMap, BTreeSet};

const ROWS: &str = "demesne_lent_rows";
const AUTH: &str = "demesne_lent_auth";
const CALLER: &str = "demesne_lent_caller";

const SPEC: &str = r#"
topology { level estate }
vocabulary staff { permission folders:read permission folders:write implies folders:read }
rolestore staff {
  assignments role_grants
  kind        grantee_kind = "staff"
  subject     grantee_id
  scope       estate_id
  rolejoin    role_id roles id key
  permissions permissions
  held claim held_verbs
}
subject staff  { anchor estate; reach descendants; identifies sub; roles configurable staff; binds admin }
subject person { anchor estate; reach self; identifies person_id; roles none; binds owner }
object cabinet {
  table  cabinets
  scoped estate
  relation keeper: person via grant cabinet_acl(cabinet_id, principal_kind, principal_id, access)
  permission view = keeper:read + mode access = "open" @rls maps select
  admit select    = @within(estate) and @kind("robot")
}
object folder {
  table  folders
  scoped estate
  relation in_cabinet: cabinet via object cabinet->view on cabinet_id
  relation reader:     person  via grant folder_acl(folder_id, principal_kind, principal_id, access)
  permission view = @holds(folders:read) + reader:read + (@claim("audit", "yes") and not @row(state, "sealed")) + in_cabinet @rls maps select
}
object note {
  table  notes
  scoped estate
  relation writer:    person via author_id
  relation in_folder: folder via object folder->view on folder_id
  relation guest:     person via grant note_acl(note_id, principal_kind, principal_id, access)
  relation parent:    person via composition note_links(child_id, parent_id)
  permission view = writer + guest:read + (in_folder and @row(shared, "yes")) + parent @rls maps select
}
object draft {
  table  drafts
  scoped estate
  relation writer:    person via author_id
  relation in_folder: folder via object folder->view on folder_id
  relation guest:     person via grant draft_acl(draft_id, principal_kind, principal_id, access)
  permission view = (writer + guest:read) and not in_folder @rls maps select
}
object memo {
  table  memos
  scoped estate
  relation writer:    person via author_id
  relation in_folder: folder via object folder->view on folder_id
  relation guest:     person via grant memo_acl(memo_id, principal_kind, principal_id, access)
  permission view = guest:read and not (writer and not in_folder) @rls maps select
}
object plan {
  table  plans
  scoped estate
  relation guest: staff via grant plan_acl(plan_id, principal_kind, principal_id, access)
  permission view = guest:read and @holds(folders:read) @rls maps select
}
object ledger {
  table  ledgers
  scoped estate
  relation guest: staff via grant ledger_acl(ledger_id, principal_kind, principal_id, access)
  permission view = (guest:read + @holds(folders:read)) and not @row(state, "sealed") @rls maps select
}
"#;

const DATA: &str = "
CREATE TABLE roles (id text PRIMARY KEY, key text, permissions text[]);
CREATE TABLE role_grants (grantee_kind text, grantee_id text, estate_id text, role_id text);
CREATE TABLE cabinets (id text PRIMARY KEY, estate_id text, access text);
CREATE TABLE cabinet_acl (cabinet_id text, principal_kind text, principal_id text, access text);
CREATE TABLE folders (id text PRIMARY KEY, estate_id text, cabinet_id text, state text);
CREATE TABLE folder_acl (folder_id text, principal_kind text, principal_id text, access text);
CREATE TABLE notes (id text PRIMARY KEY, estate_id text, author_id text, folder_id text, shared text);
CREATE TABLE note_acl (note_id text, principal_kind text, principal_id text, access text);
CREATE TABLE note_links (child_id text, parent_id text);
CREATE TABLE drafts (id text PRIMARY KEY, estate_id text, author_id text, folder_id text);
CREATE TABLE draft_acl (draft_id text, principal_kind text, principal_id text, access text);
CREATE TABLE memos (id text PRIMARY KEY, estate_id text, author_id text, folder_id text);
CREATE TABLE memo_acl (memo_id text, principal_kind text, principal_id text, access text);
CREATE TABLE plans (id text PRIMARY KEY, estate_id text);
CREATE TABLE plan_acl (plan_id text, principal_kind text, principal_id text, access text);
CREATE TABLE ledgers (id text PRIMARY KEY, estate_id text, state text);
CREATE TABLE ledger_acl (ledger_id text, principal_kind text, principal_id text, access text);
INSERT INTO roles VALUES ('r_writer', 'writer', ARRAY['folders:write']), ('r_none', 'none', '{}');
INSERT INTO role_grants VALUES ('staff', 'holder', 'e1', 'r_writer'), ('staff', 'idle', 'e1', 'r_none');
INSERT INTO cabinets VALUES ('c_open', 'e1', 'open'), ('c_shut', 'e1', 'shut');
INSERT INTO cabinet_acl VALUES ('c_shut', 'person', 'keeper', 'read');
INSERT INTO folders VALUES ('f_open', 'e1', 'c_open', 'live'), ('f_shut', 'e1', 'c_shut', 'live'), ('f_sealed', 'e1', NULL, 'sealed');
INSERT INTO folder_acl VALUES ('f_sealed', 'person', 'reader', 'read');
INSERT INTO notes VALUES ('n_own', 'e1', 'writer', NULL, 'yes'), ('n_open', 'e1', 'writer', 'f_open', 'yes'), ('n_shut', 'e1', 'writer', 'f_shut', 'yes'),
  ('n_sealed', 'e1', 'writer', 'f_sealed', 'yes'), ('n_kept', 'e1', 'writer', 'f_open', 'no'), ('n_child', 'e1', NULL, NULL, 'no');
INSERT INTO note_acl VALUES ('n_kept', 'person', 'guest', 'read');
INSERT INTO note_links VALUES ('n_child', 'n_shut');
INSERT INTO drafts VALUES ('d_own', 'e1', 'writer', NULL), ('d_open', 'e1', 'writer', 'f_open'), ('d_shut', 'e1', 'writer', 'f_shut'), ('d_sealed', 'e1', 'reader', 'f_sealed');
INSERT INTO draft_acl VALUES ('d_sealed', 'person', 'guest', 'read');
INSERT INTO memos VALUES ('m_open', 'e1', 'guest', 'f_open'), ('m_shut', 'e1', 'guest', 'f_shut'), ('m_sealed', 'e1', 'guest', 'f_sealed'),
  ('m_kept', 'e1', 'keeper', 'f_shut'), ('m_read', 'e1', 'reader', 'f_sealed');
INSERT INTO memo_acl SELECT id, 'person', who, 'read' FROM memos, unnest(ARRAY['guest', 'reader', 'keeper']) who;
INSERT INTO plans VALUES ('p_1', 'e1');
INSERT INTO plan_acl VALUES ('p_1', 'staff', 'holder', 'read'), ('p_1', 'staff', 'idle', 'read');
INSERT INTO ledgers VALUES ('l_live', 'e1', 'live'), ('l_sealed', 'e1', 'sealed');
INSERT INTO ledger_acl VALUES ('l_live', 'staff', 'idle', 'read'), ('l_sealed', 'staff', 'idle', 'read');
";

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Reader {
    source: String,
    kind: Option<String>,
    id: Option<String>,
    claims: Vec<(String, Option<String>)>,
}

#[derive(Debug, Clone, Copy)]
struct Session {
    sub: &'static str,
    person: &'static str,
    held: &'static str,
    audit: bool,
}

impl Session {
    fn claims(self) -> BTreeMap<&'static str, &'static str> {
        [("estate_id", "e1"), ("sub", self.sub), ("person_id", self.person), ("audit", if self.audit { "yes" } else { "" })]
            .into_iter()
            .filter(|(_, v)| !v.is_empty())
            .collect()
    }

    fn json(self) -> String {
        let fields: Vec<String> = self.claims().iter().map(|(k, v)| format!("\"{k}\":\"{v}\"")).collect();
        format!("{{{},\"held_verbs\":{}}}", fields.join(","), self.held)
    }

    fn is_listed_as(self, reader: &Reader) -> bool {
        if let Some(id) = reader.id.as_deref() {
            return match reader.kind.as_deref() {
                Some("staff") => id == self.sub,
                Some("person") => id == self.person,
                other => panic!("a principal of kind {other:?}"),
            };
        }
        if reader.source == "held" {
            return self.held.contains("folders:");
        }
        let claims = self.claims();
        reader.claims.iter().all(|(key, value)| claims.get(key.as_str()).copied() == value.as_deref())
    }
}

fn install(db: &mut Client) -> demesne_syntax::Spec {
    let s = demesne_syntax::parse(&format!("definers schema \"{AUTH}\"\ntables schema \"{ROWS}\"\n{SPEC}")).expect("the spec parses");
    demesne_emit_sql::validate(&s).unwrap_or_else(|e| panic!("{e}"));
    let sql = demesne_emit_sql::Sql::new(&s);
    let (defs, rls) = (sql.emit_definers().expect("the definers compile"), sql.emit_rls().expect("the policies compile"));
    db.batch_execute(&format!(
        "DROP SCHEMA IF EXISTS {ROWS} CASCADE; DROP SCHEMA IF EXISTS {AUTH} CASCADE; CREATE SCHEMA {ROWS}; CREATE SCHEMA {AUTH};
         DO $$ BEGIN CREATE ROLE {CALLER} NOLOGIN; EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$;
         SET search_path = {ROWS};{DATA}"
    ))
    .expect("fresh schemas and tables");
    for stmt in [demesne_emit_sql::definers_sql(&defs), rls.enablement_sql(), rls.policy_sql(CALLER)] {
        db.batch_execute(&stmt).unwrap_or_else(|e| panic!("apply: {e}\n{stmt}"));
    }
    db.batch_execute(&format!("GRANT USAGE ON SCHEMA {ROWS}, {AUTH} TO {CALLER}; GRANT SELECT ON ALL TABLES IN SCHEMA {ROWS} TO {CALLER};")).expect("grants");
    s
}

fn admitted(db: &mut Client, s: Session, table: &str) -> BTreeSet<String> {
    let mut tx = db.transaction().expect("a transaction");
    tx.batch_execute(&format!("SET LOCAL ROLE {CALLER}")).expect("the caller role");
    tx.execute("SELECT set_config('request.jwt.claims', $1, true)", &[&s.json()]).expect("the claims");
    let ids = tx.query(&format!("SELECT id FROM {table}"), &[]).expect("the read").iter().map(|r| r.get(0)).collect();
    tx.rollback().expect("rollback");
    ids
}

fn listing(db: &mut Client, spec: &demesne_syntax::Spec, object: &str) -> BTreeMap<String, Vec<Reader>> {
    let surface = spec.conditional_resource_access_surface(object).expect("the object lists its readers");
    let table = &spec.object_by_name(object).expect("the object").table;
    let ids: Vec<String> = db.query(&format!("SELECT id FROM {table}"), &[]).expect("every row").iter().map(|r| r.get(0)).collect();
    ids.into_iter()
        .map(|id| {
            let rows = db.query(&surface.accessors_sql(), &[&id]).unwrap_or_else(|e| panic!("{object}: {e}"));
            let readers = rows.iter().map(|r| {
                let pairs = |at: usize| r.get::<_, Option<Vec<Option<String>>>>(at).unwrap_or_default();
                let claims = if surface.is_conditional() { pairs(4).into_iter().flatten().zip(pairs(5)).collect() } else { Vec::new() };
                Reader { source: r.get(0), kind: r.get(1), id: r.get(2), claims }
            });
            let readers: Vec<Reader> = readers.collect();
            (id, readers)
        })
        .collect()
}

fn sessions() -> Vec<Session> {
    let mut out = Vec::new();
    for sub in ["", "holder", "idle"] {
        for person in ["", "writer", "guest", "reader", "keeper"] {
            for held in ["[]", "[\"folders:read\"]", "[\"folders:write\"]"] {
                out.extend([false, true].map(|audit| Session { sub, person, held, audit }));
            }
        }
    }
    out
}

struct Judged {
    missed: Vec<String>,
    extra: Vec<String>,
    outcomes: BTreeSet<bool>,
    by: BTreeSet<String>,
}

fn judge(db: &mut Client, spec: &demesne_syntax::Spec, object: &str, sessions: &[Session]) -> Judged {
    let table = spec.object_by_name(object).expect("the object").table.clone();
    let listed = listing(db, spec, object);
    let mut out = Judged { missed: Vec::new(), extra: Vec::new(), outcomes: BTreeSet::new(), by: BTreeSet::new() };
    for &s in sessions {
        let reads = admitted(db, s, &table);
        for (id, readers) in &listed {
            let by: Vec<&Reader> = readers.iter().filter(|r| s.is_listed_as(r)).collect();
            out.outcomes.insert(reads.contains(id));
            out.by.extend(by.iter().filter(|_| reads.contains(id)).map(|r| r.source.clone()));
            match (reads.contains(id), by.is_empty()) {
                (true, true) => out.missed.push(format!("{id}: {s:?}")),
                (false, false) => out.extra.push(format!("{id}: {s:?} by {by:?}")),
                _ => {}
            }
        }
    }
    out
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_listing_covers_every_caller_the_policy_admits_through_what_it_borrows() {
    let url = std::env::var("DEMESNE_PG_URL").ok().filter(|v| !v.is_empty()).expect("set $DEMESNE_PG_URL to run the borrowed listings against a live Postgres");
    let mut db = Client::connect(&url, NoTls).expect("connect to $DEMESNE_PG_URL");
    let spec = install(&mut db);
    let both = BTreeSet::from([false, true]);
    let every = sessions();
    let one_identity: Vec<Session> = every.iter().copied().filter(|s| s.sub.is_empty() || s.person.is_empty()).collect();
    for (object, sources, exact, sessions) in [
        ("folder", &["claim", "grant", "held", "holds", "mode"][..], true, &every),
        ("note", &["claim", "grant", "held", "holds", "mode", "owner"], true, &every),
        ("draft", &["grant", "owner"], false, &every),
        ("memo", &["claim", "grant", "held", "mode"], false, &one_identity),
        ("plan", &["grant"], false, &every),
        ("ledger", &["grant", "held", "holds"], false, &every),
    ] {
        let judged = judge(&mut db, &spec, object, sessions);
        assert!(judged.missed.is_empty(), "{object} misses readers the policy admits:\n{}", judged.missed.join("\n"));
        assert_eq!(
            judged.extra.is_empty(),
            exact,
            "{object} lists readers the policy refuses only where {object}s_admits decides:\n{}",
            judged.extra.join("\n")
        );
        assert_eq!(judged.outcomes, both, "{object}: the grid both admits and refuses");
        assert_eq!(judged.by.iter().map(String::as_str).collect::<Vec<_>>(), sources, "{object}: each way in is asked about");
    }
    db.batch_execute(&format!("RESET search_path; DROP SCHEMA {ROWS} CASCADE; DROP SCHEMA {AUTH} CASCADE;")).expect("drop the schemas");
}
