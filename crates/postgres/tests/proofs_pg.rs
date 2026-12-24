use postgres::{Client, NoTls};

const CALLER: &str = "demesne_proofs_caller";

const RULES: &str = r#"topology { level estate level floor parent estate }
subject member { anchor estate; reach self; identifies sub; roles none }
grant wide at floor via claim span = "estate" confers select
prove claim span = "estate" by estates->spans at claim estate_id
object estates {
  table estates
  scoped estate
  relation keeper: member via keeper_id
  permission view = @scoped @rls maps select
  permission spans = keeper and @row(state, "open") @rls predicate
}
object shelf {
  table shelves
  scoped estate
  permission view = @scoped @rls maps select
  permission across = @claim("span", "estate") and @row(state, "open") @rls predicate
}
object by_a_term {
  table by_a_term
  scoped estate
  permission view = @within(estate) and @row(state, "open") and (@claim("span", "estate") + @claim("span", "beneath")) @rls maps select
}
object by_a_borrow {
  table by_a_borrow
  scoped estate
  relation shelf: shelf via object shelf->across on shelf_id
  permission view = @scoped and shelf @rls maps select
}
object by_a_grant {
  table by_a_grant
  scoped estate > floor
  permission view = @scoped @rls maps select
}
object by_a_not {
  table by_a_not
  scoped estate
  permission view = @scoped and not @claim("span", "estate") @rls maps select
}
object by_a_turned_borrow {
  table by_a_turned_borrow
  scoped estate
  relation shelf: shelf via object shelf->across on shelf_id
  permission view = @scoped and not shelf @rls maps select
}
object doc {
  table docs
  scoped estate
  nested 1
  relation keeper: member via keeper_id
  relation tree: doc via composition doc_routes(below_id, above_id) where chain = "tree"
      path route along ( every h in route_hops(route) ( @holds_at(doc_id, rule for update) ) )
  relation side: doc via composition doc_routes(below_id, above_id) where chain = "side"
      path route along ( every h in route_hops(route) ( @holds_at(doc_id, rule for update) ) )
  permission view = @scoped @rls maps select
  permission edit = @scoped and some r in rules_live prefix "write." held rules_held (every s in rule_slots(rule) where role = "require" nonempty (
      (@slot(kind, "keep") and keeper) + (@slot(kind, "tree") and tree) + (@slot(kind, "side") and side))) @rls maps update
  permission ruled = @scoped and (@claim("span", "estate") + (@scoped and @row(state, "open"))) and some r in rules_live prefix "write." held rules_held (every s in rule_slots(rule) where role = "require" nonempty (
      (@slot(kind, "keep") and keeper) + (@slot(kind, "tree") and tree) + (@slot(kind, "side") and side))) @rls predicate
}
object by_a_chain {
  table by_a_chain
  scoped estate
  relation of: doc via object doc->ruled on doc_id
  permission view = @scoped and of @rls maps select
}
object by_a_turned_chain {
  table by_a_turned_chain
  scoped estate
  relation of: doc via object doc->ruled on doc_id
  permission view = @scoped and not of @rls maps select
}
object by_a_need {
  table by_a_need
  scoped estate
  relation keeper: member via keeper_id
  relation shelf: shelf via object shelf->across on shelf_id
  permission view = @scoped and some r in tags (every s in setting slots where role = "require" nonempty and none where role = "except" ((@slot(kind, "across") and shelf) + (@slot(kind, "kept") and keeper))) @rls maps select
}
object by_an_except {
  table by_an_except
  scoped estate
  relation keeper: member via keeper_id
  relation shelf: shelf via object shelf->across on shelf_id
  permission view = @scoped and some r in tags (every s in setting slots where role = "require" nonempty and none where role = "except" ((@slot(kind, "across") and shelf) + (@slot(kind, "kept") and keeper))) @rls maps select
}
"#;

const SLOTS: &str = r#"{"need":[{"role":"require","kind":"across"}],"except":[{"role":"require","kind":"kept"},{"role":"except","kind":"across"}]}"#;

fn connect() -> Client {
    let url = std::env::var("DEMESNE_PG_URL").expect("DEMESNE_PG_URL names a scratch database");
    Client::connect(&url, NoTls).expect("connect")
}

struct Installed {
    rows: String,
    auth: String,
}

fn install(db: &mut Client, tag: &str) -> Installed {
    let (rows, auth) = (format!("demesne_proofs_{tag}_rows"), format!("demesne_proofs_{tag}_auth"));
    let s = demesne_syntax::parse(&format!("definers schema \"{auth}\"\ntables schema \"{rows}\"\n{RULES}")).expect("the spec parses");
    demesne_emit_sql::validate(&s).expect("the spec validates");
    let sql = demesne_emit_sql::Sql::new(&s);
    let (defs, rls) = (sql.emit_definers().expect("the definers compile"), sql.emit_rls().expect("the policies compile"));
    db.batch_execute(&format!(
        "DROP SCHEMA IF EXISTS {rows} CASCADE; DROP SCHEMA IF EXISTS {auth} CASCADE; CREATE SCHEMA {rows}; CREATE SCHEMA {auth};
         DO $$ BEGIN CREATE ROLE {CALLER} NOLOGIN; EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$;
         SET search_path = {rows};
         CREATE TABLE estates (id text PRIMARY KEY, estate_id text, keeper_id text, state text);
         CREATE TABLE shelves (id text PRIMARY KEY, estate_id text, state text);
         CREATE TABLE by_a_term (id text PRIMARY KEY, estate_id text, state text);
         CREATE TABLE by_a_borrow (id text PRIMARY KEY, estate_id text, shelf_id text);
         CREATE TABLE by_a_grant (id text PRIMARY KEY, estate_id text, floor_id text);
         CREATE TABLE by_a_not (id text PRIMARY KEY, estate_id text);
         CREATE TABLE by_a_turned_borrow (id text PRIMARY KEY, estate_id text, shelf_id text);
         CREATE TABLE docs (id text PRIMARY KEY, estate_id text, keeper_id text, state text, rules_live text[]);
         CREATE TABLE doc_routes (below_id text, above_id text, chain text, route text);
         CREATE TABLE route_hops (route text, doc_id text, rule text);
         CREATE TABLE rule_slots (rule text, role text, kind text);
         INSERT INTO rule_slots SELECT 'write.' || k, 'require', k FROM unnest(ARRAY['keep', 'tree', 'side']) k;
         CREATE TABLE by_a_chain (id text PRIMARY KEY, estate_id text, doc_id text);
         CREATE TABLE by_a_turned_chain (LIKE by_a_chain);
         CREATE TABLE by_a_need (id text PRIMARY KEY, estate_id text, shelf_id text, keeper_id text, tags text[]);
         CREATE TABLE by_an_except (LIKE by_a_need);
         INSERT INTO estates VALUES ('e1', 'e1', 'ann', 'open'), ('e2', 'e2', 'bob', 'open'), ('e3', 'e3', 'ann', 'shut');
         INSERT INTO shelves SELECT 's' || n, 'e' || n, CASE n WHEN 4 THEN 'shut' ELSE 'open' END FROM generate_series(1, 4) n;
         INSERT INTO by_a_term SELECT 'r' || n, 'e' || n, 'open' FROM generate_series(1, 4) n;
         INSERT INTO by_a_borrow SELECT 'r' || n, 'e' || n, 's' || n FROM generate_series(1, 4) n;
         INSERT INTO by_a_not SELECT 'r' || n, 'e' || n FROM generate_series(1, 4) n;
         INSERT INTO by_a_turned_borrow SELECT 'r' || n, 'e' || n, 's' || n FROM generate_series(1, 4) n;
         INSERT INTO by_a_need SELECT 'r' || n, 'e' || n, 's' || n, 'ann', '{{need}}' FROM generate_series(1, 4) n;
         INSERT INTO by_an_except SELECT 'r' || n, 'e' || n, 's' || n, 'ann', '{{except}}' FROM generate_series(1, 4) n;
         INSERT INTO by_a_grant SELECT 'r' || n, 'e' || n, 'f9' FROM generate_series(1, 4) n;"
    ))
    .expect("fresh schemas and tables");
    for stmt in [demesne_emit_sql::definers_sql(&defs), rls.enablement_sql(), rls.policy_sql(CALLER)] {
        db.batch_execute(&stmt).unwrap_or_else(|e| panic!("apply: {e}\n{stmt}"));
    }
    db.batch_execute(&format!("GRANT USAGE ON SCHEMA {rows}, {auth} TO {CALLER}; GRANT SELECT ON ALL TABLES IN SCHEMA {rows} TO {CALLER};")).expect("grants");
    Installed { rows, auth }
}

fn read(db: &mut Client, rows: &str, claims: &str, table: &str) -> i64 {
    let mut tx = db.transaction().expect("a transaction");
    tx.batch_execute(&format!("SET LOCAL ROLE {CALLER};")).expect("the caller");
    tx.execute("SELECT set_config('request.jwt.claims', $1, true)", &[&claims]).expect("its claims");
    tx.execute("SELECT set_config('request.slots', $1, true)", &[&SLOTS]).expect("the slots");
    let count = tx.query_one(&format!("SELECT count(*) FROM {rows}.{table}"), &[]).expect("the read").get(0);
    tx.rollback().expect("rollback");
    count
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_claim_set_by_hand_opens_nothing_that_its_proof_does_not_hold_for() {
    let mut db = connect();
    let at = install(&mut db, "by_hand");
    let there = |claims: &str| format!("{{{claims}}}");
    for (who, claims, proven, kept_out) in [
        ("the keeper of an open estate", r#""sub":"ann","estate_id":"e1","span":"estate""#, 1, [0, 0, 0]),
        ("the keeper of another", r#""sub":"bob","estate_id":"e1","span":"estate""#, 0, [0, 0, 0]),
        ("the keeper of a shut one", r#""sub":"ann","estate_id":"e3","span":"estate""#, 0, [0, 0, 0]),
        ("the keeper without the claim", r#""sub":"ann","estate_id":"e1""#, 0, [1, 1, 1]),
        ("the keeper with another value", r#""sub":"ann","estate_id":"e1","span":"floor""#, 0, [1, 1, 1]),
        ("somebody at an estate with no row, whose shelf is shut", r#""sub":"ann","estate_id":"e4","span":"estate""#, 0, [0, 1, 1]),
        ("somebody at no estate", r#""sub":"ann","span":"estate""#, 0, [0, 0, 0]),
        ("nobody", r#""estate_id":"e1","span":"estate""#, 0, [0, 0, 0]),
    ] {
        for table in ["by_a_term", "by_a_borrow", "by_a_grant", "by_a_need"] {
            assert_eq!(read(&mut db, &at.rows, &there(claims), table), proven, "{table} for {who}");
        }
        for (table, left) in ["by_a_not", "by_a_turned_borrow", "by_an_except"].into_iter().zip(kept_out) {
            assert_eq!(read(&mut db, &at.rows, &there(claims), table), left, "{table} for {who}: a claim that isn't proven keeps out all the same");
        }
    }
    assert_eq!(read(&mut db, &at.rows, r#"{"sub":"bob","estate_id":"e1","span":"beneath"}"#, "by_a_term"), 1, "a value without a proof is read as it was");
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn the_borrow_that_admits_asks_the_proof_and_its_twin_takes_the_claims_word() {
    let mut db = connect();
    let at = install(&mut db, "twin");
    let mut tx = db.transaction().expect("a transaction");
    for (claims, admits, keeps_out) in [
        (r#"{"sub":"ann","estate_id":"e1","span":"estate"}"#, true, true),
        (r#"{"sub":"bob","estate_id":"e1","span":"estate"}"#, false, true),
        (r#"{"sub":"ann","estate_id":"e1"}"#, false, false),
    ] {
        tx.execute("SELECT set_config('request.jwt.claims', $1, true)", &[&claims]).expect("the claims");
        for (function, want) in [("shelf_can_across", admits), ("shelf_can_across_upper", keeps_out)] {
            let got: Option<bool> = tx.query_one(&format!("SELECT {}.{function}('s1')", at.auth), &[]).expect("the answer").get(0);
            assert_eq!(got.unwrap_or(false), want, "{function} for {claims}");
        }
    }
}

/// What it is, the rules from the lowest row to the last, who keeps them, their state, and whether Ann is shown the row that asks and the one that asks for the reverse.
type Line = (&'static str, &'static [&'static str], &'static str, Option<&'static str>, [i64; 2]);

/// Each line of docs, the lowest first, and whether a rule that asks the lowest one's lets Ann in, and one that asks it under a `not`.
const LINES: [Line; 7] = [
    ("hers", &["keep"], "ann", Some("open"), [1, 0]),
    ("another's", &["keep"], "bob", Some("open"), [0, 1]),
    ("by a chain to hers", &["tree", "keep"], "ann", Some("open"), [1, 0]),
    ("by a chain to another's", &["tree", "keep"], "bob", Some("open"), [0, 1]),
    ("by a chain to hers, and shut", &["tree", "keep"], "ann", Some("shut"), [0, 1]),
    ("hers, and its state isn't told", &["keep"], "ann", None, [0, 1]),
    ("by more chains than are followed", &["tree", "side", "tree", "side", "tree", "side", "keep"], "ann", Some("open"), [0, 0]),
];

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_borrow_that_follows_a_chain_keeps_out_whoever_it_cannot_judge_under_a_not() {
    let mut db = connect();
    let at = install(&mut db, "by_a_chain");
    let rows = &at.rows;
    for (line, (_, kinds, keeper, state, _)) in LINES.iter().enumerate() {
        for (step, kind) in kinds.iter().enumerate() {
            let (id, above) = (format!("{line}/{step}"), format!("{line}/{}", step + 1));
            db.execute(&format!("INSERT INTO {rows}.docs VALUES ($1, 'e1', $2, $3, ARRAY['write.' || $4])"), &[&id, keeper, state, kind]).expect("a doc");
            db.execute(&format!("INSERT INTO {rows}.doc_routes SELECT $1, $2, $3, $1 WHERE $3 <> 'keep'"), &[&id, &above, kind]).expect("its route");
        }
        for table in ["by_a_chain", "by_a_turned_chain"] {
            db.execute(&format!("INSERT INTO {rows}.{table} VALUES ($1, 'e1', $1 || '/0')"), &[&line.to_string()]).expect("what asks it");
        }
    }
    let shown = |db: &mut Client, line: usize, claims: &[&str]| {
        let claims = format!("{{{}}}", claims.join(","));
        ["by_a_chain", "by_a_turned_chain"].map(|t| read(db, rows, &claims, &format!("{t} WHERE id = '{line}'")))
    };
    let (sub, at_e1, span, held) = (r#""sub":"ann""#, r#""estate_id":"e1""#, r#""span":"estate""#, r#""rules_held":["write.keep","write.tree","write.side"]"#);
    for (line, (what, kinds, keeper, state, lets_in)) in LINES.iter().enumerate() {
        let open = *state == Some("open");
        assert_eq!(shown(&mut db, line, &[sub, at_e1, held]), *lets_in, "{what}");
        let proven = if open || *keeper != "ann" { *lets_in } else { [1, 0] };
        assert_eq!(shown(&mut db, line, &[sub, at_e1, held, span]), proven, "{what}, by a claim that is proven");
        assert_eq!(shown(&mut db, line, &[sub, at_e1]), [0, 1], "{what}, without the rules she holds: a no");
        assert_eq!(shown(&mut db, line, &[sub, held]), [0, 0], "{what}, at no estate: neither row is hers to see");
        let nobody = if open && kinds.len() > 1 { [0, 0] } else { [0, 1] };
        assert_eq!(shown(&mut db, line, &[at_e1, held]), nobody, "{what}, with nobody named: a no of the rule's own, and undecided by a chain");
    }
}
