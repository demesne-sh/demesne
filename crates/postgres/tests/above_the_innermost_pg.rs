use postgres::{Client, NoTls};
use std::collections::BTreeSet;

const ROWS: &str = "demesne_above_rows";
const AUTH: &str = "demesne_above_auth";
const CALLER: &str = "demesne_above_caller";
const STEP: usize = 1000;

const SPEC: &str = "topology { level estate level site parent estate level space parent site }
subject member { anchor space; reach self; identifies sub; roles none; binds owner }
subject told_space { anchor space; reach self; identifies told; roles none; transient }
object site {
  table sites
  level site
  scoped estate
  relation owner: member via owner_id
  permission view = owner @rls maps select
}
object space {
  table spaces
  level space
  scoped estate > site
  relation owner: member via owner_id
  permission view = owner @rls maps select
}
object note {
  table notes
  scoped estate > site > space
  relation in_site: member via object site->view on site_id
  relation in_space: member via object space->view on space_id
  relation told: told_space via space_id
  relation author: member via author_id
  permission view = author @rls maps select
  permission add  = author @rls maps insert
  permission edit = author @rls maps update
  permission drop = author @rls maps delete
  admit select, insert, update, delete at site = (in_site and @row(space_id, null)) + (in_site and (told + in_space))
}
";

const SITES: [(&str, &str, &str); 3] = [("t1", "e1", "ann"), ("t2", "e1", "bob"), ("t3", "e2", "ann")];
const SPACES: [(&str, &str, &str, &str); 4] = [("p1", "e1", "t1", "ann"), ("p2", "e1", "t2", "ann"), ("p3", "e1", "t1", "bob"), ("p4", "e2", "t3", "ann")];

type Held = Option<&'static str>;

#[derive(Debug, Clone, Copy)]
struct Caller {
    sub: Held,
    estate: Held,
    site: Held,
    space: Held,
    told: Held,
}

#[derive(Debug, Clone, Copy)]
struct Note {
    estate: Held,
    site: Held,
    space: Held,
    author: &'static str,
}

fn same(row: Held, claim: Held) -> bool {
    row.is_some() && row == claim
}

impl Caller {
    fn claims(&self) -> String {
        let held = [("sub", self.sub), ("estate_id", self.estate), ("site_id", self.site), ("space_id", self.space), ("told", self.told)];
        let each: Vec<String> = held.iter().filter_map(|(key, value)| value.map(|v| format!("\"{key}\":\"{v}\""))).collect();
        format!("{{{}}}", each.join(","))
    }

    fn by_the_permission(&self, n: &Note) -> bool {
        same(n.estate, self.estate) && same(n.site, self.site) && same(n.space, self.space) && self.sub == Some(n.author)
    }

    fn owns_the_site(&self, n: &Note) -> bool {
        SITES.iter().any(|(id, estate, owner)| n.site == Some(id) && self.estate == Some(estate) && self.sub == Some(owner))
    }

    fn owns_the_space(&self, n: &Note) -> bool {
        SPACES.iter().any(|(id, estate, site, owner)| n.space == Some(id) && self.estate == Some(estate) && self.site == Some(site) && self.sub == Some(owner))
    }

    fn by_the_arm(&self, n: &Note) -> [bool; 3] {
        let above = same(n.estate, self.estate) && self.owns_the_site(n);
        [n.space.is_none(), same(n.space, self.told), self.owns_the_space(n)].map(|beneath| above && beneath)
    }
}

fn notes() -> Vec<Note> {
    let mut above = Vec::new();
    for estate in [Some("e1"), Some("e2"), None] {
        above.extend([Some("t1"), Some("t2"), Some("t3"), Some("gone"), None].map(|site| (estate, site)));
    }
    let mut all = Vec::new();
    for space in [Some("p1"), Some("p2"), Some("p3"), Some("p4"), Some("gone"), None] {
        for author in ["ann", "zed"] {
            all.extend(above.iter().map(|&(estate, site)| Note { estate, site, space, author }));
        }
    }
    all
}

fn callers() -> Vec<Caller> {
    let mut standing = Vec::new();
    for estate in [Some("e1"), Some("e2"), None] {
        for site in [Some("t1"), Some("t3"), None] {
            standing.extend([Some("p1"), None].map(|space| (estate, site, space)));
        }
    }
    let mut all = Vec::new();
    for sub in [Some("ann"), Some("bob"), None] {
        for told in [Some("p2"), Some("gone"), None] {
            all.extend(standing.iter().map(|&(estate, site, space)| Caller { sub, estate, site, space, told }));
        }
    }
    all
}

fn literal(value: Held) -> String {
    value.map_or_else(|| "NULL".to_string(), |v| format!("'{v}'"))
}

fn install(db: &mut Client) {
    let s = demesne_syntax::parse(&format!("definers schema \"{AUTH}\"\ntables schema \"{ROWS}\"\n{SPEC}")).expect("the spec parses");
    demesne_emit_sql::validate(&s).expect("the spec validates");
    let sql = demesne_emit_sql::Sql::new(&s);
    let (defs, rls) = (sql.emit_definers().expect("the definers compile"), sql.emit_rls().expect("the policies compile"));
    assert_eq!(rls.unsupported, [] as [String; 0]);
    let sites: Vec<String> = SITES.iter().map(|(id, estate, owner)| format!("('{id}', '{estate}', '{owner}')")).collect();
    let spaces: Vec<String> = SPACES.iter().map(|(id, estate, site, owner)| format!("('{id}', '{estate}', '{site}', '{owner}')")).collect();
    let rows: Vec<String> =
        notes().iter().enumerate().map(|(at, n)| format!("({at}, {}, {}, {}, '{}')", literal(n.estate), literal(n.site), literal(n.space), n.author)).collect();
    db.batch_execute(&format!(
        "DROP SCHEMA IF EXISTS {ROWS} CASCADE; DROP SCHEMA IF EXISTS {AUTH} CASCADE; CREATE SCHEMA {ROWS}; CREATE SCHEMA {AUTH};
         DO $$ BEGIN CREATE ROLE {CALLER} NOLOGIN; EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$;
         SET search_path = {ROWS};
         CREATE TABLE sites (id text PRIMARY KEY, estate_id text, owner_id text);
         CREATE TABLE spaces (id text PRIMARY KEY, estate_id text, site_id text, owner_id text);
         CREATE TABLE notes (id int, estate_id text, site_id text, space_id text, author_id text);
         CREATE TABLE tried (LIKE notes);
         INSERT INTO sites VALUES {}; INSERT INTO spaces VALUES {}; INSERT INTO notes VALUES {}; INSERT INTO tried SELECT * FROM notes;
         CREATE FUNCTION written() RETURNS int[] LANGUAGE plpgsql AS $$
         DECLARE r tried; done int[] := '{{}}';
         BEGIN
           FOR r IN SELECT * FROM tried LOOP
             BEGIN
               INSERT INTO notes SELECT r.*;
               done := done || r.id;
             EXCEPTION WHEN insufficient_privilege THEN NULL;
             END;
           END LOOP;
           RETURN done;
         END $$;
         CREATE FUNCTION removed() RETURNS int[] LANGUAGE plpgsql AS $$
         DECLARE r tried; done int[] := '{{}}'; n int;
         BEGIN
           FOR r IN SELECT * FROM tried LOOP
             BEGIN
               DELETE FROM notes WHERE id = r.id;
               GET DIAGNOSTICS n = ROW_COUNT;
               IF n = 1 THEN done := done || r.id; END IF;
               RAISE EXCEPTION USING ERRCODE = 'UNDO1';
             EXCEPTION WHEN SQLSTATE 'UNDO1' THEN NULL;
             END;
           END LOOP;
           RETURN done;
         END $$;
         CREATE FUNCTION moved(among int[]) RETURNS int[] LANGUAGE plpgsql AS $$
         DECLARE was int; r tried; done int[] := '{{}}'; n int;
         BEGIN
           FOREACH was IN ARRAY among LOOP
             FOR r IN SELECT * FROM tried WHERE id = ANY(among) LOOP
               BEGIN
                 UPDATE notes SET estate_id = r.estate_id, site_id = r.site_id, space_id = r.space_id WHERE id = was;
                 GET DIAGNOSTICS n = ROW_COUNT;
                 IF n = 1 THEN done := done || was * {STEP} + r.id; END IF;
                 RAISE EXCEPTION USING ERRCODE = 'UNDO1';
               EXCEPTION WHEN SQLSTATE 'UNDO1' OR insufficient_privilege THEN NULL;
               END;
             END LOOP;
           END LOOP;
           RETURN done;
         END $$;
         RESET search_path;",
        sites.join(", "),
        spaces.join(", "),
        rows.join(", ")
    ))
    .expect("fresh schemas, tables and rows");
    for stmt in [demesne_emit_sql::definers_sql(&defs), rls.enablement_sql(), rls.policy_sql(CALLER)] {
        db.batch_execute(&stmt).unwrap_or_else(|e| panic!("apply: {e}\n{stmt}"));
    }
    db.batch_execute(&format!(
        "GRANT USAGE ON SCHEMA {ROWS}, {AUTH} TO {CALLER}; GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA {ROWS} TO {CALLER};"
    ))
    .expect("the grants");
}

fn asked(db: &mut Client, caller: &Caller, question: &str) -> BTreeSet<usize> {
    let mut tx = db.transaction().expect("a transaction");
    tx.batch_execute(&format!("SET LOCAL ROLE {CALLER}; SET LOCAL search_path = {ROWS}")).expect("the caller role");
    tx.execute("SELECT set_config('request.jwt.claims', $1, true)", &[&caller.claims()]).expect("the claims");
    let ids: Vec<i32> = tx.query_one(question, &[]).unwrap_or_else(|e| panic!("{question} by {caller:?}: {e}")).get(0);
    tx.rollback().expect("rollback");
    ids.into_iter().map(|id| usize::try_from(id).expect("a row's place in the grid")).collect()
}

fn moves_that_differ(db: &mut Client, rows: &[Note]) -> (Vec<String>, usize) {
    let standing = |n: &Note| {
        n.author == "zed" && n.estate.is_some() && [Some("t1"), Some("t3"), None].contains(&n.site) && ![Some("p3"), Some("gone")].contains(&n.space)
    };
    let among: Vec<usize> = rows.iter().enumerate().filter(|(_, n)| standing(n)).map(|(at, _)| at).collect();
    let listed: Vec<String> = among.iter().map(ToString::to_string).collect();
    let question = format!("SELECT moved(ARRAY[{}])", listed.join(", "));
    let (mut failures, mut across) = (Vec::new(), 0);
    for caller in callers() {
        let ways = |at: usize| {
            let [none, told, borrowed] = caller.by_the_arm(&rows[at]);
            [caller.by_the_permission(&rows[at]), none, told, borrowed]
        };
        let pairs = among.iter().flat_map(|was| among.iter().map(move |now| (*was, *now)));
        let kept: Vec<(usize, usize)> = pairs.filter(|(was, now)| ways(*was).contains(&true) && ways(*now).contains(&true)).collect();
        across += kept.iter().filter(|(was, now)| !ways(*was).iter().zip(ways(*now)).any(|(before, after)| *before && after)).count();
        let want: BTreeSet<usize> = kept.iter().map(|(was, now)| was * STEP + now).collect();
        let got = asked(db, &caller, &question);
        failures.extend(
            got.symmetric_difference(&want).map(|pair| {
                format!("{caller:?} moves {:?} to {:?}: {}, want {}", rows[pair / STEP], rows[pair % STEP], got.contains(pair), want.contains(pair))
            }),
        );
    }
    (failures, across)
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn an_arm_above_the_innermost_level_admits_exactly_the_rows_a_plain_model_does() {
    let url = std::env::var("DEMESNE_PG_URL").ok().filter(|v| !v.is_empty()).expect("set $DEMESNE_PG_URL to run the grid against a live Postgres");
    let mut db = Client::connect(&url, NoTls).expect("connect to $DEMESNE_PG_URL");
    install(&mut db);
    let rows = notes();
    let (mut failures, mut decided, mut refused) = (Vec::new(), [0usize; 4], 0usize);
    for caller in callers() {
        let mut want = BTreeSet::new();
        for (at, n) in rows.iter().enumerate() {
            let [none, told, borrowed] = caller.by_the_arm(n);
            let ways = [caller.by_the_permission(n), none, told, borrowed];
            if ways.contains(&true) {
                want.insert(at);
            } else {
                refused += 1;
            }
            if let [only] = ways.iter().enumerate().filter(|(_, held)| **held).map(|(way, _)| way).collect::<Vec<_>>()[..] {
                decided[only] += 1;
            }
        }
        for (what, question) in [("writes", "SELECT written()"), ("reads", "SELECT coalesce(array_agg(id), '{}') FROM notes"), ("removes", "SELECT removed()")]
        {
            let got = asked(&mut db, &caller, question);
            failures.extend(
                got.symmetric_difference(&want).map(|at| format!("{caller:?} {what} {:?}: {}, want {}", rows[*at], got.contains(at), want.contains(at))),
            );
        }
    }
    let (moves, across) = moves_that_differ(&mut db, &rows);
    failures.extend(moves);
    db.batch_execute(&format!("DROP SCHEMA {ROWS} CASCADE; DROP SCHEMA {AUTH} CASCADE;")).expect("drop the schemas");
    assert!(across > 0, "some row is found by one way in and written by another");
    assert!(failures.is_empty(), "{} differ: {:#?}", failures.len(), &failures[..failures.len().min(20)]);
    assert!(refused > 0 && decided.iter().all(|n| *n > 0), "each way in decides a row alone, and some are refused: {decided:?}, {refused}");
}
