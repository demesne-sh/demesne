use crate::branches::{closing, every_branch};
use crate::{Error, query_error};
use postgres::error::SqlState;
use postgres::{Client, Transaction};

/// A function, and what was found when it was called.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CalledFunction {
    /// The function's signature.
    pub function: String,
    /// What was found.
    pub detail: String,
}

/// What calling a spec's functions found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Called {
    /// How many functions Postgres read whole, and found all they name.
    pub whole: usize,
    /// The functions that name a table, a column, a function or a type the database doesn't have, or has in another form.
    pub wrong: Vec<CalledFunction>,
    /// The functions that were not read to their end, and why.
    pub unread: Vec<CalledFunction>,
    /// The trigger functions, which only a write calls.
    pub triggers: Vec<String>,
}

struct Function {
    signature: String,
    name: String,
    definition: String,
    source: String,
    plpgsql: bool,
    trigger: bool,
    ending: &'static str,
    arguments: Vec<String>,
}

const COPY: &str = "pg_temp.demesne_called";

const FUNCTIONS: &str = "
SELECT s.signature, p.oid::regprocedure::text, quote_ident(n.nspname) || '.' || quote_ident(p.proname), pg_get_functiondef(p.oid), p.prosrc, l.lanname = 'plpgsql',
       p.prorettype = 'trigger'::regtype, p.proretset OR p.prorettype = 'void'::regtype,
       ARRAY(SELECT format_type(a.type, NULL) FROM unnest(p.proargtypes) WITH ORDINALITY AS a(type, at) ORDER BY a.at)
  FROM unnest($1::text[]) WITH ORDINALITY AS s(signature, at)
  LEFT JOIN pg_proc p ON p.oid = to_regprocedure(s.signature)
  LEFT JOIN pg_namespace n ON n.oid = p.pronamespace
  LEFT JOIN pg_language l ON l.oid = p.prolang
 ORDER BY s.at";

const POLICIES: &str = "
SELECT format('%I.%I', schemaname, tablename), quote_ident(tablename), concat_ws(' ', qual, with_check)
  FROM pg_policies WHERE position($1 IN concat_ws(' ', qual, with_check)) > 0
 ORDER BY 1, policyname LIMIT 1";

/// Has Postgres read the SQL inside each of `functions`, given by signature, such as `auth.notes_accessors(text)`.
///
/// Postgres looks at the body of a PL/pgSQL function only as it runs, so a column it names that no table has is found by its first
/// caller, and only on the branch that caller takes. This calls a copy of each, on plain values, in which every branch is entered. The
/// claims, held in `claims_setting`, are an empty object. Everything is done in one transaction and rolled back; still, a function
/// that rebuilds a table holds it meanwhile, so give it a database nobody is using.
///
/// It says that what a function names is there, and nothing of whether its answer is right.
///
/// # Errors
///
/// A catalog query fails, or the role may not create a temporary function.
pub fn call_functions(client: &mut Client, functions: &[String], claims_setting: &str) -> Result<Called, Error> {
    call_each(client, functions, claims_setting).map_err(Error::query)
}

fn call_each(client: &mut Client, functions: &[String], claims_setting: &str) -> Result<Called, String> {
    let mut tx = client.transaction().map_err(|e| query_error(&e))?;
    tx.batch_execute("SET LOCAL search_path = ''; SET LOCAL statement_timeout = '30s'; SET LOCAL lock_timeout = '5s'; SET LOCAL check_function_bodies = on; SET LOCAL client_min_messages = error")
        .map_err(|e| query_error(&e))?;
    tx.execute("SELECT set_config($1, '{}', true)", &[&claims_setting]).map_err(|e| query_error(&e))?;
    let mut out = Called::default();
    for row in tx.query(FUNCTIONS, &[&functions]).map_err(|e| query_error(&e))? {
        let Some(signature) = row.get::<_, Option<String>>(1) else {
            out.unread.push(CalledFunction { function: row.get(0), detail: "the database has no such function".into() });
            continue;
        };
        let returns_nothing: bool = row.get(7);
        let f = Function {
            signature,
            name: row.get(2),
            definition: row.get(3),
            source: row.get(4),
            plpgsql: row.get(5),
            trigger: row.get(6),
            ending: if returns_nothing { "" } else { "RETURN NULL;" },
            arguments: row.get(8),
        };
        if f.trigger {
            out.triggers.push(f.signature);
            continue;
        }
        match read_whole(&mut tx, &f)? {
            Read::Whole => out.whole += 1,
            Read::Wrong(detail) => out.wrong.push(CalledFunction { function: f.signature, detail }),
            Read::Unread(detail) => out.unread.push(CalledFunction { function: f.signature, detail }),
        }
    }
    tx.rollback().map_err(|e| query_error(&e))?;
    Ok(out)
}

enum Read {
    Whole,
    Wrong(String),
    Unread(String),
}

fn read_whole(tx: &mut Transaction<'_>, f: &Function) -> Result<Read, String> {
    let script = match script(tx, f)? {
        Ok(script) => script,
        Err(why) => return Ok(Read::Unread(why)),
    };
    let mut point = tx.transaction().map_err(|e| query_error(&e))?;
    let ran = point.batch_execute(&script);
    point.rollback().map_err(|e| query_error(&e))?;
    Ok(match ran {
        Ok(()) => Read::Whole,
        Err(e) if e.code().is_some_and(names_what_is_not_there) => Read::Wrong(query_error(&e)),
        Err(e) => Read::Unread(query_error(&e)),
    })
}

/// Whether an error is the function's. Postgres checked its syntax as it was made, so a syntax error is of the copy alone.
fn names_what_is_not_there(code: &SqlState) -> bool {
    code.code().starts_with("42") && ![SqlState::INSUFFICIENT_PRIVILEGE, SqlState::SYNTAX_ERROR].contains(code)
}

fn script(tx: &mut Transaction<'_>, f: &Function) -> Result<Result<String, String>, String> {
    let Some(rest) = f.definition.strip_prefix(&format!("CREATE OR REPLACE FUNCTION {}(", f.name)) else {
        return Ok(Err("Postgres writes its definition in a form this command doesn't read".into()));
    };
    if !f.plpgsql {
        return Ok(Ok(format!("CREATE FUNCTION {COPY}({rest}")));
    }
    let entered = match every_branch(&f.source, f.ending) {
        Ok(entered) => entered,
        Err(why) => return Ok(Err(why)),
    };
    let Some((head, tail)) = rest.rsplit_once(&f.source) else {
        return Ok(Err("Postgres writes its body apart from its definition".into()));
    };
    let call = if f.arguments.iter().any(|a| a == "record") {
        match called_by_a_policy(tx, &f.name)? {
            Some(call) => call,
            None => return Ok(Err("it takes a row, and no policy of the database shows which".into())),
        }
    } else {
        let values: Vec<String> = f.arguments.iter().map(|a| value(a)).collect();
        format!("SELECT {COPY}({})", values.join(", "))
    };
    Ok(Ok(format!("CREATE FUNCTION {COPY}({head}{entered}{tail};\nALTER FUNCTION {COPY} CALLED ON NULL INPUT;\n{call}")))
}

fn value(of: &str) -> String {
    let written = match of {
        "text" | "character varying" => "'x'",
        "boolean" => "true",
        "bigint" | "integer" | "smallint" | "numeric" => "1",
        "json" | "jsonb" => "'{}'",
        array if array.ends_with("[]") => "'{}'",
        _ => "NULL",
    };
    format!("{written}::{of}")
}

fn called_by_a_policy(tx: &mut Transaction<'_>, name: &str) -> Result<Option<String>, String> {
    let opening = format!("{name}(");
    let rows = tx.query(POLICIES, &[&opening]).map_err(|e| query_error(&e))?;
    Ok(rows.first().and_then(|row| {
        let (table, alias, rule): (String, String, String) = (row.get(0), row.get(1), row.get(2));
        let from = rule.find(&opening)? + opening.len();
        let end = closing(&rule, from)?;
        Some(format!("SELECT {COPY}({} FROM (SELECT (NULL::{table}).*) AS {alias}", &rule[from..end]))
    }))
}
