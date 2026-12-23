use demesne_runtime::quote_literal;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DefinerArm {
    pub value: String,
    pub body: String,
}

/// The language a definer's body is written in.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Language {
    /// A SQL function.
    #[default]
    Sql,
    /// A PL/pgSQL function.
    Plpgsql,
}

/// The role every generated policy is written for.
///
/// The SQL revokes from it, as from PUBLIC, every function it revokes, so a grant made to it by name or by default
/// privileges does not outlast applying the SQL.
pub const POLICY_ROLE: &str = "authenticated";

/// Which roles may execute a definer.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Execute {
    /// Every role: the SQL grants execute to PUBLIC, so applying it again restores what a revoke took away.
    #[default]
    Public,
    /// No role but the definer's owner: execute is revoked from PUBLIC and from [`POLICY_ROLE`], and only generated
    /// functions call it.
    Revoked,
    /// The roles the adopter grants it to: execute is revoked from PUBLIC and from [`POLICY_ROLE`], and the function is an
    /// interface for such a role.
    Grantable,
}

/// Whose rights a generated function runs with.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Security {
    /// Its owner's, so it reads the tables its check needs whoever calls it.
    #[default]
    Definer,
    /// The caller's. A copy that other generated functions call with an argument they have already checked runs so:
    /// called from one of them it runs as that function's owner, and run directly it reads only what the caller may.
    Invoker,
}

impl Execute {
    pub(crate) fn statement(self, function: &str, arg_types: &str) -> String {
        match self {
            Execute::Public => format!("GRANT EXECUTE ON FUNCTION {function}({arg_types}) TO PUBLIC;"),
            Execute::Revoked | Execute::Grantable => format!("REVOKE EXECUTE ON FUNCTION {function}({arg_types}) FROM PUBLIC, {POLICY_ROLE};"),
        }
    }
}

pub(crate) enum Arg {
    Fixed(String),
    Row(String),
}

pub(crate) fn definer_call(function: &str, args: &[Arg]) -> String {
    let list = args.iter().map(|a| match a {
        Arg::Fixed(s) | Arg::Row(s) => s.as_str(),
    });
    let call = format!("{function}({})", list.collect::<Vec<_>>().join(", "));
    if args.iter().all(|a| matches!(a, Arg::Fixed(_))) { format!("(SELECT {call})") } else { call }
}

/// A parameter of a generated function.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Param {
    /// The parameter's name, such as `p_doc_id`.
    pub name: String,
    /// What the parameter holds, which decides its type.
    pub kind: ParamKind,
}

/// What a generated function's parameter holds.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ParamKind {
    /// The id of a subject, an object or a level's node, typed as the spec's identifiers.
    Id,
    /// An array of such ids.
    Ids,
    /// A value of the named SQL type, such as `text` for an access or `jsonb` for claims.
    Typed(String),
}

impl Param {
    /// A parameter that holds an id, typed as the spec's identifiers.
    #[must_use]
    pub fn id(name: impl Into<String>) -> Self {
        Self { name: name.into(), kind: ParamKind::Id }
    }

    /// A parameter that holds an array of ids.
    #[must_use]
    pub fn ids(name: impl Into<String>) -> Self {
        Self { name: name.into(), kind: ParamKind::Ids }
    }

    /// A parameter of the named SQL type.
    #[must_use]
    pub fn typed(name: impl Into<String>, sql_type: impl Into<String>) -> Self {
        Self { name: name.into(), kind: ParamKind::Typed(sql_type.into()) }
    }
}

/// Returns `params` as a signature, each id typed as `id_type`, such as `p_doc_id text, p_access text`.
#[must_use]
pub fn render(params: &[Param], id_type: &str) -> String {
    let typed = |p: &Param| match &p.kind {
        ParamKind::Id => format!("{} {id_type}", p.name),
        ParamKind::Ids => format!("{} {id_type}[]", p.name),
        ParamKind::Typed(t) => format!("{} {t}", p.name),
    };
    params.iter().map(typed).collect::<Vec<_>>().join(", ")
}

/// What the SQL does before it creates a definer.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Before {
    /// Nothing.
    #[default]
    Nothing,
    /// Drops a function of the same name and argument types whose parameters are named otherwise, since
    /// `CREATE OR REPLACE` cannot rename a parameter. Only a function no policy calls is marked so, since a policy that
    /// calls a function keeps it from being dropped.
    DropRenamed,
}

/// How a function PUBLIC may run is bound to the caller's own claims.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Bound {
    /// The position of the argument that must be the caller's own.
    pub argument: usize,
    /// The expressions that read the claims the argument may equal.
    pub claims: Vec<String>,
    /// The PL/pgSQL body of the copy PUBLIC cannot run, which another generated function calls with one of `claims`.
    pub inside: String,
    /// The PL/pgSQL body that remembers a verified argument for as long as the claims setting keeps its text.
    pub remembered: Option<String>,
}

/// A value read from the claims that a function keeps for as long as the claims setting keeps its text.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeptClaim {
    /// The PL/pgSQL statement that keeps the value, which runs before anything reads it.
    pub first: String,
    /// The body that reads the kept value, and answers as [`GenFn::body`] does.
    pub body: String,
}

/// What a call of a function may read, as Postgres names it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum Volatility {
    /// `STABLE`: the tables as the statement found them.
    #[default]
    Stable,
    /// `VOLATILE`: the tables as they stand at the moment of the call.
    Volatile,
    /// `IMMUTABLE`: its arguments and nothing else, so that a generated column may be worked out by it.
    Immutable,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GenFn {
    pub name: String,
    pub schema: String,
    pub table_schema: String,
    pub params: Vec<Param>,
    /// The spec's identifier type, which every [`ParamKind::Id`] parameter takes; `text` when empty.
    pub id_type: String,
    pub body: String,
    pub returns: String,
    pub raw_body: bool,
    pub strict: bool,
    pub arm_param: String,
    pub arms: Vec<DefinerArm>,
    pub language: Language,
    pub execute: Execute,
    /// Whose rights the function runs with.
    pub security: Security,
    pub bound: Option<Bound>,
    /// What a call may read.
    pub volatility: Volatility,
    /// What a copy of the function in PL/pgSQL reads in place of the claims.
    pub kept: Option<KeptClaim>,
    /// The parameter the generator filled from a principal. A function PUBLIC may run answers only when it is one of the caller's own claims.
    pub principal: Option<String>,
    /// The identity claims of the subjects whose principal [`GenFn::principal`] holds. A function PUBLIC may run is
    /// bound to these alone, so a caller of one subject is never taken for a principal of another that shares its id.
    pub principal_claims: Vec<String>,
    /// What the SQL does before it creates the function.
    pub before: Before,
}

impl GenFn {
    #[must_use]
    pub fn schema(&self) -> &str {
        if self.schema.is_empty() { "auth" } else { &self.schema }
    }

    /// Returns the parameter list as the SQL declares it.
    #[must_use]
    pub fn sig(&self) -> String {
        render(&self.params, if self.id_type.is_empty() { "text" } else { &self.id_type })
    }

    #[must_use]
    pub fn table_schema(&self) -> &str {
        if self.table_schema.is_empty() { "public" } else { &self.table_schema }
    }

    #[must_use]
    pub fn create_sql(&self) -> String {
        let returns = if self.returns.is_empty() { "boolean" } else { &self.returns };
        let mut lang = match self.language {
            Language::Sql => "sql",
            Language::Plpgsql => "plpgsql",
        };
        let mut body = match self.language {
            Language::Sql => format!("  SELECT {};", self.body),
            Language::Plpgsql => format!("#variable_conflict use_column\nBEGIN\n  RETURN {};\nEND", self.body),
        };
        if self.raw_body {
            body.clone_from(&self.body);
        }
        if !self.arms.is_empty() {
            lang = "plpgsql";
            body = self.arms_body();
        }
        let strict = if self.strict { "STRICT\n" } else { "" };
        let plans = if lang == "plpgsql" { "SET plan_cache_mode = force_generic_plan\n" } else { "" };
        let mut sql = self.before_sql();
        write!(
            sql,
            "CREATE OR REPLACE FUNCTION {}.{}({})\nRETURNS {}\nLANGUAGE {}\n{}\n{}SECURITY {}\nSET search_path = {}, pg_temp\n{}AS $$\n{}\n$$;",
            self.schema(),
            self.name,
            self.sig(),
            returns,
            lang,
            match self.volatility {
                Volatility::Stable => "STABLE",
                Volatility::Volatile => "VOLATILE",
                Volatility::Immutable => "IMMUTABLE",
            },
            strict,
            match self.security {
                Security::Definer => "DEFINER",
                Security::Invoker => "INVOKER",
            },
            self.table_schema(),
            plans,
            body
        )
        .expect("fmt::Write for String never fails");
        sql.push('\n');
        sql.push_str(&self.execute.statement(&format!("{}.{}", self.schema(), self.name), &sig_types(&self.sig())));
        sql
    }

    fn before_sql(&self) -> String {
        match self.before {
            Before::Nothing => String::new(),
            Before::DropRenamed => {
                let identity = format!("{}.{}({})", self.schema(), self.name, sig_types(&self.sig()));
                let names: Vec<String> = self.params.iter().map(|p| quote_literal(&p.name)).collect();
                format!(
                    "DO $demesne$ BEGIN\n  IF EXISTS (SELECT 1 FROM pg_proc WHERE oid = to_regprocedure({}) AND proargnames IS DISTINCT FROM ARRAY[{}]::text[]) THEN\n    DROP FUNCTION {identity};\n  END IF;\nEND $demesne$;\n",
                    quote_literal(&identity),
                    names.join(", ")
                )
            }
        }
    }

    fn arms_body(&self) -> String {
        let mut b = String::from("#variable_conflict use_column\nBEGIN\n");
        for a in &self.arms {
            write!(b, "  IF {} = {} THEN\n    RETURN {};\n  END IF;\n", self.arm_param, quote_literal(&a.value), a.body)
                .expect("fmt::Write for String never fails");
        }
        b.push_str("  RETURN false;\nEND");
        b
    }

    #[must_use]
    pub fn text(&self) -> String {
        if self.arms.is_empty() {
            return self.body.clone();
        }
        self.arms.iter().map(|a| a.body.as_str()).collect::<Vec<_>>().join("\n")
    }
}

pub(crate) fn sig_types(sig: &str) -> String {
    sig.split(',').map(|p| p.split_whitespace().skip(1).collect::<Vec<_>>().join(" ")).filter(|t| !t.is_empty()).collect::<Vec<_>>().join(", ")
}

pub(crate) fn sig_args(sig: &str) -> Vec<&str> {
    sig.split(',').filter_map(|p| p.split_whitespace().next()).collect()
}

pub(crate) fn binds_every(sig: &str, conjuncts: &[&[String]]) -> bool {
    sig_args(sig).iter().all(|arg| conjuncts.iter().all(|conj| binds_arg(conj, arg)))
}

fn binds_arg(conj: &[String], arg: &str) -> bool {
    let suffix = format!(" = {arg}");
    conj.iter().any(|c| c.ends_with(&suffix))
}

pub(crate) fn arity_of(from_paren: &str) -> Option<usize> {
    let (mut depth, mut quoted, mut commas) = (0usize, false, 0usize);
    for (at, c) in from_paren.char_indices() {
        match (c, quoted) {
            ('\'', _) => quoted = !quoted,
            ('(', false) => depth += 1,
            (')', false) if depth == 1 => return Some(commas + usize::from(!from_paren[1..at].trim().is_empty())),
            (')', false) => depth = depth.checked_sub(1)?,
            (',', false) if depth == 1 => commas += 1,
            _ => {}
        }
    }
    None
}

pub(crate) fn calls_with(text: &str, call: &str, arity: usize) -> bool {
    text.match_indices(call).any(|(at, _)| arity_of(&text[at + call.len() - 1..]) == Some(arity))
}

/// Finds the functions a text calls by reading the text once, however many functions there are.
#[derive(Debug)]
pub(crate) struct Calls {
    by_name: BTreeMap<String, HashMap<String, Vec<usize>>>,
}

impl Calls {
    pub(crate) fn of(fns: &[GenFn]) -> Self {
        let mut by_name: BTreeMap<String, HashMap<String, Vec<usize>>> = BTreeMap::new();
        for (i, f) in fns.iter().enumerate() {
            by_name.entry(format!("{}.", f.schema())).or_default().entry(f.name.clone()).or_default().push(i);
        }
        Calls { by_name }
    }

    /// The places in the list of the functions `text` names before a bracket, in order.
    pub(crate) fn within(&self, text: &str) -> BTreeSet<usize> {
        let mut called = BTreeSet::new();
        for (schema, names) in &self.by_name {
            for (at, _) in text.match_indices(schema.as_str()) {
                let named = text[at + schema.len()..].split_once('(').and_then(|(name, _)| names.get(name));
                called.extend(named.into_iter().flatten());
            }
        }
        called
    }

    /// The functions reached from those `from` holds, through the texts of the ones reached, with themselves.
    pub(crate) fn reached(&self, texts: &[String], from: impl IntoIterator<Item = usize>) -> Vec<bool> {
        let mut reached = vec![false; texts.len()];
        let mut queue: Vec<usize> = from.into_iter().collect();
        while let Some(i) = queue.pop() {
            if !std::mem::replace(&mut reached[i], true) {
                queue.extend(self.within(&texts[i]).into_iter().filter(|&j| !reached[j]));
            }
        }
        reached
    }
}

pub(crate) fn order_by_calls(fns: Vec<GenFn>) -> Vec<GenFn> {
    let texts: Vec<String> = fns.iter().map(GenFn::create_sql).collect();
    let call_of: Vec<String> = fns.iter().map(|f| format!("{}.{}(", f.schema(), f.name)).collect();
    let overloaded = |j: usize| call_of.iter().enumerate().any(|(k, c)| k != j && *c == call_of[j]);
    let calls = Calls::of(&fns);
    let called = |t: &str, j: usize| !overloaded(j) || calls_with(t, &call_of[j], fns[j].params.len());
    let deps: Vec<Vec<usize>> = texts.iter().enumerate().map(|(i, t)| calls.within(t).into_iter().filter(|&j| j != i && called(t, j)).collect()).collect();
    let mut placed = vec![false; fns.len()];
    let mut order = Vec::with_capacity(fns.len());
    while order.len() < fns.len() {
        let next = (0..fns.len())
            .find(|&i| !placed[i] && deps[i].iter().all(|&j| placed[j]))
            .or_else(|| (0..fns.len()).find(|&i| !placed[i]))
            .expect("a function is still unplaced while the order is shorter than the list");
        placed[next] = true;
        order.push(next);
    }
    let mut slots: Vec<Option<GenFn>> = fns.into_iter().map(Some).collect();
    order.into_iter().map(|i| slots[i].take().expect("each function is placed once")).collect()
}

#[must_use]
pub fn definers_sql(defs: &[GenFn]) -> String {
    let mut b = String::new();
    for d in defs {
        b.push_str(&d.create_sql());
        b.push_str("\n\n");
    }
    b
}

pub(crate) fn grant_edge_exists(edge: &str, conjuncts: &[String]) -> String {
    format!("EXISTS (SELECT 1 FROM {} WHERE {})", edge, conjuncts.join(" AND "))
}

#[cfg(test)]
mod tests {
    use super::{Calls, GenFn};

    #[test]
    fn the_functions_a_text_calls_are_those_a_search_for_each_finds() {
        let made = |schema: &str, name: &str| GenFn { schema: schema.into(), name: name.into(), ..Default::default() };
        let fns = [made("auth", "a"), made("auth", "ab"), made("other", "a"), made("auth", "a"), made("auth", "auth")];
        let calls = Calls::of(&fns);
        for text in [
            "auth.a(1)",
            "auth.ab(auth.a(2))",
            "xauth.a(1) other.a (2)",
            "auth.auth.a(1)",
            "auth.a auth.ab(",
            "auth.a, auth.auth()",
            "auth.",
            "AUTH.a(1)",
            "é auth.a('é')",
        ] {
            let searched: Vec<usize> = (0..fns.len()).filter(|&i| text.contains(&format!("{}.{}(", fns[i].schema(), fns[i].name))).collect();
            assert_eq!(calls.within(text).into_iter().collect::<Vec<_>>(), searched, "{text}");
        }
        let texts = ["auth.ab(1)", "other.a(1)", "auth.a(1)", "", "other.a(1)"].map(String::from);
        assert_eq!(calls.reached(&texts, [0]), [true, true, true, true, false]);
    }
}
