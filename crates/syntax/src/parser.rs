use crate::Error;
use crate::ast::{
    AbsentList, Admit, Anywhere, ArgSrc, Beneath, Builtin, Changelog, ClaimProof, ClaimsAccessor, Closure, ClosureBase, CompPath, Comparison, Counted, Covered,
    DeclaredScope, DeclaredSource, ElementsAnswer, ElementsExcept, ElementsFn, ExcludedBy, ExcludedKind, ExcludedScopes, ExcludedUse, Exclusion,
    ExportParameter, Extension, External, ExternalArg, FarEndAsk, FieldRule, FieldScopeEntry, FieldScopes, Gate, GivenValue, Grant, GrantAdmits, GrantAnyone,
    GrantHeld, GrantRole, GrantScope, GrantUse, Guard, GuardOp, Implication, KeptAt, Level, Marker, MarkerClosure, MarkerLend, Matching, Membership, Nearest,
    Object, PassedOn, PathRows, Perm, PermNode, PermissionExport, PointCheck, Pos, Preset, Probe, ProbeAnswer, ProcEntry, Procedures, Projection, Quantifier,
    Relation, RelationKind, Repr, Require, RequiredOf, RoleForm, RoleStore, SessionRel, SomeScope, Spec, Subject, Taken, Template, Term, TermKind,
    TextLanguage, Through, Topology, TrackOwner, Unexcluded, UngovEntry, Ungoverned, ViaClosure, ViaColumn, ViaComposition, ViaConditions, ViaEdge, ViaGrant,
    ViaGroup, ViaMemberIn, ViaObject, Vocabulary, WindowColumn,
};
use crate::ast::{BarredClaim, Outline};
use crate::lexer::{Tok, Token, is_plain_identifier, lex, lex_from};
use demesne_gocompat::quote;
use std::collections::{BTreeMap, HashMap, HashSet};

type PResult<T> = Result<T, Error>;

#[derive(Debug)]
struct LevelChain {
    chain: Vec<String>,
    wildcards: Vec<String>,
    exact: Vec<String>,
    verbs_by_level: BTreeMap<String, Vec<String>>,
}

/// The deepest a permission or requirement may nest parentheses.
///
/// The parser and every pass over a permission recurse once per level, so a limit keeps hostile
/// input from exhausting the stack. That matters most in WebAssembly, which has no stack guard:
/// an overflow there leaves the module unusable for every later call. The compiler handles a few
/// hundred levels there; real specs nest a handful.
pub const MAX_NESTING: usize = 64;

/// Parses `.demesne` spec text into a [`Spec`], expanding templates.
///
/// # Errors
///
/// A lexical or syntax error, parentheses nested deeper than [`MAX_NESTING`], or a template that
/// cannot be expanded. The error carries the line.
pub fn parse(src: &str) -> Result<Spec, Error> {
    parse_bytes(src.as_bytes())
}

/// Replaces one permission expression while preserving every byte outside its expression.
///
/// # Errors
///
/// The declaration is ambiguous or stale, either expression is invalid, or the edited expression
/// contains comments that a structural rewrite would discard. Use source editing for those comments.
pub fn rewrite_permission(src: &str, line: usize, verb: &str, expected: &str, replacement: &str) -> Result<String, Error> {
    let (tokens, spans) = crate::lexer::lex_spanned(src.as_bytes())?;
    let candidates: Vec<_> = tokens
        .windows(3)
        .enumerate()
        .filter(|(_, t)| t[0].line == line && t[0].kind == Tok::Ident && t[0].lit == "permission" && t[1].lit == verb && t[2].kind == Tok::Eq)
        .map(|(i, _)| i + 3)
        .collect();
    let [start] = candidates.as_slice() else { return Err(Error::at(line, "permission declaration is missing or ambiguous")) };
    let mut parser = Parser { toks: tokens, i: *start, depth: 0 };
    let tree = parser.parse_perm_union()?;
    if parser.peek() != Tok::At || tree.display() != expected {
        return Err(Error::at(line, "permission expression changed; refresh the rule before editing"));
    }
    for pair in spans[*start..parser.i].windows(2) {
        if !src[pair[0].end..pair[1].start].trim().is_empty() {
            return Err(Error::at(line, "this expression contains comments; edit its source to preserve them"));
        }
    }
    let mut proposed = Parser { toks: lex(replacement.as_bytes())?, i: 0, depth: 0 };
    proposed.parse_perm_union()?;
    proposed.expect(Tok::Eof)?;
    let mut edited = src.to_string();
    edited.replace_range(spans[*start].start..spans[parser.i - 1].end, replacement);
    Ok(edited)
}

/// Parses `.demesne` spec bytes into a [`Spec`], expanding templates.
///
/// # Errors
///
/// Invalid UTF-8 in a literal, a lexical or syntax error, parentheses nested deeper than
/// [`MAX_NESTING`], or a template that cannot be expanded.
pub fn parse_bytes(src: &[u8]) -> Result<Spec, Error> {
    let fragment = Parser { toks: lex(src)?, i: 0, depth: 0 }.parse_fragment()?;
    if let Some(r) = fragment.replaces.first() {
        return Err(Error::at(r.pos.line, "`replace` swaps in a declaration for one an earlier file made, and a spec in one file has no earlier file"));
    }
    let mut s = fragment.spec;
    expand_templates(&mut s)?;
    Ok(s)
}

pub(crate) fn parse_fragment(src: &[u8], first_line: usize) -> Result<Fragment, Error> {
    Parser { toks: lex_from(src, first_line)?, i: 0, depth: 0 }.parse_fragment()
}

/// What one file declares, before it joins the files before it and its templates are expanded.
#[derive(Debug, Default)]
pub(crate) struct Fragment {
    pub(crate) spec: Spec,
    pub(crate) replaces: Vec<Replace>,
    pub(crate) singles: Vec<(Kind, Pos)>,
}

/// A declaration written `replace <declaration>`: the `index`-th of its kind in the file.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Replace {
    pub(crate) kind: Kind,
    pub(crate) index: usize,
    pub(crate) pos: Pos,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Topology,
    Vocabulary,
    Subject,
    Object,
    Template,
    Procedures,
    Ungoverned,
    FieldScopes,
    RoleStore,
    Grant,
    Claims,
    Definers,
    Tables,
    Identifiers,
    External,
    Closure,
    Exclusion,
    Changelog,
    Extension,
    Proof,
    Barred,
    Outline,
}

impl Kind {
    fn of(keyword: &str) -> Option<Kind> {
        Some(match keyword {
            "topology" => Kind::Topology,
            "vocabulary" => Kind::Vocabulary,
            "subject" => Kind::Subject,
            "object" => Kind::Object,
            "template" => Kind::Template,
            "procedures" => Kind::Procedures,
            "ungoverned" => Kind::Ungoverned,
            "fieldscopes" => Kind::FieldScopes,
            "rolestore" => Kind::RoleStore,
            "grant" => Kind::Grant,
            "claims" => Kind::Claims,
            "definers" => Kind::Definers,
            "tables" => Kind::Tables,
            "identifiers" => Kind::Identifiers,
            "external" => Kind::External,
            "closure" => Kind::Closure,
            "exclusion" => Kind::Exclusion,
            "changelog" => Kind::Changelog,
            "extension" => Kind::Extension,
            "prove" => Kind::Proof,
            "claim" => Kind::Barred,
            "outline" => Kind::Outline,
            _ => return None,
        })
    }

    pub(crate) fn keyword(self) -> &'static str {
        match self {
            Kind::Topology => "topology",
            Kind::Vocabulary => "vocabulary",
            Kind::Subject => "subject",
            Kind::Object => "object",
            Kind::Template => "template",
            Kind::Procedures => "procedures",
            Kind::Ungoverned => "ungoverned",
            Kind::FieldScopes => "fieldscopes",
            Kind::RoleStore => "rolestore",
            Kind::Grant => "grant",
            Kind::Claims => "claims",
            Kind::Definers => "definers",
            Kind::Tables => "tables",
            Kind::Identifiers => "identifiers",
            Kind::External => "external",
            Kind::Closure => "closure",
            Kind::Exclusion => "exclusion",
            Kind::Changelog => "changelog",
            Kind::Extension => "extension",
            Kind::Proof => "prove",
            Kind::Barred => "claim",
            Kind::Outline => "outline",
        }
    }

    pub(crate) fn single(self) -> bool {
        matches!(self, Kind::Topology | Kind::Claims | Kind::Definers | Kind::Tables | Kind::Identifiers | Kind::Changelog | Kind::Outline)
    }

    fn declared(self, s: &Spec) -> usize {
        match self {
            Kind::Vocabulary => s.vocabs.len(),
            Kind::Subject => s.subjects.len(),
            Kind::Object => s.objects.len(),
            Kind::Template => s.templates.len(),
            Kind::Procedures => s.procedures.len(),
            Kind::Ungoverned => s.ungoverned.len(),
            Kind::FieldScopes => s.field_scopes.len(),
            Kind::RoleStore => s.role_stores.len(),
            Kind::Grant => s.grants.len(),
            Kind::External => s.externals.len(),
            Kind::Closure => s.closures.len(),
            Kind::Exclusion => s.exclusions.len(),
            Kind::Extension => s.extensions.len(),
            Kind::Proof => s.proofs.len(),
            Kind::Barred => s.barred.len(),
            Kind::Topology | Kind::Claims | Kind::Definers | Kind::Tables | Kind::Identifiers | Kind::Changelog | Kind::Outline => 0,
        }
    }
}

fn non_empty(s: String) -> Option<String> {
    if s.is_empty() { None } else { Some(s) }
}

struct Parser {
    toks: Vec<Token>,
    i: usize,
    depth: usize,
}

impl Parser {
    fn cur(&self) -> &Token {
        &self.toks[self.i]
    }

    fn line(&self) -> usize {
        self.cur().line
    }

    fn pos(&self) -> Pos {
        Pos { line: self.line() }
    }

    fn peek(&self) -> Tok {
        self.toks[self.i].kind
    }

    fn advance(&mut self) -> Token {
        let t = self.toks[self.i].clone();
        if self.i < self.toks.len() - 1 {
            self.i += 1;
        }
        t
    }

    fn err(&self, msg: impl AsRef<str>) -> Error {
        Error::at(self.line(), msg.as_ref())
    }

    fn got(&self) -> String {
        format!("{} {}", self.peek(), quote(&self.cur().lit))
    }

    fn expect(&mut self, k: Tok) -> PResult<Token> {
        if self.peek() != k {
            return Err(self.err(format!("expected {}, got {}", k, self.got())));
        }
        Ok(self.advance())
    }

    fn ident(&mut self) -> PResult<String> {
        Ok(self.expect(Tok::Ident)?.lit)
    }

    fn string(&mut self) -> PResult<String> {
        Ok(self.expect(Tok::Str)?.lit)
    }

    fn is_kw(&self, kw: &str) -> bool {
        self.peek() == Tok::Ident && self.cur().lit == kw
    }

    fn next_is_kw(&self, kw: &str) -> bool {
        self.toks.get(self.i + 1).is_some_and(|t| t.kind == Tok::Ident && t.lit == kw)
    }

    fn accept_kw(&mut self, kw: &str) -> bool {
        if self.is_kw(kw) {
            self.advance();
            return true;
        }
        false
    }

    fn expect_kw(&mut self, kw: &str) -> PResult<()> {
        if !self.accept_kw(kw) {
            return Err(self.err(format!("expected keyword {}, got {}", quote(kw), self.got())));
        }
        Ok(())
    }

    fn parse_fragment(&mut self) -> PResult<Fragment> {
        let mut f = Fragment::default();
        while self.peek() != Tok::Eof {
            if self.peek() != Tok::Ident {
                return Err(self.err(format!("expected a declaration keyword, got {}", self.got())));
            }
            let pos = self.pos();
            let replace = self.accept_kw("replace");
            if replace && self.peek() != Tok::Ident {
                return Err(self.err(format!("expected a declaration keyword after `replace`, got {}", self.got())));
            }
            let kind = Kind::of(&self.cur().lit);
            let index = kind.map_or(0, |k| k.declared(&f.spec));
            self.parse_decl(&mut f.spec)?;
            let kind = kind.expect("parse_decl refuses a keyword that names no declaration");
            if kind.single() {
                f.singles.push((kind, pos));
            }
            if replace {
                f.replaces.push(Replace { kind, index, pos });
            }
        }
        Ok(f)
    }

    fn parse_decl(&mut self, s: &mut Spec) -> PResult<()> {
        match self.cur().lit.as_str() {
            "topology" => {
                let t = self.parse_topology()?;
                if s.topology.is_some() {
                    return Err(self.err("duplicate topology block"));
                }
                s.topology = Some(t);
            }
            "vocabulary" => s.vocabs.push(self.parse_vocabulary()?),
            "subject" => s.subjects.push(self.parse_subject()?),
            "object" => s.objects.push(self.parse_object()?),
            "template" => s.templates.push(self.parse_template()?),
            "procedures" => s.procedures.push(self.parse_procedures()?),
            "ungoverned" => s.ungoverned.push(self.parse_ungoverned()?),
            "fieldscopes" => s.field_scopes.push(self.parse_field_scopes()?),
            "rolestore" => s.role_stores.push(self.parse_role_store()?),
            "grant" => s.grants.push(self.parse_grant()?),
            "claims" => {
                let c = self.parse_claims()?;
                if s.claims.is_some() {
                    return Err(self.err("duplicate claims block"));
                }
                s.claims = Some(c);
            }
            "definers" => s.definer_schema = self.parse_schema_decl(s.definer_schema.is_some(), "duplicate definers block")?,
            "tables" => s.table_schema = self.parse_schema_decl(s.table_schema.is_some(), "duplicate tables block")?,
            "identifiers" => {
                self.advance();
                let t = self.ident()?;
                if s.identifiers.is_some() {
                    return Err(self.err("duplicate identifiers declaration"));
                }
                s.identifiers = Some(t);
            }
            "external" => self.parse_external(s)?,
            "closure" => s.closures.push(self.parse_closure()?),
            "exclusion" => s.exclusions.push(self.parse_exclusion()?),
            "prove" => s.proofs.push(self.parse_proof()?),
            "claim" => s.barred.push(self.parse_barred()?),
            "outline" => {
                let line = self.parse_outline()?;
                if s.outline.is_some() {
                    return Err(self.err("duplicate outline declaration"));
                }
                s.outline = Some(line);
            }
            "extension" => {
                self.advance();
                let name = self.ident()?;
                if s.extensions.iter().any(|e| e.name == name) {
                    return Err(self.err(format!("extension {name} is declared twice")));
                }
                let schema = if self.accept_kw("schema") { Some(self.string()?) } else { None };
                if let Some(sch) = schema.as_ref().filter(|sch| !is_plain_identifier(sch)) {
                    return Err(self.err(format!("schema {} is not a plain identifier: use letters, digits and _, not starting with a digit", quote(sch))));
                }
                s.extensions.push(Extension { name, schema });
            }
            "changelog" => {
                self.advance();
                let declared = if self.accept_kw("announced") {
                    Changelog::Announced
                } else {
                    self.expect_kw("checked")?;
                    Changelog::Checked
                };
                if s.changelog.is_some() {
                    return Err(self.err("duplicate changelog declaration"));
                }
                s.changelog = Some(declared);
            }
            other => return Err(self.err(format!("unknown declaration {}", quote(other)))),
        }
        Ok(())
    }

    fn parse_schema_decl(&mut self, declared: bool, duplicate: &str) -> PResult<Option<String>> {
        self.advance();
        self.expect_kw("schema")?;
        let sch = self.string()?;
        if declared {
            return Err(self.err(duplicate));
        }
        if !sch.is_empty() && !is_plain_identifier(&sch) {
            return Err(self.err(format!("schema {} is not a plain identifier: use letters, digits and _, not starting with a digit", quote(&sch))));
        }
        Ok(non_empty(sch))
    }

    fn parse_external(&mut self, s: &mut Spec) -> PResult<()> {
        let pos = self.pos();
        self.advance();
        self.expect_kw("predicate")?;
        let name = self.ident()?;
        self.expect(Tok::LParen)?;
        let mut arg_types = Vec::new();
        while self.peek() != Tok::RParen {
            arg_types.push(self.ident()?);
            if self.peek() == Tok::Comma {
                self.advance();
                continue;
            }
            break;
        }
        self.expect(Tok::RParen)?;
        if s.external_by_name(&name).is_some() {
            return Err(self.err(format!("duplicate external predicate {}", quote(&name))));
        }
        let stable = self.accept_kw("stable");
        s.externals.push(External { name, arg_types, stable, pos });
        Ok(())
    }

    fn parse_closure(&mut self) -> PResult<Closure> {
        let pos = self.pos();
        self.advance();
        let (table, cols) = self.parse_table_cols()?;
        let [ancestor_col, descendant_col] =
            <[String; 2]>::try_from(cols).map_err(|cols| self.err(format!("closure {table} needs 2 columns (ancestor, descendant), got {}", cols.len())))?;
        let mut c = Closure { table, ancestor_col, descendant_col, pos, ..Default::default() };
        loop {
            if self.accept_kw("base") {
                let (base, cols) = self.parse_table_cols()?;
                let [id_col, parent_col] = <[String; 2]>::try_from(cols)
                    .map_err(|cols| self.err(format!("closure {} base needs 2 columns (id, parent), got {}", c.table, cols.len())))?;
                self.set_closure_option(&c.table, "base", c.base.is_some())?;
                c.base = Some(ClosureBase { table: base, id_col, parent_col });
            } else if self.accept_kw("scope") {
                self.set_closure_option(&c.table, "scope", c.scope_col.is_some())?;
                c.scope_col = Some(self.ident()?);
            } else if self.accept_kw("depth") {
                self.set_closure_option(&c.table, "depth", c.depth_col.is_some())?;
                c.depth_col = Some(self.ident()?);
            } else if self.accept_kw("named") {
                self.set_closure_option(&c.table, "named", c.named.is_some())?;
                c.named = Some(self.ident()?);
            } else {
                return Ok(c);
            }
        }
    }

    fn parse_proof(&mut self) -> PResult<ClaimProof> {
        let pos = self.pos();
        self.advance();
        self.expect_kw("claim")?;
        let claim = self.ident()?;
        self.expect(Tok::Eq)?;
        let value = self.string()?;
        self.expect_kw("by")?;
        let object = self.ident()?;
        self.expect(Tok::Arrow)?;
        let verb = self.ident()?;
        self.expect_kw("at")?;
        self.expect_kw("claim")?;
        let at = self.ident()?;
        Ok(ClaimProof { claim, value, object, verb, at, pos })
    }

    fn parse_barred(&mut self) -> PResult<BarredClaim> {
        let pos = self.pos();
        self.advance();
        let claim = self.ident()?;
        self.expect_kw("barred")?;
        self.expect_kw("by")?;
        let second = self.ident()?;
        Ok(BarredClaim { claim, second, pos })
    }

    fn parse_outline(&mut self) -> PResult<Outline> {
        let pos = self.pos();
        self.advance();
        let whole = self.accept_kw("whole");
        self.expect_kw("claim")?;
        let claim = self.ident()?;
        self.expect_kw("except")?;
        let mut except = vec![self.string()?];
        while self.peek() == Tok::Comma {
            self.advance();
            except.push(self.string()?);
        }
        Ok(Outline { claim, except, whole, pos })
    }

    fn parse_exclusion(&mut self) -> PResult<Exclusion> {
        let pos = self.pos();
        self.advance();
        let name = self.ident()?;
        self.expect(Tok::LBrace)?;
        self.expect_kw("table")?;
        let table = self.ident()?;
        self.expect_kw("scoped")?;
        let LevelChain { chain: scoped, wildcards, exact, .. } = self.parse_level_chain()?;
        if !wildcards.is_empty() || !exact.is_empty() {
            return Err(self.err(format!("exclusion {name} names a level `wildcard` or `exact`: an exclusion covers rows whose scope columns equal its own")));
        }
        self.expect_kw("covers")?;
        let scope_cols = (self.ident()?, self.ident()?);
        self.expect_kw("principal")?;
        let principal_cols = (self.ident()?, self.ident()?);
        let until = if self.accept_kw("until") { Some(self.ident()?) } else { None };
        let narrowed = if self.accept_kw("narrowed") { Some(self.ident()?) } else { None };
        let kept = if self.accept_kw("kept") { Some(self.parse_kept_at()?) } else { None };
        self.expect_kw("access")?;
        let mut access = vec![(self.ident()?, self.ident()?)];
        while self.peek() == Tok::Comma {
            self.advance();
            access.push((self.ident()?, self.ident()?));
        }
        self.expect_kw("person")?;
        let person = self.ident()?;
        let mut kinds = Vec::new();
        while self.accept_kw("kind") {
            let kind = self.string()?;
            kinds.push(ExcludedKind { kind, by: self.parse_excluded_by()? });
        }
        self.expect(Tok::RBrace)?;
        Ok(Exclusion { name, table, scoped, scope_cols, principal_cols, until, narrowed, kept, access, person, kinds, pos })
    }

    fn parse_kept_at(&mut self) -> PResult<KeptAt> {
        self.expect_kw("at")?;
        let col = self.ident()?;
        self.expect_kw("through")?;
        self.expect_kw("closure")?;
        let closure = self.ident()?;
        self.expect_kw("from")?;
        self.expect_kw("claim")?;
        let claim = self.ident()?;
        self.expect_kw("or")?;
        self.expect_kw("claim")?;
        Ok(KeptAt::new(col, closure, claim, (self.ident()?, self.string()?)))
    }

    fn parse_excluded_by(&mut self) -> PResult<ExcludedBy> {
        if self.accept_kw("named") {
            return Ok(ExcludedBy::Named);
        }
        if self.accept_kw("held") {
            let claim = self.ident()?;
            let store = if self.accept_kw("by") { Some(self.ident()?) } else { None };
            return Ok(ExcludedBy::Held { claim, store });
        }
        if !self.accept_kw("member") {
            return Err(self.err("an exclusion's kind needs `named`, `held <claim>` or `member via <table>(<person>, <group>)`"));
        }
        self.expect_kw("via")?;
        let (table, cols) = self.parse_table_cols()?;
        let [person_col, group_col] =
            <[String; 2]>::try_from(cols).map_err(|cols| self.err(format!("member via {table} needs 2 columns (person, group), got {}", cols.len())))?;
        let filter = self.parse_where()?;
        Ok(ExcludedBy::Member { table, person_col, group_col, filter, closure: self.parse_through_closure()? })
    }

    fn parse_through_closure(&mut self) -> PResult<Option<String>> {
        if !self.accept_kw("through") {
            return Ok(None);
        }
        self.expect_kw("closure")?;
        Ok(Some(self.ident()?))
    }

    fn parse_excluded_use(&mut self, o: &mut Object) -> PResult<()> {
        let pos = self.pos();
        self.advance();
        self.expect_kw("by")?;
        let exclusion = self.ident()?;
        self.expect_kw("covers")?;
        let mut covers = Vec::new();
        loop {
            let kind = self.string()?;
            let col = self.ident()?;
            covers.push(Covered { kind, col, closure: self.parse_through_closure()? });
            if self.peek() != Tok::Comma {
                break;
            }
            self.advance();
        }
        let spares = if self.accept_kw("spares") { Some(self.ident()?) } else { None };
        let narrowed = if self.accept_kw("narrowed") { Some(self.ident()?) } else { None };
        let within_claims = self.accept_kw("within");
        if within_claims {
            self.expect_kw("claims")?;
        }
        let scopes = self.parse_excluded_scopes()?;
        o.excluded.push(ExcludedUse { exclusion, covers, spares, narrowed, within_claims, scopes, pos });
        Ok(())
    }

    fn parse_excluded_scopes(&mut self) -> PResult<Option<ExcludedScopes>> {
        if !self.accept_kw("scopes") {
            return Ok(None);
        }
        self.expect_kw("for")?;
        let access = self.ident()?;
        self.expect_kw("as")?;
        Ok(Some(ExcludedScopes { access, name: self.ident()? }))
    }

    fn parse_unexcluded(&mut self, by_verb: bool) -> PResult<Unexcluded> {
        let pos = self.pos();
        self.advance();
        let exclusion = self.ident()?;
        let verbs = if by_verb && self.accept_kw("for") { self.ident_list()? } else { Vec::new() };
        Ok(Unexcluded { exclusion, verbs, why: self.string()?, pos })
    }

    fn set_closure_option(&self, table: &str, option: &str, set: bool) -> PResult<()> {
        if set {
            return Err(self.err(format!("closure {table} says `{option}` twice")));
        }
        Ok(())
    }

    fn parse_topology(&mut self) -> PResult<Topology> {
        let pos = self.pos();
        self.advance();
        self.expect(Tok::LBrace)?;
        let mut t = Topology { levels: Vec::new(), pos };
        while self.is_kw("level") {
            let lv = self.parse_level()?;
            t.levels.push(lv);
        }
        self.expect(Tok::RBrace)?;
        Ok(t)
    }

    fn parse_level(&mut self) -> PResult<Level> {
        let mut lv = Level { pos: self.pos(), ..Default::default() };
        self.advance();
        lv.name = self.ident()?;
        loop {
            if self.accept_kw("parent") {
                lv.parents.push(self.ident()?);
                continue;
            }
            if self.accept_kw("parents") {
                lv.parents.extend(self.ident_list()?);
                continue;
            }
            if self.accept_kw("virtual") {
                lv.is_virtual = true;
                continue;
            }
            if self.accept_kw("col") {
                lv.scope_col = Some(self.ident()?);
                continue;
            }
            if self.accept_kw("claim") {
                lv.claim_key = Some(self.ident()?);
                continue;
            }
            break;
        }
        Ok(lv)
    }

    fn parse_vocabulary(&mut self) -> PResult<Vocabulary> {
        let mut v = Vocabulary { pos: self.pos(), ..Default::default() };
        self.advance();
        v.name = self.ident()?;
        self.expect(Tok::LBrace)?;
        while self.peek() != Tok::RBrace && self.peek() != Tok::Eof {
            if self.is_kw("permission") {
                self.advance();
                let pk = self.expect(Tok::PermKey)?;
                v.permissions.push(pk.lit.clone());
                self.parse_implies(&mut v, &pk.lit)?;
            } else if self.is_kw("preset") {
                let pr = self.parse_preset()?;
                v.presets.push(pr);
            } else if self.is_kw("rank") {
                v.rank = self.parse_rank()?;
            } else {
                return Err(self.err(format!("unexpected {} in vocabulary {}", self.got(), quote(&v.name))));
            }
        }
        self.expect(Tok::RBrace)?;
        Ok(v)
    }

    fn parse_implies(&mut self, v: &mut Vocabulary, perm: &str) -> PResult<()> {
        if !self.is_kw("implies") {
            return Ok(());
        }
        let mut im = Implication { perm: perm.to_string(), pos: self.pos(), ..Default::default() };
        self.advance();
        if self.peek() == Tok::Star {
            self.advance();
            im.star = true;
            v.implications.push(im);
            return Ok(());
        }
        im.set.push(self.implies_item(perm)?);
        while self.peek() == Tok::Comma {
            self.advance();
            im.set.push(self.implies_item(perm)?);
        }
        v.implications.push(im);
        Ok(())
    }

    fn implies_item(&mut self, perm: &str) -> PResult<String> {
        match self.peek() {
            Tok::PermKey | Tok::Str => Ok(self.advance().lit),
            _ => Err(self.err(format!(
                "permission {}: `implies` takes `*` or a comma-separated list of permission keys (`<domain>:<verb>` or `<domain>:*`), got {}",
                quote(perm),
                self.got()
            ))),
        }
    }

    fn parse_preset(&mut self) -> PResult<Preset> {
        let mut pr = Preset { pos: self.pos(), ..Default::default() };
        self.advance();
        pr.name = self.ident()?;
        if self.peek() == Tok::At {
            self.advance();
            pr.level = Some(self.ident()?);
        }
        self.expect(Tok::Eq)?;
        if self.peek() == Tok::Star {
            self.advance();
            pr.star = true;
            return Ok(pr);
        }
        pr.set.push(self.permset_item()?);
        while self.peek() == Tok::Plus {
            self.advance();
            pr.set.push(self.permset_item()?);
        }
        Ok(pr)
    }

    fn permset_item(&mut self) -> PResult<String> {
        match self.peek() {
            Tok::PermKey | Tok::Ident => Ok(self.advance().lit),
            _ => Err(self.err(format!("expected a permission or preset name, got {}", self.got()))),
        }
    }

    fn parse_rank(&mut self) -> PResult<Vec<String>> {
        self.advance();
        let first = self.ident()?;
        let mut ranks = vec![first];
        if self.peek() != Tok::Gt {
            return Err(self.err(format!("rank ladder needs at least one '>' (got {})", self.peek())));
        }
        while self.peek() == Tok::Gt {
            self.advance();
            ranks.push(self.ident()?);
        }
        Ok(ranks)
    }

    fn parse_subject(&mut self) -> PResult<Subject> {
        let mut sub = Subject { pos: self.pos(), ..Default::default() };
        self.advance();
        sub.name = self.ident()?;
        self.expect(Tok::LBrace)?;
        while self.peek() != Tok::RBrace && self.peek() != Tok::Eof {
            self.parse_subject_clause(&mut sub)?;
        }
        self.expect(Tok::RBrace)?;
        Ok(sub)
    }

    fn parse_subject_clause(&mut self, sub: &mut Subject) -> PResult<()> {
        if self.accept_kw("anchor") {
            sub.anchor = Some(self.ident()?);
        } else if self.accept_kw("reach") {
            if self.accept_kw("via") {
                self.expect_kw("grant")?;
                sub.reach = Some("grant".to_string());
                sub.reach_grant = Some(self.ident()?);
            } else {
                sub.reach = Some(self.ident()?);
            }
        } else if self.accept_kw("identifies") {
            sub.identifies = Some(self.ident()?);
            if self.accept_kw("via") {
                self.parse_subject_membership(sub)?;
            }
        } else if self.accept_kw("roles") {
            if self.accept_kw("configurable") {
                sub.roles = Some(self.ident()?);
            } else if self.accept_kw("none") {
                sub.roles_none = true;
            } else {
                return Err(self.err(format!("expected 'configurable <vocab>' or 'none' after roles, got {}", self.got())));
            }
        } else if self.accept_kw("binds") {
            sub.binds = Some(self.ident()?);
        } else if self.accept_kw("transient") {
            sub.transient = true;
            sub.transient_set = self.accept_kw("set");
        } else {
            return Err(self.err(format!("unexpected {} in subject {}", self.got(), quote(&sub.name))));
        }
        Ok(())
    }

    fn parse_subject_membership(&mut self, sub: &mut Subject) -> PResult<()> {
        self.expect_kw("membership")?;
        let table = self.ident()?;
        self.expect(Tok::LParen)?;
        let id_col = self.ident()?;
        self.expect(Tok::Comma)?;
        let flag_col = self.ident()?;
        self.expect(Tok::RParen)?;
        let mut m = Membership { table, id_col, flag_col, active_col: None, active_val: None };
        if self.accept_kw("active") {
            m.active_col = Some(self.ident()?);
            self.expect(Tok::Eq)?;
            m.active_val = non_empty(self.string()?);
        }
        sub.membership = Some(m);
        Ok(())
    }

    fn parse_object(&mut self) -> PResult<Object> {
        let mut o = Object { pos: self.pos(), ..Default::default() };
        self.advance();
        o.name = self.ident()?;
        self.expect(Tok::LBrace)?;
        self.expect_kw("table")?;
        o.table = self.ident()?;
        if self.accept_kw("pk") {
            if self.peek() == Tok::LParen {
                self.advance();
                o.pk_cols.extend(self.ident_list()?);
                self.expect(Tok::RParen)?;
            } else {
                o.pk = Some(self.ident()?);
            }
        }
        if self.accept_kw("level") {
            o.level = Some(self.ident()?);
        }
        self.expect_kw("scoped")?;
        let LevelChain { chain, wildcards, exact, verbs_by_level: verbs } = self.parse_level_chain()?;
        o.scoped = chain;
        o.scope_wildcards = wildcards;
        o.scope_wildcard_verbs = verbs;
        o.scope_exact = exact;
        self.parse_object_body(&mut o)?;
        self.expect(Tok::RBrace)?;
        Ok(o)
    }

    fn parse_object_body(&mut self, o: &mut Object) -> PResult<()> {
        while self.peek() != Tok::RBrace && self.peek() != Tok::Eof {
            self.parse_object_clause(o)?;
        }
        Ok(())
    }

    fn parse_object_clause(&mut self, o: &mut Object) -> PResult<()> {
        if self.is_kw("relation") {
            let r = self.parse_relation()?;
            o.relations.push(r);
        } else if self.is_kw("permission") {
            let pm = self.parse_object_perm()?;
            o.perms.push(pm);
        } else if self.is_kw("require") {
            let rq = self.parse_object_require()?;
            o.requires.push(rq);
        } else if self.is_kw("gate") {
            let g = self.parse_gate()?;
            o.gates.push(g);
        } else if self.is_kw("field") {
            let f = self.parse_field_rule(o)?;
            o.fields.push(f);
        } else if self.is_kw("marker") {
            self.parse_marker(o)?;
        } else if self.is_kw("excluded") {
            self.parse_excluded_use(o)?;
        } else if self.is_kw("unexcluded") {
            let spoken = self.parse_unexcluded(true)?;
            o.unexcluded.push(spoken);
        } else if self.is_kw("lend") {
            self.parse_marker_lend(o)?;
        } else if self.is_kw("beneath") {
            let pos = self.pos();
            self.advance();
            if o.beneath.is_some() {
                return Err(self.err(format!("object {} declares `beneath` more than once", quote(&o.name))));
            }
            o.beneath = Some(Beneath { level: self.ident()?, pos });
        } else if self.is_kw("nested") {
            self.advance();
            let n = self.expect(Tok::Int)?;
            o.nested = Some(n.lit.parse().map_err(|e| Error::at(n.line, format!("nested {}: {e}", n.lit)))?);
        } else if self.is_kw("projection") {
            self.parse_projection(o)?;
        } else if self.is_kw("elements") {
            self.parse_elements(o)?;
        } else if self.is_kw("check") {
            self.parse_point_check(o)?;
        } else if self.is_kw("nearest") {
            self.parse_nearest(o)?;
        } else if self.is_kw("probe") {
            self.parse_probe(o)?;
        } else if self.is_kw("export") {
            self.parse_permission_export(o)?;
        } else if self.is_kw("reach") {
            self.parse_grant_use(o)?;
        } else if self.is_kw("admit") {
            self.parse_admit(o)?;
        } else if self.is_kw("use") {
            self.advance();
            if o.use_template.is_some() {
                return Err(self.err(format!("object {} declares `use` more than once", quote(&o.name))));
            }
            o.use_template = Some(self.ident()?);
        } else if self.is_kw("omit") {
            self.advance();
            o.omit.push(self.ident()?);
        } else if self.is_kw("track") {
            self.parse_track(o)?;
        } else if self.is_kw("fields") {
            self.parse_fields_decl(o)?;
        } else {
            return Err(self.err(format!("unexpected {} in object {}", self.got(), quote(&o.name))));
        }
        Ok(())
    }

    fn parse_track(&mut self, o: &mut Object) -> PResult<()> {
        self.advance();
        let what = self.ident()?;
        match what.as_str() {
            "owner" => {
                o.track_owner = Some(if self.accept_kw("via") { TrackOwner::Relation(self.ident()?) } else { TrackOwner::Discriminated });
            }
            "visibility" => o.track_visibility = true,
            _ => {
                return Err(self.err(format!("object {}: `track` expects `owner` or `visibility`, got {}", quote(&o.name), quote(&what))));
            }
        }
        Ok(())
    }

    fn parse_gate(&mut self) -> PResult<Gate> {
        let pos = self.pos();
        self.advance();
        let verb = self.ident()?;
        self.expect_kw("via")?;
        let relation = self.ident()?;
        self.expect(Tok::Arrow)?;
        let perm = self.ident()?;
        Ok(Gate { verb, relation, perm, pos })
    }

    fn parse_fields_decl(&mut self, o: &mut Object) -> PResult<()> {
        self.advance();
        if !o.field_principals.is_empty() {
            return Err(self.err(format!("object {} declares `fields` more than once", quote(&o.name))));
        }
        self.expect(Tok::LBrace)?;
        while self.peek() != Tok::RBrace && self.peek() != Tok::Eof {
            o.field_principals.push(self.ident()?);
        }
        self.expect(Tok::RBrace)?;
        if o.field_principals.is_empty() {
            return Err(self.err(format!("object {}: `fields {{ ... }}` declares no principals", quote(&o.name))));
        }
        Ok(())
    }

    fn parse_field_rule(&mut self, o: &Object) -> PResult<FieldRule> {
        let mut f = FieldRule { pos: self.pos(), ..Default::default() };
        self.advance();
        f.name = self.ident()?;
        self.expect(Tok::LBrace)?;
        while self.peek() != Tok::RBrace && self.peek() != Tok::Eof {
            if self.is_kw("read") {
                self.advance();
                self.expect(Tok::Eq)?;
                f.read = self.parse_token_union()?;
            } else if self.is_kw("write") {
                self.advance();
                self.expect(Tok::Eq)?;
                f.write = self.parse_token_union()?;
            } else if self.is_kw("column") {
                self.advance();
                f.column = Some(self.ident()?);
            } else {
                return Err(self.err(format!(
                    "unexpected {} in field {} of object {} (expected read, write, or column)",
                    self.got(),
                    quote(&f.name),
                    quote(&o.name)
                )));
            }
        }
        self.expect(Tok::RBrace)?;
        Ok(f)
    }

    fn parse_token_union(&mut self) -> PResult<Vec<String>> {
        let mut toks = vec![self.ident()?];
        while self.peek() == Tok::Plus {
            self.advance();
            toks.push(self.ident()?);
        }
        Ok(toks)
    }

    fn parse_template(&mut self) -> PResult<Template> {
        let pos = self.pos();
        self.advance();
        let name = self.ident()?;
        self.expect(Tok::LBrace)?;
        let mut perms = Vec::new();
        while self.peek() != Tok::RBrace && self.peek() != Tok::Eof {
            if !self.is_kw("permission") {
                return Err(self.err(format!("template {}: only permission lines are allowed, got {}", quote(&name), self.got())));
            }
            perms.push(self.parse_object_perm()?);
        }
        self.expect(Tok::RBrace)?;
        Ok(Template { name, perms, pos })
    }

    fn parse_level_chain(&mut self) -> PResult<LevelChain> {
        let mut chain = Vec::new();
        let mut wildcards = Vec::new();
        let mut exact = Vec::new();
        let mut verbs_by_level = BTreeMap::new();
        loop {
            let nm = self.ident()?;
            chain.push(nm.clone());
            let wildcard = self.accept_kw("wildcard");
            if wildcard {
                wildcards.push(nm.clone());
            } else if self.accept_kw("exact") {
                exact.push(nm.clone());
            }
            if wildcard && self.accept_kw("confers") {
                verbs_by_level.insert(nm, self.ident_list()?);
            }
            if self.peek() != Tok::Gt {
                return Ok(LevelChain { chain, wildcards, exact, verbs_by_level });
            }
            self.advance();
        }
    }

    fn parse_relation(&mut self) -> PResult<Relation> {
        let pos = self.pos();
        self.advance();
        let name = self.ident()?;
        self.expect(Tok::Colon)?;
        let mut types = vec![self.ident()?];
        while self.peek() == Tok::Pipe {
            self.advance();
            types.push(self.ident()?);
        }
        self.expect_kw("via")?;
        let repr = self.parse_repr()?;
        let mut kind = None;
        if self.accept_kw("kind") {
            if self.accept_kw("composition") {
                kind = Some(RelationKind::Composition);
            } else if self.accept_kw("association") {
                kind = Some(RelationKind::Association);
            } else {
                return Err(self.err(format!("expected 'composition' or 'association' after kind, got {}", self.got())));
            }
        }
        let passed_on = if self.accept_kw("never") {
            for word in ["passed", "on"] {
                self.expect_kw(word)?;
            }
            PassedOn::Never
        } else {
            PassedOn::Asked
        };
        Ok(Relation { name, types, repr, kind, passed_on, pos })
    }

    fn parse_table_cols(&mut self) -> PResult<(String, Vec<String>)> {
        let tbl = self.ident()?;
        self.expect(Tok::LParen)?;
        let cols = self.ident_list()?;
        self.expect(Tok::RParen)?;
        Ok((tbl, cols))
    }

    fn parse_repr(&mut self) -> PResult<Repr> {
        if self.accept_kw("edge") {
            let (table, cols) = self.parse_table_cols()?;
            if cols.len() < 2 || cols.len() > 3 {
                return Err(self.err(format!("via edge needs 2 or 3 columns, got {}", cols.len())));
            }
            let key = if self.accept_kw("key") { Some(self.ident()?) } else { None };
            let on = if key.is_some() && self.accept_kw("on") { Some(self.ident()?) } else { None };
            let or_key = if on.is_some() && self.accept_kw("or") { Some(self.ident()?) } else { None };
            let filter = if key.is_some() { self.parse_where()? } else { None };
            let slot = if key.is_some() { self.parse_slot_binding()? } else { None };
            if key.is_some() && cols.len() != 2 {
                return Err(self.err(format!("a keyed edge names 2 columns (principal, object), got {}", cols.len())));
            }
            return Ok(Repr::Edge(ViaEdge { table, cols, key, on, or_key, filter, slot }));
        }
        if self.accept_kw("role") {
            return Ok(Repr::Role);
        }
        if self.accept_kw("composition") {
            return self.parse_repr_composition();
        }
        if self.accept_kw("closure") {
            return self.parse_repr_closure();
        }
        if self.accept_kw("group") {
            return self.parse_repr_group();
        }
        if self.accept_kw("object") {
            return self.parse_repr_object();
        }
        if self.accept_kw("memberin") {
            return self.parse_repr_member_in();
        }
        if self.accept_kw("grant") {
            return self.parse_repr_grant();
        }
        if self.accept_kw("conditions") {
            return self.parse_repr_conditions();
        }
        self.parse_repr_column()
    }

    fn parse_where(&mut self) -> PResult<Option<(String, String)>> {
        if !self.accept_kw("where") {
            return Ok(None);
        }
        let col = self.ident()?;
        self.expect(Tok::Eq)?;
        let val = self.string()?;
        Ok(Some((col, val)))
    }

    fn parse_repr_conditions(&mut self) -> PResult<Repr> {
        let (table, cols) = self.parse_table_cols()?;
        let [object_col, term_col, op_col] =
            <[String; 3]>::try_from(cols).map_err(|cols| self.err(format!("via conditions names 3 columns (object, term, operator), got {}", cols.len())))?;
        self.expect_kw("values")?;
        self.expect(Tok::LParen)?;
        let mut values = self.ident_list()?.into_iter();
        self.expect(Tok::RParen)?;
        let count = values.len();
        let (Some(num_col), Some(txt_col), Some(at_col)) = (values.next(), values.next(), values.next()) else {
            return Err(self.err(format!("via conditions values names a number, a text and an instant column, then optionally a list column and a latitude and longitude pair; got {count}")));
        };
        let (list_col, point_cols) = match (values.next(), values.next(), values.next(), values.next()) {
            (None, ..) => (None, None),
            (Some(list), None, ..) => (Some(list), None),
            (Some(lat), Some(lng), None, _) => (None, Some((lat, lng))),
            (Some(list), Some(lat), Some(lng), None) => (Some(list), Some((lat, lng))),
            _ => return Err(self.err(format!("via conditions values names at most 6 columns, got {count}"))),
        };
        let key = if self.accept_kw("key") { Some(self.ident()?) } else { None };
        self.expect_kw("on")?;
        let on = self.ident()?;
        self.expect_kw("from")?;
        self.expect_kw("claim")?;
        let claim = self.ident()?;
        let counted = if self.accept_kw("nonempty") { Counted::AtLeastOne } else { Counted::AnyNumber };
        let kept = self.accept_kw("kept");
        Ok(Repr::Conditions(ViaConditions {
            table,
            object_col,
            term_col,
            op_col,
            num_col,
            txt_col,
            at_col,
            list_col,
            point_cols,
            key,
            on,
            claim,
            counted,
            kept,
        }))
    }

    fn parse_slot_binding(&mut self) -> PResult<Option<(String, String)>> {
        if !self.accept_kw("slot") {
            return Ok(None);
        }
        let col = self.ident()?;
        let from = if self.accept_kw("from") { self.ident()? } else { col.clone() };
        Ok(Some((col, from)))
    }

    fn parse_repr_composition(&mut self) -> PResult<Repr> {
        let (table, cols) = self.parse_table_cols()?;
        if cols.len() != 2 {
            return Err(self.err(format!("via composition needs 2 columns (child, parent), got {}", cols.len())));
        }
        let mut vc = ViaComposition { table, child_col: cols[0].clone(), parent_col: cols[1].clone(), ..Default::default() };
        if let Some((col, val)) = self.parse_where()? {
            vc.kind_col = Some(col);
            vc.kind_val = non_empty(val);
        }
        vc.slot = self.parse_slot_binding()?;
        if self.accept_kw("on") {
            let column = self.ident()?;
            self.expect_kw("or")?;
            vc.on = Some((column, self.ident()?));
        }
        if self.accept_kw("path") {
            vc.path = Some(self.parse_comp_path()?);
        }
        if self.accept_kw("followed") {
            self.expect_kw("for")?;
            vc.followed_for = Some(self.ident()?);
        }
        if self.accept_kw("judged") {
            self.expect_kw("by")?;
            vc.judged_by = Some(self.ident()?);
        }
        if self.accept_kw("asks") {
            vc.asks = self.parse_far_end_asks()?;
        }
        if self.accept_kw("without") {
            vc.without.push(self.ident()?);
            while self.peek() == Tok::Comma {
                self.advance();
                vc.without.push(self.ident()?);
            }
        }
        Ok(Repr::Composition(vc))
    }

    fn parse_far_end_asks(&mut self) -> PResult<Vec<FarEndAsk>> {
        let mut asks = Vec::new();
        loop {
            let permission = self.ident()?;
            self.expect_kw("for")?;
            asks.push(FarEndAsk { permission, op: self.ident()? });
            if self.peek() != Tok::Comma {
                return Ok(asks);
            }
            self.advance();
        }
    }

    fn parse_comp_path(&mut self) -> PResult<CompPath> {
        let mut cols = Vec::new();
        let first = self.ident()?;
        if self.is_kw("along") || self.at_path_rows() {
            cols.push((String::new(), first));
        } else {
            cols.push((first, self.ident()?));
            while self.peek() == Tok::Comma {
                self.advance();
                let op = self.ident()?;
                cols.push((op, self.ident()?));
            }
        }
        let rows = self.at_path_rows().then(|| self.parse_path_rows()).transpose()?;
        self.expect_kw("along")?;
        if self.depth == MAX_NESTING {
            return Err(self.err(format!("parentheses nest more than {MAX_NESTING} deep")));
        }
        self.expect(Tok::LParen)?;
        self.depth += 1;
        let along = self.parse_perm_union()?;
        self.depth -= 1;
        self.expect(Tok::RParen)?;
        Ok(CompPath { cols, rows, along })
    }

    /// Whether a path's `rows <column>` starts here, and not a path column that is itself named `rows`.
    fn at_path_rows(&self) -> bool {
        self.is_kw("rows") && self.toks.get(self.i + 1).is_some_and(|t| t.kind == Tok::Ident) && !self.next_is_kw("along")
    }

    fn parse_path_rows(&mut self) -> PResult<PathRows> {
        self.expect_kw("rows")?;
        let col = self.ident()?;
        let less = if self.accept_kw("less") {
            let n = self.expect(Tok::Int)?;
            n.lit.parse().map_err(|e| Error::at(n.line, format!("less {}: {e}", n.lit)))?
        } else {
            0
        };
        Ok(PathRows { col, less })
    }

    fn parse_repr_closure(&mut self) -> PResult<Repr> {
        let (closure, clo_cols) = self.parse_table_cols()?;
        if clo_cols.len() != 2 {
            return Err(self.err(format!("via closure needs a closure table with 2 columns (ancestor, descendant), got {}", clo_cols.len())));
        }
        let mut base = None;
        let mut base_cols = vec![String::new(), String::new()];
        if self.accept_kw("base") {
            let (b, cols) = self.parse_table_cols()?;
            if cols.len() != 2 {
                return Err(self.err(format!("via closure base needs 2 columns (id, parent), got {}", cols.len())));
            }
            base = Some(b);
            base_cols = cols;
        }
        self.expect_kw("on")?;
        let col = self.ident()?;
        let mut c = ViaClosure {
            closure,
            ancestor_col: clo_cols[0].clone(),
            descendant_col: clo_cols[1].clone(),
            base,
            base_id: non_empty(base_cols[0].clone()),
            base_parent: non_empty(base_cols[1].clone()),
            col,
            claim: None,
            from_column: None,
            strict: false,
            missing: None,
        };
        if self.accept_kw("from") {
            if self.accept_kw("column") {
                c.from_column = Some(self.ident()?);
                c.strict = self.accept_kw("strict");
            } else {
                self.expect_kw("claim")?;
                c.claim = Some(self.ident()?);
            }
            self.expect_kw("missing")?;
            c.missing = Some(self.ident()?);
        }
        Ok(Repr::Closure(c))
    }

    fn parse_repr_group(&mut self) -> PResult<Repr> {
        let (closure, clo_cols) = self.parse_table_cols()?;
        if clo_cols.len() != 2 {
            return Err(self.err(format!("via group needs a closure table with 2 columns (group, member), got {}", clo_cols.len())));
        }
        self.expect_kw("edge")?;
        let (edge, edge_cols) = self.parse_table_cols()?;
        if edge_cols.len() != 2 {
            return Err(self.err(format!("via group edge needs 2 columns (member, group), got {}", edge_cols.len())));
        }
        self.expect_kw("on")?;
        let col = self.ident()?;
        let mut claims = Vec::new();
        if self.accept_kw("from") {
            self.expect_kw("claim")?;
            claims = self.piped_idents()?;
        }
        let materialized = self.accept_kw("materialized");
        Ok(Repr::Group(ViaGroup {
            closure,
            group_col: clo_cols[0].clone(),
            member_col: clo_cols[1].clone(),
            edge,
            edge_member: edge_cols[0].clone(),
            edge_group: edge_cols[1].clone(),
            col,
            materialized,
            claims,
        }))
    }

    fn parse_repr_object(&mut self) -> PResult<Repr> {
        let object = self.ident()?;
        let (verb, admits) = if self.accept_kw("admits") {
            (String::new(), Some(self.ident()?))
        } else {
            self.expect(Tok::Arrow)?;
            (self.ident()?, None)
        };
        let with_the_marked = self.accept_kw("with");
        if with_the_marked {
            self.expect_kw("the")?;
            self.expect_kw("marked")?;
        }
        self.expect_kw("on")?;
        let col = self.ident()?;
        let mut v = ViaObject { object, verb, col, op: None, pinned: false, asked_at: None, asked_in: None, admits, with_the_marked };
        if self.accept_kw("for") {
            v.op = Some(self.ident()?);
        }
        v.pinned = self.accept_kw("pinned");
        if self.accept_kw("asked") {
            let together = self.accept_kw("together");
            if !together {
                v.asked_at = Some(self.named_after(&["once", "at", "claim"])?);
            }
            if together {
                v.asked_in = Some(self.named_after(&["in", "setting"])?);
            } else if self.accept_kw("and") {
                v.asked_in = Some(self.named_after(&["together", "in", "setting"])?);
            }
        }
        Ok(Repr::Object(v))
    }

    fn named_after(&mut self, words: &[&str]) -> PResult<String> {
        for word in words {
            self.expect_kw(word)?;
        }
        self.ident()
    }

    fn parse_repr_member_in(&mut self) -> PResult<Repr> {
        let level = self.ident()?;
        self.expect(Tok::LParen)?;
        let principal = self.parse_arg_src()?;
        self.expect(Tok::Comma)?;
        let scope = self.parse_arg_src()?;
        self.expect(Tok::RParen)?;
        let reached_by = self.accept_kw("reachedby");
        let reach_member = reached_by && self.accept_kw("member");
        Ok(Repr::MemberIn(ViaMemberIn { level, principal, scope, reached_by, reach_member }))
    }

    fn parse_repr_grant(&mut self) -> PResult<Repr> {
        let (table, cols) = self.parse_table_cols()?;
        if cols.len() != 4 {
            return Err(self.err(format!("via grant needs 4 columns (record, kind, principal, access), got {}", cols.len())));
        }
        let mut vg = ViaGrant {
            table,
            record_col: cols[0].clone(),
            kind_col: cols[1].clone(),
            principal_col: cols[2].clone(),
            access_col: cols[3].clone(),
            ..Default::default()
        };
        if let Some((col, val)) = self.parse_where()? {
            vg.discrim_col = Some(col);
            vg.discrim_val = non_empty(val);
        }
        if self.accept_kw("group") {
            vg.group_kind_val = non_empty(self.string()?);
            self.expect_kw("closure")?;
            let (clo, clo_cols) = self.parse_table_cols()?;
            if clo_cols.len() != 2 {
                return Err(self.err(format!("grant group closure needs 2 columns (group, member), got {}", clo_cols.len())));
            }
            self.expect_kw("edge")?;
            let (edge, edge_cols) = self.parse_table_cols()?;
            if edge_cols.len() != 2 {
                return Err(self.err(format!("grant group edge needs 2 columns (member, group), got {}", edge_cols.len())));
            }
            vg.group_closure = Some(clo);
            vg.group_group_col = Some(clo_cols[0].clone());
            vg.group_member_col = Some(clo_cols[1].clone());
            vg.group_edge = Some(edge);
            vg.group_edge_member = Some(edge_cols[0].clone());
            vg.group_edge_group = Some(edge_cols[1].clone());
        }
        if self.accept_kw("role") {
            let kind = self.string()?;
            self.expect_kw("held")?;
            vg.role = Some(GrantRole { kind, claim: self.ident()? });
        }
        if self.accept_kw("anyone") {
            let kind = self.string()?;
            let at = if self.accept_kw("at") { self.ident_list()? } else { Vec::new() };
            vg.anyone = Some(GrantAnyone { kind, at });
        }
        while self.accept_kw("held") {
            vg.held.push(self.parse_grant_held()?);
        }
        while self.peek() == Tok::Ident && self.next_is_kw("admits") {
            let access = self.ident()?;
            let line = self.advance().line;
            if self.cur().line != line {
                return Err(self.err(format!("{} admits no class: name the classes it admits after `admits`, on its line", quote(&access))));
            }
            let mut also = vec![self.ident()?];
            while self.peek() == Tok::Comma {
                self.advance();
                also.push(self.ident()?);
            }
            vg.admits.push(GrantAdmits { access, also });
        }
        vg.tracked = self.accept_kw("tracked");
        vg.is_async = self.accept_kw("async");
        Ok(Repr::Grant(vg))
    }

    fn parse_grant_held(&mut self) -> PResult<GrantHeld> {
        let kind = self.string()?;
        self.expect_kw("by")?;
        let claim = self.ident()?;
        self.expect_kw("within")?;
        let within_col = self.ident()?;
        self.expect_kw("from")?;
        self.expect_kw("claim")?;
        Ok(GrantHeld { kind, claim, within_col, within_claim: self.ident()? })
    }

    fn parse_repr_column(&mut self) -> PResult<Repr> {
        let column = self.ident()?;
        let mut vc = ViaColumn { column, discrim_col: None, discrim_val: None };
        if let Some((col, val)) = self.parse_where()? {
            vc.discrim_col = Some(col);
            vc.discrim_val = non_empty(val);
        }
        Ok(Repr::Column(vc))
    }

    fn parse_arg_src(&mut self) -> PResult<ArgSrc> {
        if self.peek() == Tok::At {
            self.advance();
            return Ok(ArgSrc::Claim(self.ident()?));
        }
        Ok(ArgSrc::Col(self.ident()?))
    }

    fn parse_absent_list(&mut self) -> PResult<Option<AbsentList>> {
        if !self.accept_kw("absent") {
            return Ok(None);
        }
        if self.accept_kw("refuses") {
            return Ok(Some(AbsentList::Refuses));
        }
        if self.accept_kw("counts") {
            return Ok(Some(AbsentList::Counts));
        }
        Err(self.err(format!("expected `refuses` or `counts` after `absent`, got {}", self.got())))
    }

    fn parse_object_perm(&mut self) -> PResult<Perm> {
        let pos = self.pos();
        self.advance();
        let verb = self.ident()?;
        self.expect(Tok::Eq)?;
        let tree = self.parse_perm_union()?;
        self.expect(Tok::At)?;
        let mut layers = vec![self.ident()?];
        while self.peek() == Tok::Comma {
            self.advance();
            layers.push(self.ident()?);
        }
        let mut pm = Perm { verb, tree, layers, maps: None, guard: None, self_check: None, predicate_only: false, anywhere: None, blind: false, pos };
        if self.accept_kw("maps") {
            match self.peek() {
                Tok::Ident | Tok::PermKey => pm.maps = Some(self.advance().lit),
                _ => {
                    return Err(self.err(format!("expected a table-op or permission after maps, got {}", self.got())));
                }
            }
        }
        pm.blind = self.accept_kw("blind");
        if self.accept_kw("predicate") {
            pm.predicate_only = true;
            if self.accept_kw("anywhere") {
                pm.anywhere = Some(Anywhere { absent: self.parse_absent_list()? });
            }
        }
        if self.accept_kw("guard") {
            let gpos = self.pos();
            let col = self.ident()?;
            let op = match self.peek() {
                Tok::Eq => GuardOp::Eq,
                Tok::Ne => GuardOp::Ne,
                other => return Err(self.err(format!("guard operator must be = or <>, got {other}"))),
            };
            self.advance();
            let val = self.string()?;
            pm.guard = Some(Guard { col, op, val, pos: gpos });
        }
        if self.accept_kw("selfcheck") {
            pm.self_check = Some(self.ident()?);
        }
        Ok(pm)
    }

    fn parse_object_require(&mut self) -> PResult<Require> {
        let pos = self.pos();
        self.advance();
        let written = self.is_kw("written") && self.toks.get(self.i + 1).is_some_and(|t| t.kind == Tok::Ident);
        if written {
            self.advance();
        }
        let verb = self.ident()?;
        self.expect(Tok::Eq)?;
        let tree = self.parse_perm_union()?;
        Ok(Require { verb, written, tree, pos })
    }

    fn parse_perm_union(&mut self) -> PResult<PermNode> {
        let left = self.parse_perm_and()?;
        let mut kids = vec![left];
        while self.peek() == Tok::Plus || self.is_kw("or") {
            self.advance();
            kids.push(self.parse_perm_and()?);
        }
        if kids.len() == 1
            && let Some(only) = kids.pop()
        {
            return Ok(only);
        }
        Ok(PermNode::Or(kids))
    }

    fn parse_perm_and(&mut self) -> PResult<PermNode> {
        let mut kids = Vec::new();
        self.push_conjunct(&mut kids)?;
        while self.is_kw("and") {
            self.advance();
            self.push_conjunct(&mut kids)?;
        }
        if kids.len() == 1
            && let Some(only) = kids.pop()
        {
            return Ok(only);
        }
        Ok(PermNode::And(kids))
    }

    fn push_conjunct(&mut self, kids: &mut Vec<PermNode>) -> PResult<()> {
        let declared = self.starts_declared();
        match self.parse_perm_unary()? {
            PermNode::And(pair) if declared => kids.extend(pair),
            node => kids.push(node),
        }
        Ok(())
    }

    fn starts_declared(&self) -> bool {
        (self.is_kw("every") || self.is_kw("none")) && self.toks.get(self.i + 2).is_some_and(|t| t.kind == Tok::Ident && t.lit == "in")
    }

    fn parse_perm_unary(&mut self) -> PResult<PermNode> {
        if self.is_kw("not") {
            self.advance();
            let k = self.parse_perm_primary()?;
            return Ok(PermNode::Not(Box::new(k)));
        }
        self.parse_perm_primary()
    }

    fn parse_perm_primary(&mut self) -> PResult<PermNode> {
        if self.peek() == Tok::LParen {
            if self.depth == MAX_NESTING {
                return Err(self.err(format!("parentheses nest more than {MAX_NESTING} deep")));
            }
            self.advance();
            self.depth += 1;
            let n = self.parse_perm_union()?;
            self.depth -= 1;
            self.expect(Tok::RParen)?;
            return Ok(n);
        }
        if self.starts_declared() {
            return self.parse_declared();
        }
        Ok(PermNode::Leaf(self.parse_term()?))
    }

    fn parse_term(&mut self) -> PResult<Term> {
        let pos = self.pos();
        if self.peek() == Tok::At {
            self.advance();
            let b = self.ident()?;
            let builtin = if b == "row" { self.parse_term_row()? } else { self.parse_term_builtin(b)? };
            return Ok(Term { kind: TermKind::Builtin(builtin), pos });
        }
        if self.is_kw("some") && self.toks.get(self.i + 2).is_some_and(|t| t.kind == Tok::Ident && t.lit == "in") {
            return Ok(Term { kind: TermKind::Builtin(self.parse_some()?), pos });
        }
        if self.is_kw("mode") {
            self.advance();
            let col = self.ident()?;
            self.expect(Tok::Eq)?;
            let val = self.string()?;
            let mut scope = None;
            if self.accept_kw("for") {
                scope = Some(self.ident()?);
            }
            return Ok(Term { kind: TermKind::Mode { col, val, scope }, pos });
        }
        if self.is_kw("via") {
            self.advance();
            self.expect_kw("grant")?;
            let name = self.ident()?;
            return Ok(Term { kind: TermKind::Grant(name), pos });
        }
        let ident = match self.peek() {
            Tok::Ident | Tok::PermKey => self.advance().lit,
            _ => {
                return Err(self.err(format!("expected a relation, capability, or @builtin term, got {}", self.got())));
            }
        };
        let mut walk_verb = None;
        if self.peek() == Tok::Arrow {
            self.advance();
            walk_verb = Some(self.ident()?);
        }
        let mut on = None;
        if walk_verb.is_none() && self.accept_kw("on") {
            let column = self.ident()?;
            self.expect_kw("or")?;
            on = Some((column, self.ident()?));
        }
        Ok(Term { kind: TermKind::Ref { ident, walk_verb, on }, pos })
    }

    fn parse_declared(&mut self) -> PResult<PermNode> {
        let pos = self.pos();
        let quantifier = if self.advance().lit == "every" { Quantifier::Every } else { Quantifier::None };
        let var = self.ident()?;
        self.expect_kw("in")?;
        let source = if self.is_kw("setting") && self.toks.get(self.i + 1).is_some_and(|t| t.kind == Tok::Ident) {
            self.advance();
            DeclaredSource::Setting(self.ident()?)
        } else {
            let table = self.ident()?;
            let key_col = self.paren_ident()?;
            DeclaredSource::Table { table, key_col }
        };
        let filter = self.parse_where()?;
        let counted = if self.accept_kw("nonempty") {
            if quantifier == Quantifier::None {
                return Err(self.err("`nonempty` counts the rows an `every` reads: a `none` over no rows already holds"));
            }
            Counted::AtLeastOne
        } else {
            Counted::AnyNumber
        };
        let barred = self.parse_barred_beside(quantifier, filter.as_ref())?;
        if self.depth == MAX_NESTING {
            return Err(self.err(format!("parentheses nest more than {MAX_NESTING} deep")));
        }
        self.expect(Tok::LParen)?;
        self.depth += 1;
        let body = self.parse_perm_union()?;
        self.depth -= 1;
        self.expect(Tok::RParen)?;
        let scope = DeclaredScope { quantifier, counted, var, source, filter, body };
        let leaf = |scope: DeclaredScope| PermNode::Leaf(Term { kind: TermKind::Builtin(Builtin::Declared(Box::new(scope))), pos });
        Ok(match barred {
            None => leaf(scope),
            Some(barred) => {
                let none = DeclaredScope { quantifier: Quantifier::None, counted: Counted::AnyNumber, filter: Some(barred), ..scope.clone() };
                PermNode::And(vec![leaf(scope), leaf(none)])
            }
        })
    }

    fn parse_barred_beside(&mut self, quantifier: Quantifier, filter: Option<&(String, String)>) -> PResult<Option<(String, String)>> {
        if !(self.is_kw("and") && self.next_is_kw("none") && self.toks.get(self.i + 2).is_some_and(|t| t.kind == Tok::Ident && t.lit == "where")) {
            return Ok(None);
        }
        self.advance();
        self.advance();
        let (col, val) = self.parse_where()?.expect("the lookahead saw `where`");
        match (quantifier, filter) {
            (Quantifier::None, _) => Err(self.err("`and none where` follows an `every`: a `none` already bars every row it reads")),
            (Quantifier::Every, None) => Err(self.err(format!(
                "`and none where {col} = {}` needs the `every` to read only the rows of one value of {col}: write `every … where {col} = \"<value>\"`",
                quote(&val)
            ))),
            (Quantifier::Every, Some((every_col, _))) if *every_col != col => {
                Err(self.err(format!("`and none where` reads the column the `every` does: {} here, {} there", quote(&col), quote(every_col))))
            }
            (Quantifier::Every, Some((_, every_val))) if *every_val == val => {
                Err(self.err(format!("`and none where {col} = {}` names the value the `every` reads: a row cannot be both required and barred", quote(&val))))
            }
            (Quantifier::Every, Some(_)) => Ok(Some((col, val))),
        }
    }

    fn parse_some(&mut self) -> PResult<Builtin> {
        self.advance();
        let var = self.ident()?;
        self.expect_kw("in")?;
        let col = self.ident()?;
        let prefix = if self.accept_kw("prefix") { Some(self.string()?) } else { None };
        let held = if self.accept_kw("held") { Some(self.ident()?) } else { None };
        let clear_of = if self.accept_kw("clear") {
            self.expect_kw("of")?;
            Some(self.ident()?)
        } else {
            None
        };
        if self.depth == MAX_NESTING {
            return Err(self.err(format!("parentheses nest more than {MAX_NESTING} deep")));
        }
        self.expect(Tok::LParen)?;
        self.depth += 1;
        let body = self.parse_perm_union()?;
        self.depth -= 1;
        self.expect(Tok::RParen)?;
        Ok(Builtin::Some(Box::new(SomeScope { var, col, prefix, held, clear_of, body })))
    }

    fn parse_app_scope_excludes(&mut self) -> PResult<Vec<String>> {
        if self.peek() != Tok::LParen {
            return Ok(Vec::new());
        }
        self.advance();
        self.expect_kw("exclude")?;
        let rels = self.ident_list()?;
        self.expect(Tok::RParen)?;
        Ok(rels)
    }

    fn parse_term_builtin(&mut self, name: String) -> PResult<Builtin> {
        Ok(match name.as_str() {
            "session" => Builtin::Session(self.parse_session_rel()?),
            "app_scope" => Builtin::AppScope(self.parse_app_scope_excludes()?),
            "kind" => {
                self.expect(Tok::LParen)?;
                let val = self.string()?;
                self.expect(Tok::RParen)?;
                Builtin::Kind(val)
            }
            "claim" => {
                self.expect(Tok::LParen)?;
                let key = self.string()?;
                self.expect(Tok::Comma)?;
                if self.accept_kw("null") {
                    self.expect(Tok::RParen)?;
                    return Ok(Builtin::ClaimAbsent(key));
                }
                let val = self.string()?;
                self.expect(Tok::RParen)?;
                Builtin::Claim { key, val }
            }
            "clock" => self.parse_term_clock()?,
            "kept" => self.parse_term_kept()?,
            "listed" => self.parse_term_listed()?,
            "slot" => self.parse_term_slot()?,
            "holds_at" => self.parse_term_holds_at()?,
            "required_at" => self.parse_term_required_at()?,
            "gone" => Builtin::Gone { relation: self.paren_ident()? },
            "element" => {
                if self.accept_kw("held") {
                    return Ok(Builtin::ElementHeld(self.ident()?));
                }
                self.expect_kw("prefix")?;
                Builtin::ElementPrefix(self.string()?)
            }
            "self" => Builtin::SelfCol(self.paren_ident()?),
            "within" => {
                self.expect(Tok::LParen)?;
                let level = self.ident()?;
                if self.accept_kw("exact") {
                    self.expect(Tok::RParen)?;
                    return Ok(Builtin::WithinExact(level));
                }
                let nullable = self.accept_kw("nullable");
                self.expect(Tok::RParen)?;
                Builtin::Within { level, nullable }
            }
            "external" => {
                self.expect(Tok::LParen)?;
                let func = self.ident()?;
                let mut args = Vec::new();
                while self.peek() == Tok::Comma {
                    self.advance();
                    args.push(self.parse_external_arg()?);
                }
                self.expect(Tok::RParen)?;
                Builtin::External { func, args }
            }
            "holds" => self.parse_term_holds()?,
            "excluded" => self.parse_term_excluded()?,
            "unexcluded" => self.parse_term_unexcluded()?,
            "nearest" => {
                self.expect(Tok::LParen)?;
                let lookup = self.ident()?;
                self.expect(Tok::Comma)?;
                let col = self.ident()?;
                self.expect_kw("from")?;
                self.expect_kw("claim")?;
                let claim = self.ident()?;
                self.expect(Tok::RParen)?;
                Builtin::Nearest { lookup, col, claim }
            }
            _ => Builtin::Other(name),
        })
    }

    fn parse_term_unexcluded(&mut self) -> PResult<Builtin> {
        self.expect(Tok::LParen)?;
        let exclusion = self.ident()?;
        self.expect(Tok::Comma)?;
        let why = self.string()?;
        self.expect(Tok::RParen)?;
        Ok(Builtin::Unexcluded { exclusion, why })
    }

    fn parse_term_excluded(&mut self) -> PResult<Builtin> {
        self.expect(Tok::LParen)?;
        let exclusion = self.ident()?;
        self.expect(Tok::Comma)?;
        let access = self.ident()?;
        let anyone = self.peek() == Tok::Comma;
        if anyone {
            self.advance();
            if self.accept_kw("except") {
                self.expect_kw("beneath")?;
                self.expect(Tok::RParen)?;
                return Ok(Builtin::ExcludedExceptBeneath { exclusion, access });
            }
            self.expect_kw("anyone")?;
        }
        self.expect(Tok::RParen)?;
        Ok(Builtin::Excluded { exclusion, access, anyone })
    }

    fn parse_term_slot(&mut self) -> PResult<Builtin> {
        self.expect(Tok::LParen)?;
        let col = self.ident()?;
        if self.accept_kw("held") {
            let claim = self.ident()?;
            self.expect(Tok::RParen)?;
            return Ok(Builtin::SlotHeld { col, claim });
        }
        self.expect(Tok::Comma)?;
        let val = self.string()?;
        self.expect(Tok::RParen)?;
        Ok(Builtin::Slot { col, val })
    }

    fn parse_term_holds_at(&mut self) -> PResult<Builtin> {
        self.expect(Tok::LParen)?;
        let record = self.ident()?;
        self.expect(Tok::Comma)?;
        let element = self.ident()?;
        let slot = if self.accept_kw("slot") { Some(self.ident()?) } else { None };
        let given = if self.accept_kw("given") { Some(self.ident()?) } else { None };
        let op = if self.accept_kw("for") { Some(self.ident()?) } else { None };
        self.expect(Tok::RParen)?;
        Ok(match given {
            Some(given) => Builtin::HoldsAtGiven { record, element, slot, given, op },
            None => Builtin::HoldsAt { record, element, slot, op },
        })
    }

    fn parse_term_required_at(&mut self) -> PResult<Builtin> {
        self.expect(Tok::LParen)?;
        let record = self.ident()?;
        let asked = if self.accept_kw("for") {
            RequiredOf::Operation(self.ident()?)
        } else {
            self.expect(Tok::Comma)?;
            RequiredOf::Permission(self.ident()?)
        };
        self.expect(Tok::RParen)?;
        Ok(Builtin::RequiredAt { record, asked })
    }

    fn parse_term_holds(&mut self) -> PResult<Builtin> {
        self.expect(Tok::LParen)?;
        let perm = match self.peek() {
            Tok::PermKey | Tok::Str => self.advance().lit,
            _ => {
                return Err(self.err(format!("@holds needs a permission verb (`@holds(<domain>:<verb>)`), got {}", self.got())));
            }
        };
        if self.accept_kw("every") {
            let col = self.ident()?;
            self.expect_kw("at")?;
            let level = self.ident()?;
            self.expect(Tok::RParen)?;
            return Ok(Builtin::HoldsEvery { perm, col, level });
        }
        self.expect(Tok::RParen)?;
        Ok(Builtin::Holds(perm))
    }

    fn parse_term_clock(&mut self) -> PResult<Builtin> {
        self.expect(Tok::LParen)?;
        let col = self.ident()?;
        self.expect_kw("reached")?;
        self.expect(Tok::RParen)?;
        Ok(Builtin::Clock(col))
    }

    fn parse_term_kept(&mut self) -> PResult<Builtin> {
        self.expect(Tok::LParen)?;
        let first = self.ident()?;
        if first == "all" && self.accept_kw("except") {
            let cols = self.ident_list()?;
            self.expect(Tok::RParen)?;
            return Ok(Builtin::KeptExcept(cols));
        }
        let mut cols = vec![first];
        if self.peek() == Tok::Comma {
            self.advance();
            cols.extend(self.ident_list()?);
        }
        self.expect(Tok::RParen)?;
        Ok(Builtin::Kept(cols))
    }

    fn parse_term_listed(&mut self) -> PResult<Builtin> {
        self.expect(Tok::LParen)?;
        let projection = self.ident()?;
        self.expect(Tok::Comma)?;
        let col = self.ident()?;
        self.expect(Tok::RParen)?;
        Ok(Builtin::Listed { projection, col })
    }

    fn parse_term_row(&mut self) -> PResult<Builtin> {
        self.expect(Tok::LParen)?;
        let col = self.ident()?;
        if self.accept_kw("holds") {
            self.expect_kw("claim")?;
            let claim = self.ident()?;
            self.expect(Tok::RParen)?;
            return Ok(Builtin::RowHolds { col, claim });
        }
        if self.accept_kw("contains") {
            self.expect_kw("claim")?;
            let claim = self.ident()?;
            self.expect(Tok::RParen)?;
            return Ok(Builtin::RowContains { col, claim });
        }
        self.expect(Tok::Comma)?;
        if self.accept_kw("null") {
            self.expect(Tok::RParen)?;
            return Ok(Builtin::RowNull(col));
        }
        let val = self.string()?;
        self.expect(Tok::RParen)?;
        Ok(Builtin::Row { col, val })
    }

    fn parse_external_arg(&mut self) -> PResult<ExternalArg> {
        match self.peek() {
            Tok::At => {
                self.advance();
                Ok(ExternalArg::Claim(self.ident()?))
            }
            Tok::Str => Ok(ExternalArg::Lit(self.advance().lit)),
            _ => Ok(ExternalArg::Col(self.ident()?)),
        }
    }

    fn parse_session_rel(&mut self) -> PResult<Option<SessionRel>> {
        if self.peek() != Tok::LParen {
            return Ok(None);
        }
        self.expect(Tok::LParen)?;
        let rel = self.ident()?;
        let subjects = if self.accept_kw("as") { self.piped_idents()? } else { Vec::new() };
        self.expect(Tok::RParen)?;
        Ok(Some(SessionRel { rel, subjects }))
    }

    fn piped_idents(&mut self) -> PResult<Vec<String>> {
        let mut out = vec![self.ident()?];
        while self.peek() == Tok::Pipe {
            self.advance();
            out.push(self.ident()?);
        }
        Ok(out)
    }

    fn paren_ident(&mut self) -> PResult<String> {
        self.expect(Tok::LParen)?;
        let id = self.ident()?;
        self.expect(Tok::RParen)?;
        Ok(id)
    }

    fn parse_procedures(&mut self) -> PResult<Procedures> {
        let pos = self.pos();
        self.advance();
        let emit_site = self.ident()?;
        self.expect(Tok::LBrace)?;
        let mut entries = Vec::new();
        while self.peek() == Tok::Proc {
            let proc_ = self.advance().lit;
            self.expect(Tok::Arrow)?;
            let perm = self.expect(Tok::PermKey)?;
            entries.push(ProcEntry { proc_, perm: perm.lit, pos: Pos { line: perm.line } });
        }
        self.expect(Tok::RBrace)?;
        Ok(Procedures { emit_site, entries, pos })
    }

    fn parse_ungoverned(&mut self) -> PResult<Ungoverned> {
        let pos = self.pos();
        self.advance();
        let emit_site = self.ident()?;
        self.expect(Tok::LBrace)?;
        let mut entries = Vec::new();
        while self.peek() == Tok::Proc {
            let proc_ = self.advance().lit;
            self.expect(Tok::Colon)?;
            let reason = self.expect(Tok::Str)?;
            entries.push(UngovEntry { proc_, reason: reason.lit, pos: Pos { line: reason.line } });
        }
        self.expect(Tok::RBrace)?;
        Ok(Ungoverned { emit_site, entries, pos })
    }

    fn parse_role_store(&mut self) -> PResult<RoleStore> {
        let mut rs = RoleStore { pos: self.pos(), ..Default::default() };
        self.advance();
        rs.name = self.ident()?;
        self.expect(Tok::LBrace)?;
        while self.peek() != Tok::RBrace && self.peek() != Tok::Eof {
            self.parse_role_store_clause(&mut rs)?;
        }
        self.expect(Tok::RBrace)?;
        Ok(rs)
    }

    fn parse_role_store_clause(&mut self, rs: &mut RoleStore) -> PResult<()> {
        if self.accept_kw("assignments") {
            rs.assignments = Some(self.ident()?);
        } else if self.accept_kw("kind") {
            rs.kind_col = Some(self.ident()?);
            self.expect(Tok::Eq)?;
            rs.kind_val = non_empty(self.string()?);
        } else if self.accept_kw("subject") {
            rs.subject_col = Some(self.ident()?);
        } else if self.accept_kw("scope") {
            while self.peek() == Tok::Ident && !role_store_keyword(&self.cur().lit) {
                rs.scope_cols.push(self.advance().lit);
            }
        } else if self.accept_kw("plane") {
            rs.plane = Some(self.ident()?);
        } else if self.accept_kw("rolejoin") {
            rs.role_col = Some(self.ident()?);
            rs.roles_table = Some(self.ident()?);
            rs.roles_id = Some(self.ident()?);
            rs.key_col = Some(self.ident()?);
        } else if self.accept_kw("revoked") {
            rs.revoked_col = Some(self.ident()?);
            if self.accept_kw("by") {
                rs.revoked_by_col = Some(self.ident()?);
            }
        } else if self.accept_kw("held") {
            self.expect_kw("claim")?;
            rs.held_claim = Some(self.ident()?);
        } else if self.accept_kw("within") {
            self.expect_kw("claim")?;
            rs.within_claim = Some(self.ident()?);
        } else if self.accept_kw("form") {
            rs.forms.push(self.parse_role_form()?);
        } else if self.accept_kw("absent") {
            self.expect_kw("claim")?;
            self.expect_kw("reads")?;
            rs.absent_form = Some(self.string()?);
        } else if self.accept_kw("unversioned") {
            rs.unversioned.push(self.parse_role_row_test()?);
        } else if self.accept_kw("active") {
            rs.active.push(self.parse_role_row_test()?);
        } else if self.accept_kw("permissions") {
            rs.perms_col = Some(self.ident()?);
        } else if self.accept_kw("pk") {
            rs.id_col = Some(self.ident()?);
        } else if self.accept_kw("granted") {
            rs.granted_at_col = Some(self.ident()?);
            if self.accept_kw("by") {
                rs.granted_by_col = Some(self.ident()?);
            }
        } else if self.accept_kw("column") {
            rs.extra_cols.push(self.ident()?);
        } else {
            return Err(self.err(format!("unexpected {} in rolestore", self.got())));
        }
        Ok(())
    }

    fn parse_role_form(&mut self) -> PResult<RoleForm> {
        self.expect_kw("claim")?;
        let claim = self.ident()?;
        self.expect(Tok::Eq)?;
        let value = self.string()?;
        if self.accept_kw("base") {
            return Ok(RoleForm { claim, value, perms_col: None, key_col: None });
        }
        self.expect_kw("permissions")?;
        let perms_col = Some(self.ident()?);
        let key_col = if self.accept_kw("key") { Some(self.ident()?) } else { None };
        Ok(RoleForm { claim, value, perms_col, key_col })
    }

    fn parse_role_row_test(&mut self) -> PResult<(String, Option<String>)> {
        let col = self.ident()?;
        if self.accept_kw("null") {
            return Ok((col, None));
        }
        self.expect(Tok::Eq)?;
        Ok((col, Some(self.string()?)))
    }

    fn parse_claims(&mut self) -> PResult<ClaimsAccessor> {
        let pos = self.pos();
        self.advance();
        self.expect_kw("via")?;
        let setting = self.string()?;
        let mut c = ClaimsAccessor { setting, cast: "json".to_string(), role: None, pos };
        if self.peek() == Tok::Ident && !self.is_kw("role") {
            c.cast = self.advance().lit;
        }
        if self.accept_kw("role") {
            c.role = Some(self.ident()?);
        }
        Ok(c)
    }

    fn parse_grant(&mut self) -> PResult<Grant> {
        let mut g = Grant { pos: self.pos(), ..Default::default() };
        self.advance();
        g.name = self.ident()?;
        self.expect_kw("at")?;
        g.level = self.ident()?;
        self.expect_kw("via")?;
        if self.accept_kw("claim") {
            g.claim_key = Some(self.ident()?);
            self.expect(Tok::Eq)?;
            g.claim_value = non_empty(self.string()?);
            self.parse_grant_options(&mut g)?;
            return Ok(g);
        }
        self.expect_kw("edge")?;
        g.table = Some(self.ident()?);
        self.expect(Tok::LParen)?;
        g.grantee_col = Some(self.ident()?);
        self.expect(Tok::Comma)?;
        g.level_col = Some(self.ident()?);
        self.expect(Tok::RParen)?;
        self.parse_grant_options(&mut g)?;
        Ok(g)
    }

    fn ident_list(&mut self) -> PResult<Vec<String>> {
        let mut ops = Vec::new();
        loop {
            ops.push(self.ident()?);
            if self.peek() != Tok::Comma {
                return Ok(ops);
            }
            self.advance();
        }
    }

    fn parse_grant_options(&mut self, g: &mut Grant) -> PResult<()> {
        loop {
            if self.accept_kw("named") {
                g.named = Some(self.ident()?);
                continue;
            }
            if self.accept_kw("scope") {
                let level = self.ident()?;
                self.expect_kw("on")?;
                let column = self.ident()?;
                self.expect_kw("missing")?;
                let missing = self.ident()?;
                g.scopes.push(GrantScope { level, column, missing });
                continue;
            }
            if self.accept_kw("confers") {
                let verbs = self.ident_list()?;
                g.verbs.extend(verbs);
                continue;
            }
            if self.accept_kw("column") {
                g.extra_cols.push(self.ident()?);
                continue;
            }
            let (dst, need_by) = if self.accept_kw("active") {
                (&mut g.active_col, false)
            } else if self.accept_kw("expires") {
                (&mut g.expires_col, false)
            } else if self.accept_kw("pk") {
                (&mut g.id_col, false)
            } else if self.accept_kw("created") {
                (&mut g.created_at_col, false)
            } else if self.accept_kw("granted") {
                (&mut g.granted_by_col, true)
            } else if self.accept_kw("revoked") {
                (&mut g.revoked_by_col, true)
            } else {
                return Ok(());
            };
            if need_by {
                self.expect_kw("by")?;
            }
            *dst = Some(self.ident()?);
        }
    }

    fn parse_field_scopes(&mut self) -> PResult<FieldScopes> {
        let pos = self.pos();
        self.advance();
        let site = self.ident()?;
        self.expect(Tok::LBrace)?;
        let mut entries = Vec::new();
        while self.peek() == Tok::Ident {
            let field = self.advance().lit;
            self.expect(Tok::Arrow)?;
            let scope = self.expect(Tok::PermKey)?;
            entries.push(FieldScopeEntry { field, scope: scope.lit, pos: Pos { line: scope.line } });
        }
        self.expect(Tok::RBrace)?;
        Ok(FieldScopes { site, entries, pos })
    }

    fn parse_grant_use(&mut self, o: &mut Object) -> PResult<()> {
        let mut u = GrantUse { pos: self.pos(), ..Default::default() };
        self.advance();
        u.grant = self.ident()?;
        if self.accept_kw("unscoped") {
            u.unscoped = true;
        } else if self.accept_kw("bound") {
            u.bound = Some(self.ident()?);
        } else if self.accept_kw("via") {
            u.via = self.ident_list()?;
        } else {
            return Err(self.err(format!("reach {} needs `unscoped`, `bound <level>` or `via <grant>`", u.grant)));
        }
        if self.accept_kw("for") {
            u.ops = self.ident_list()?;
        }
        o.reach_uses.push(u);
        Ok(())
    }

    fn parse_admit(&mut self, o: &mut Object) -> PResult<()> {
        let pos = self.pos();
        self.advance();
        let ops = self.ident_list()?;
        let at = if self.accept_kw("at") { Some(self.ident()?) } else { None };
        self.expect(Tok::Eq)?;
        let tree = self.parse_perm_union()?;
        o.admits.push(Admit { ops, tree, at, pos });
        Ok(())
    }

    fn parse_bound_columns(&mut self) -> PResult<Vec<ExportParameter>> {
        let mut params = Vec::new();
        loop {
            let column = self.ident()?;
            let ty = self.ident()?;
            let mut pname = None;
            if self.accept_kw("as") {
                pname = Some(self.ident()?);
            }
            params.push(ExportParameter { column, ty, name: pname });
            if self.peek() != Tok::Comma {
                return Ok(params);
            }
            self.advance();
        }
    }

    fn parse_permission_export(&mut self, o: &mut Object) -> PResult<()> {
        let pos = self.pos();
        self.advance();
        let verb = self.ident()?;
        self.expect_kw("as")?;
        let name = self.ident()?;
        self.expect(Tok::LParen)?;
        let params = self.parse_bound_columns()?;
        self.expect(Tok::RParen)?;
        o.exports.push(PermissionExport { verb, name, params, pos });
        Ok(())
    }

    fn parse_marker(&mut self, o: &mut Object) -> PResult<()> {
        let pos = self.pos();
        self.advance();
        let col = self.ident()?;
        self.expect_kw("from")?;
        self.expect_kw("claim")?;
        let claim = self.ident()?;
        self.expect_kw("confines")?;
        let ops = self.ident_list()?;
        let closure = if self.accept_kw("through") {
            let nearest = self.accept_kw("nearest");
            self.expect_kw("closure")?;
            let table = self.ident()?;
            Some(if nearest { MarkerClosure::Nearest(table) } else { MarkerClosure::Every(table) })
        } else {
            None
        };
        o.markers.push(Marker { col, claim, ops, closure, pos });
        Ok(())
    }

    fn parse_marker_lend(&mut self, o: &mut Object) -> PResult<()> {
        let pos = self.pos();
        self.advance();
        self.expect_kw("markers")?;
        self.expect_kw("for")?;
        let ops = self.ident_list()?;
        self.expect_kw("to")?;
        let verb = self.ident()?;
        let at = if self.accept_kw("at") { Some(self.ident()?) } else { None };
        o.marker_lends.push(MarkerLend { ops, verb, at, pos });
        Ok(())
    }

    fn parse_projection(&mut self, o: &mut Object) -> PResult<()> {
        let pos = self.pos();
        self.advance();
        let name = self.ident()?;
        self.expect(Tok::LParen)?;
        let columns = self.parse_bound_columns()?;
        self.expect(Tok::RParen)?;
        let given = if self.accept_kw("given") { self.parse_given_values()? } else { Vec::new() };
        let mut matching = Vec::new();
        if self.accept_kw("where") {
            matching.push(self.parse_matching()?);
            while self.accept_kw("and") {
                matching.push(self.parse_matching()?);
            }
        }
        if self.accept_kw("through") {
            matching.push(Matching::Through(self.parse_through()?));
        }
        let mut unexcluded = Vec::new();
        while self.is_kw("unexcluded") {
            unexcluded.push(self.parse_unexcluded(false)?);
        }
        let one_plan = self.accept_kw("keeps");
        if one_plan {
            self.expect_kw("one")?;
            self.expect_kw("plan")?;
        }
        self.expect(Tok::Eq)?;
        let tree = self.parse_perm_union()?;
        o.projections.push(Projection { name, columns, given, matching, unexcluded, one_plan, tree, pos });
        Ok(())
    }

    fn parse_elements(&mut self, o: &mut Object) -> PResult<()> {
        let pos = self.pos();
        self.advance();
        let name = self.ident()?;
        self.expect(Tok::Eq)?;
        let col = self.ident()?;
        self.expect_kw("prefix")?;
        let prefix = self.string()?;
        let mut except = Vec::new();
        if self.accept_kw("except") {
            except.push(self.parse_elements_except()?);
            while self.peek() == Tok::Comma {
                self.advance();
                except.push(self.parse_elements_except()?);
            }
        }
        let answer = if self.accept_kw("any") {
            ElementsAnswer::Any
        } else {
            self.expect_kw("joined")?;
            ElementsAnswer::Joined
        };
        o.elements.push(ElementsFn { name, col, prefix, except, answer, pos });
        Ok(())
    }

    fn parse_elements_except(&mut self) -> PResult<ElementsExcept> {
        Ok(if self.accept_kw("prefix") { ElementsExcept::Prefix(self.string()?) } else { ElementsExcept::Element(self.string()?) })
    }

    fn parse_through(&mut self) -> PResult<Through> {
        let relation = self.ident()?;
        if self.accept_kw("sample") {
            let rows = self.expect(Tok::Int)?;
            let rows = rows.lit.parse().map_err(|e| Error::at(rows.line, format!("sample {}: {e}", rows.lit)))?;
            return Ok(Through { relation, taken: Taken::Sample { rows } });
        }
        self.expect_kw("window")?;
        self.expect_kw("by")?;
        let mut by = vec![self.parse_window_column()?];
        while self.peek() == Tok::Comma {
            self.advance();
            by.push(self.parse_window_column()?);
        }
        Ok(Through { relation, taken: Taken::Window { by } })
    }

    fn parse_window_column(&mut self) -> PResult<WindowColumn> {
        let (column, ty) = (self.ident()?, self.ident()?);
        Ok(WindowColumn { column, ty, descending: self.accept_kw("descending") })
    }

    fn parse_given_values(&mut self) -> PResult<Vec<GivenValue>> {
        self.expect(Tok::LParen)?;
        let mut given = Vec::new();
        loop {
            let name = self.ident()?;
            let mut ty = self.ident()?;
            if self.accept_kw("list") {
                ty.push_str("[]");
            }
            given.push(GivenValue { name, ty });
            if self.peek() != Tok::Comma {
                break;
            }
            self.advance();
        }
        self.expect(Tok::RParen)?;
        Ok(given)
    }

    fn parse_matching(&mut self) -> PResult<Matching> {
        if self.peek() != Tok::LParen {
            return self.parse_match_test();
        }
        self.advance();
        let mut tests = vec![self.parse_match_test()?];
        self.expect_kw("or")?;
        tests.push(self.parse_match_test()?);
        while self.accept_kw("or") {
            tests.push(self.parse_match_test()?);
        }
        self.expect(Tok::RParen)?;
        Ok(Matching::Any(tests))
    }

    fn parse_match_test(&mut self) -> PResult<Matching> {
        let first = self.ident()?;
        if self.accept_kw("starts") {
            let value = self.ident()?;
            self.expect_kw("in")?;
            let language = if self.peek() == Tok::Str { TextLanguage::Named(self.string()?) } else { TextLanguage::Given(self.ident()?) };
            return Ok(Matching::Starts { col: first, value, language });
        }
        if self.accept_kw("near") {
            return Ok(Matching::Near { col: first, value: self.ident()? });
        }
        if self.accept_kw("holds") {
            return Ok(Matching::Holds { col: first, value: self.ident()? });
        }
        if self.peek() == Tok::LParen {
            self.advance();
            let args = self.ident_list()?;
            self.expect(Tok::RParen)?;
            return Ok(Matching::External { func: first, args });
        }
        let by = match self.peek() {
            Tok::Ge => Comparison::AtLeast,
            Tok::Gt => Comparison::MoreThan,
            Tok::Le => Comparison::AtMost,
            Tok::Lt => Comparison::LessThan,
            _ => {
                self.expect(Tok::Eq)?;
                return Ok(Matching::Equals { col: first, value: self.ident()? });
            }
        };
        self.advance();
        Ok(Matching::Compares { col: first, by, value: self.ident()? })
    }

    fn parse_point_check(&mut self, o: &mut Object) -> PResult<()> {
        let pos = self.pos();
        self.advance();
        let verb = self.ident()?;
        let op = if self.accept_kw("for") { Some(self.ident()?) } else { None };
        self.expect_kw("as")?;
        let name = self.ident()?;
        self.expect(Tok::LParen)?;
        let params = self.parse_bound_columns()?;
        self.expect(Tok::RParen)?;
        o.point_checks.push(PointCheck { verb, op, name, params, pos });
        Ok(())
    }

    fn parse_nearest(&mut self, o: &mut Object) -> PResult<()> {
        let pos = self.pos();
        self.advance();
        let name = self.ident()?;
        self.expect(Tok::LParen)?;
        let value_col = self.ident()?;
        let ty = self.ident()?;
        self.expect(Tok::RParen)?;
        self.expect_kw("via")?;
        self.expect_kw("closure")?;
        let closure = self.ident()?;
        self.expect_kw("on")?;
        let node_col = self.ident()?;
        let filter = self.parse_where()?;
        o.nearests.push(Nearest { name, value_col, ty, closure, node_col, filter, pos });
        Ok(())
    }

    fn parse_probe(&mut self, o: &mut Object) -> PResult<()> {
        let pos = self.pos();
        self.advance();
        let name = self.ident()?;
        self.expect(Tok::LParen)?;
        let params = if self.peek() == Tok::RParen { Vec::new() } else { self.parse_bound_columns()? };
        self.expect(Tok::RParen)?;
        let answer = if self.accept_kw("count") {
            ProbeAnswer::Count
        } else if self.accept_kw("key") {
            ProbeAnswer::Key
        } else {
            ProbeAnswer::Exists
        };
        o.probes.push(Probe { name, params, answer, pos });
        Ok(())
    }
}

fn role_store_keyword(s: &str) -> bool {
    matches!(
        s,
        "assignments"
            | "kind"
            | "subject"
            | "scope"
            | "plane"
            | "rolejoin"
            | "revoked"
            | "permissions"
            | "pk"
            | "granted"
            | "column"
            | "held"
            | "within"
            | "form"
            | "absent"
            | "unversioned"
            | "active"
    )
}

pub(crate) fn expand_templates(s: &mut Spec) -> Result<(), Error> {
    let mut by_name: HashMap<String, usize> = HashMap::new();
    for (i, t) in s.templates.iter().enumerate() {
        if by_name.contains_key(&t.name) {
            return Err(Error::new(format!("duplicate template {}", quote(&t.name))));
        }
        by_name.insert(t.name.clone(), i);
    }
    for o in &mut s.objects {
        let Some(use_name) = o.use_template.clone() else {
            if !o.omit.is_empty() {
                return Err(Error::new(format!("object {} declares `omit` without `use`", quote(&o.name))));
            }
            continue;
        };
        let Some(&ti) = by_name.get(&use_name) else {
            return Err(Error::new(format!("object {} uses unknown template {}", quote(&o.name), quote(&use_name))));
        };
        let t = &s.templates[ti];
        let tmpl_verbs: HashSet<&str> = t.perms.iter().map(|p| p.verb.as_str()).collect();
        for v in &o.omit {
            if !tmpl_verbs.contains(v.as_str()) {
                return Err(Error::new(format!("object {} omits verb {} which template {} does not define", quote(&o.name), quote(v), quote(&use_name))));
            }
        }
        let omit: HashSet<&str> = o.omit.iter().map(String::as_str).collect();
        let own: HashSet<&str> = o.perms.iter().map(|p| p.verb.as_str()).collect();
        let mut merged: Vec<Perm> = t.perms.iter().filter(|pm| !omit.contains(pm.verb.as_str()) && !own.contains(pm.verb.as_str())).cloned().collect();
        merged.append(&mut o.perms);
        o.perms = merged;
    }
    Ok(())
}
