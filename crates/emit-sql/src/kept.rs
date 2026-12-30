use crate::bare::{bare_names, find_unquoted, group_end, with_each_bare};
use crate::genfn::{Execute, GenFn, Language, Param, Security};
use crate::rls::{Policy, RlsResult};
use crate::stops::{ClaimText, Needs, Place, Shape, Stops, place};
use crate::write_reach::{split_top, wraps_whole};
use crate::{CALL, Sql, chains::STATEMENT};
use demesne_model::SpecExt;
use demesne_runtime::quote_literal;
use demesne_syntax::{Exclusion, Outline, Repr, Subject, ViaObject};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;

const CLAIMS: &str = "demesne_claims";
const ROW: &str = "demesne_row";
const TOLD: &str = "demesne_told";
const ONCE: &str = "demesne_once";
const OPENED: &str = "demesne_opened";
const GIVEN: &str = "demesne_given_";
const IS_NULL: &str = " IS NULL";
const IS_NOT_NULL: &str = " IS NOT NULL";
pub(crate) const SYSTEM_COLUMNS: [&str; 6] = ["ctid", "tableoid", "xmin", "xmax", "cmin", "cmax"];
const NAME_BYTES: usize = 63;
const NEEDS_THE_ANSWERS: &str = "IF demesne_told IS NULL THEN RETURN NULL; END IF;\n";
// Postgres sets up every claim's sub-select of a policy each time a statement starts, about four microseconds each,
// and a call of a function it has kept costs about as much as six.
const WORTH_A_FUNCTION: usize = 10;

type Values = BTreeSet<String>;
type Columns = BTreeMap<String, String>;

/// What a policy hands its function beside the row and the claims, asked once a statement.
#[derive(Clone)]
struct Given {
    text: String,
    sql_type: &'static str,
}

/// A question that needs no row, which the statement's list of answers holds once somebody needs it.
struct Asked {
    question: Question,
    /// The values of the claim whose ways in ask it, or none where a caller of any value may.
    among: Option<Values>,
}

#[derive(PartialEq, Eq)]
enum Question {
    /// A call that says yes or no.
    Call(String),
    /// An array of the values a column may hold.
    Values(String),
}

/// A question asked of the one row the claims name, which its rule's `_once` answers for the whole statement.
struct AskedOfTheNamed {
    call: String,
    /// As in [`Asked`].
    among: Option<Values>,
    /// The questions that are ways in of their own beside this one wherever it is asked, so that a yes to one of them makes this
    /// one vain.
    beside: BTreeSet<String>,
}

/// `CASE WHEN column = claim THEN (SELECT call) ... END`, as [`Sql`] writes a relation `asked once at claim`.
struct AtAClaim<'t> {
    named: &'t str,
    column: &'t str,
    call: &'t str,
    after: &'t str,
}

/// The body of one rule's function while it is written. It only ever asks whether a rule is true, so what is unknown and what
/// is false are one answer throughout, and a rule that must not be true is one whose own question says no.
struct Body<'b> {
    sql: &'b Sql<'b>,
    stops: &'b Stops<'b>,
    claims: &'b ClaimText,
    objects: ClaimText,
    costs: RefCell<HashMap<(bool, Place), u8>>,
    needs: RefCell<HashMap<Place, Needs>>,
    line: &'b Outline,
    table: &'b str,
    /// The row's columns the rule reads, all of it that the function is handed: to make a whole row Postgres would fetch each of
    /// its large values, for a caller who is refused it too.
    columns: RefCell<Vec<String>>,
    /// Every condition the body asks, as it stands there.
    said: RefCell<Vec<String>>,
    given: Vec<Given>,
    /// The parameters of a function that finds the row itself, each with its type, and none where a policy hands the row over.
    named: Vec<(String, String)>,
    asked: Vec<Asked>,
    once: Vec<AskedOfTheNamed>,
    /// The ways in beside what is being written that are such questions themselves, of every union it stands in: the test that the
    /// row is the one named, and the call.
    beside: Vec<BTreeSet<(String, String)>>,
    among: Option<Values>,
    blocks: usize,
}

impl Body<'_> {
    /// The statements that run `then` where `rule` is true and go on where it isn't.
    fn when(&mut self, rule: &str, then: &str) -> String {
        match shape(rule) {
            Shape::Within(inner) => self.when(inner, then),
            Shape::Any(ways) => self.any(ways, then),
            Shape::All(parts) => self.all(rule, &parts, then),
            Shape::Atom(atom) => self.atom(atom, then),
        }
    }

    /// The whole question: first its light half, which decides most rows, and then every way in. A way in that asks for a call
    /// somewhere is among the last to be asked, though what it asks beside the call may be all that most callers need.
    fn asked(&mut self, rule: &str) -> String {
        let half = if self.is_light(rule) { None } else { self.light_half(rule, true) };
        let first = half.map(|half| {
            let first = format!("IF ({half}) THEN RETURN true; END IF;\n");
            self.said.borrow_mut().push(half);
            first
        });
        first.unwrap_or_default() + &self.when(rule, "RETURN true;")
    }

    /// The rule with each part that needs a call, a query or an answer taken for a no, so that it is true only where the rule is.
    /// Of the outermost ways in it takes those that want no certain value of a claim: the others would be asked in vain by nearly
    /// every caller.
    fn light_half(&self, rule: &str, outermost: bool) -> Option<String> {
        let shape = shape(rule);
        match &shape {
            Shape::Within(inner) => return self.light_half(inner, outermost),
            Shape::Any(ways) if outermost => {
                return joined(
                    &ways.iter().filter(|way| !self.wants_a_certain_claim(way)).filter_map(|way| self.light_half(way, false)).collect::<Vec<_>>(),
                    " OR ",
                );
            }
            _ => {}
        }
        if self.is_light(rule) {
            return Some(format!("(({}) IS TRUE)", self.expression(rule)));
        }
        match shape {
            Shape::Within(inner) => self.light_half(inner, outermost),
            Shape::Any(ways) => joined(&ways.into_iter().filter_map(|way| self.light_half(way, false)).collect::<Vec<_>>(), " OR "),
            Shape::All(parts) => joined(&parts.into_iter().map(|part| self.light_half(part, outermost)).collect::<Option<Vec<_>>>()?, " AND "),
            Shape::Atom(atom) => match (within_test(atom, " IS TRUE"), within_test(atom, " IS NOT TRUE")) {
                (Some(rule), _) => self.light_half(rule, outermost),
                (_, Some(rule)) => self.light_refusal(rule),
                _ => None,
            },
        }
    }

    /// Whether a way in is for callers of whom a claim says one certain thing, and not what most of them say.
    fn wants_a_certain_claim(&self, way: &str) -> bool {
        match shape(way) {
            Shape::Within(inner) => self.wants_a_certain_claim(inner),
            Shape::All(parts) => parts.into_iter().any(|part| self.wants_a_certain_claim(part)),
            Shape::Any(ways) => ways.into_iter().all(|way| self.wants_a_certain_claim(way)),
            Shape::Atom(atom) => {
                let usual = |key: &str, value: &str| key == self.line.claim && self.line.except.iter().any(|usual| usual == value);
                within_test(atom, " IS TRUE")
                    .map_or_else(|| self.claims.test(atom).is_some_and(|(key, value)| !usual(key, value)), |rule| self.wants_a_certain_claim(rule))
            }
        }
    }

    /// The same of a rule that must not be true: what shows by the light parts alone that it isn't.
    fn light_refusal(&self, rule: &str) -> Option<String> {
        if self.is_light(rule) {
            return Some(format!("(({}) IS NOT TRUE)", self.expression(rule)));
        }
        match shape(rule) {
            Shape::Within(inner) => self.light_refusal(inner),
            Shape::Any(ways) => joined(&ways.into_iter().map(|way| self.light_refusal(way)).collect::<Option<Vec<_>>>()?, " AND "),
            Shape::All(parts) => joined(&parts.into_iter().filter_map(|part| self.light_refusal(part)).collect::<Vec<_>>(), " OR "),
            Shape::Atom(atom) => match (within_test(atom, " IS TRUE"), within_test(atom, " IS NOT TRUE")) {
                (Some(rule), _) => self.light_refusal(rule),
                (_, Some(rule)) => self.light_half(rule, false),
                _ => None,
            },
        }
    }

    fn atom(&mut self, atom: &str, then: &str) -> String {
        if let Some(rule) = atom.strip_suffix(" IS TRUE").filter(|rule| wraps_whole(rule)) {
            return self.when(rule, then);
        }
        if let Some(rule) = atom.strip_suffix(" IS NOT TRUE").filter(|rule| wraps_whole(rule) && !self.is_one_question(rule)) {
            let block = self.block();
            let is_true = self.when(rule, &format!("EXIT {block};"));
            return format!("<<{block}>> BEGIN\n{is_true}{then}\nEND {block};\n");
        }
        if let Some(asked) = self.asked_of_the_named(atom, then) {
            return asked;
        }
        match self.answer(atom) {
            Some(answer) => format!("{NEEDS_THE_ANSWERS}IF {answer} THEN {then} END IF;\n"),
            None => format!("IF ({}) THEN {then} END IF;\n", self.test(atom)),
        }
    }

    /// The ways in: the plain ones, those only one value of the claim opens behind a test of it, and then what costs more.
    fn any(&mut self, ways: Vec<&str>, then: &str) -> String {
        let calls = ways.iter().filter_map(|way| at_a_claim(way)).map(|at| (at.named.to_owned(), self.read(at.call))).collect();
        self.beside.push(calls);
        let asked = self.each_by_its_value(ways, then);
        self.beside.pop();
        asked
    }

    fn each_by_its_value(&mut self, ways: Vec<&str>, then: &str) -> String {
        let (mut by_value, mut near): (BTreeMap<Values, Vec<&str>>, Vec<&str>) = (BTreeMap::new(), Vec::new());
        for way in &ways {
            match self.opened_by(way) {
                Some(values) => by_value.entry(values).or_default().push(way),
                None => near.push(way),
            }
        }
        if by_value.values().map(Vec::len).sum::<usize>() < 2 {
            return self.each(ways, then);
        }
        let (light, dear): (Vec<&str>, Vec<&str>) = near.into_iter().partition(|way| self.is_light(way));
        let mut out = self.each(light, then);
        writeln!(out, "IF ({}) IS NOT TRUE THEN", is_one_of(&self.line.except)).expect("a string takes it");
        for (values, ways) in by_value {
            let before = self.among.clone();
            self.among = Some(before.as_ref().map_or_else(|| values.clone(), |held| held.intersection(&values).cloned().collect()));
            let mut own = self.each(ways, then);
            self.among = before;
            if own.contains(TOLD) {
                own = format!("{NEEDS_THE_ANSWERS}{}", own.replace(NEEDS_THE_ANSWERS, ""));
            }
            write!(out, "IF {} THEN\n{own}END IF;\n", is_one_of(&values)).expect("a string takes it");
        }
        out.push_str("END IF;\n");
        out.push_str(&self.each(dear, then));
        out
    }

    fn each(&mut self, mut ways: Vec<&str>, then: &str) -> String {
        ways.sort_by_cached_key(|way| self.cost(way));
        ways.into_iter().map(|way| self.when(way, then)).collect()
    }

    /// The conditions of a way in, left at the first that isn't true.
    fn all(&mut self, rule: &str, parts: &[&str], then: &str) -> String {
        let before = self.among.clone();
        if let Some(values) = self.opened_by(rule) {
            self.among = Some(before.as_ref().map_or_else(|| values.clone(), |held| held.intersection(&values).cloned().collect()));
        }
        let block = self.block();
        let mut out = format!("<<{block}>> BEGIN\n");
        let mut parts = parts.to_vec();
        parts.sort_by_cached_key(|part| self.cost(part));
        let (light, dear): (Vec<&str>, Vec<&str>) = parts.into_iter().partition(|part| self.is_one_question(part));
        if !light.is_empty() {
            let light: Vec<String> = light.into_iter().map(|part| self.expression(part)).collect();
            let light = light.join(" AND ");
            self.said.borrow_mut().push(light.clone());
            writeln!(out, "IF ({light}) IS NOT TRUE THEN EXIT {block}; END IF;").expect("a string takes it");
        }
        for part in dear {
            let passed = self.block();
            let asked = self.when(part, &format!("EXIT {passed};"));
            write!(out, "<<{passed}>> BEGIN\n{asked}EXIT {block};\nEND {passed};\n").expect("a string takes it");
        }
        self.among = before;
        write!(out, "{then}\nEND {block};\n").expect("a string takes it");
        out
    }

    fn block(&mut self) -> String {
        self.blocks += 1;
        format!("demesne_{}", self.blocks)
    }

    fn opened_by(&self, way: &str) -> Option<Values> {
        let needs = self.stops.needed_by_each(self.claims, way, &mut self.needs.borrow_mut());
        needs.get(&self.line.claim).filter(|values| values.iter().all(|v| !self.line.except.contains(v))).cloned()
    }

    /// Whether a part is best asked as it stands: it is light, and has no ways in that go apart by the claim's value.
    fn is_one_question(&self, text: &str) -> bool {
        self.is_light(text) && !self.goes_apart(text)
    }

    fn goes_apart(&self, text: &str) -> bool {
        let within = [" IS TRUE", " IS NOT TRUE"].iter().find_map(|test| text.strip_suffix(test)).filter(|rule| wraps_whole(rule));
        match within.map_or_else(|| shape(text), Shape::Within) {
            Shape::Within(inner) => self.goes_apart(inner),
            Shape::All(parts) => parts.into_iter().any(|part| self.goes_apart(part)),
            Shape::Any(ways) => ways.iter().filter(|way| self.opened_by(way).is_some()).count() > 1 || ways.into_iter().any(|way| self.goes_apart(way)),
            Shape::Atom(_) => false,
        }
    }

    fn is_light(&self, text: &str) -> bool {
        self.cost(text) == 0
    }

    /// Nothing asked but of the row and the claims, then an answer of the statement's, then a call, then a query.
    fn cost(&self, text: &str) -> u8 {
        let key = (self.among.is_some(), place(text));
        if let Some(known) = self.costs.borrow().get(&key) {
            return *known;
        }
        let cost = self.cost_of(text);
        self.costs.borrow_mut().insert(key, cost);
        cost
    }

    fn cost_of(&self, text: &str) -> u8 {
        let within = [" IS TRUE", " IS NOT TRUE"].iter().find_map(|test| text.strip_suffix(test)).filter(|rule| wraps_whole(rule));
        match within.map_or_else(|| shape(text), Shape::Within) {
            Shape::Within(inner) => self.cost(inner),
            Shape::Any(parts) | Shape::All(parts) => parts.into_iter().map(|part| self.cost(part)).max().unwrap_or_default(),
            Shape::Atom(atom) => self.cost_of_an_atom(atom),
        }
    }

    fn cost_of_an_atom(&self, text: &str) -> u8 {
        let read = self.read(text);
        let schema = format!("{}.", self.sql.s.definer_schema());
        match (read.contains("SELECT "), read.contains(&schema)) {
            (false, false) => 0,
            _ if self.question(text).is_some() => 1,
            (false, true) => 2,
            (true, _) => 3,
        }
    }

    /// `text` with the claims and what the policy hands in read from the arguments, and a call the policy would ask once a
    /// statement made where it stands.
    fn read(&self, text: &str) -> String {
        // What is handed over first, as it reads claims itself.
        let of_the_statement = |text: String, (i, given): (usize, &Given)| text.replace(&given.text, &format!("{GIVEN}{}", i + 1));
        let text = self.given.iter().enumerate().fold(text.to_owned(), of_the_statement);
        let text = self.claims.read_as(&ClaimText::of_a_variable("->>", CLAIMS), &text);
        let mut text = self.objects.read_as(&ClaimText::of_a_variable("->", CLAIMS), &text);
        text = text.replace(&format!("{CALL}.claims -> "), &format!("{CLAIMS} -> "));
        calls_where_they_stand(&text, self.sql.s.definer_schema())
    }

    /// As [`Self::expression`], for the body: what it says is read by Postgres before the function is made.
    fn test(&self, atom: &str) -> String {
        let test = self.expression(atom);
        self.said.borrow_mut().push(test.clone());
        test
    }

    /// A condition as an expression over the arguments. One that holds a query reads the row's columns as the policy does, by
    /// their names beside the query's own.
    fn expression(&self, atom: &str) -> String {
        let read = self.read(atom);
        if read.contains("SELECT ") {
            let columns = self.columns_of(&read).into_iter().map(|c| format!("{} AS {c}", self.field(&c))).collect::<Vec<_>>();
            return format!("SELECT ({read}) FROM (SELECT {}) AS {}", columns.join(", "), self.table);
        }
        let columns = self.columns_of(&read);
        with_each_bare(&without_its_table(&read, self.table), |name, after| {
            let tested = [IS_NULL, IS_NOT_NULL].into_iter().find(|test| after.starts_with(test));
            columns.contains(name).then(|| self.field(&format!("{name}{}", tested.unwrap_or_default())))
        })
    }

    fn columns_of(&self, read: &str) -> BTreeSet<String> {
        columns_named(read, self.table).into_iter().filter(|column| self.named.iter().all(|(name, _)| name != column)).collect()
    }

    /// Where the function reads a column, or what stands for one that is only tested for a NULL there: its place in the row, which
    /// is the next one free where nothing has read it before.
    fn field(&self, read: &str) -> String {
        let mut columns = self.columns.borrow_mut();
        let at = columns.iter().position(|c| c == read).unwrap_or_else(|| {
            columns.push(read.to_owned());
            columns.len() - 1
        });
        format!("{ROW}.f{}", at + 1)
    }

    /// The row as the policy writes it, by the same places. A test for a NULL is made there and handed over as a NULL or not, so
    /// that a value too large to be kept in the row is not fetched for it.
    fn row(&self) -> String {
        format!("ROW({})", self.handed().join(", "))
    }

    fn handed(&self) -> Vec<String> {
        let columns = self.columns.borrow();
        let handed = columns.iter().map(|read| match (read.strip_suffix(IS_NOT_NULL), read.strip_suffix(IS_NULL)) {
            (Some(column), _) => format!("NULLIF({}.{column}{IS_NOT_NULL}, false)", self.table),
            (_, Some(column)) => format!("NULLIF({}.{column}{IS_NULL}, true)", self.table),
            (None, None) => format!("{}.{read}", self.table),
        });
        handed.collect()
    }

    /// A statement that says each condition of the body over the same names, for Postgres to read and not to run: PL/pgSQL would read
    /// one only when a caller comes to it.
    fn read_first(&self) -> String {
        let said: BTreeSet<String> = self.said.borrow().iter().map(|test| format!("(({test}) IS TRUE)")).collect();
        let given = self.given.iter().enumerate().map(|(i, given)| format!(", NULL::{} AS {GIVEN}{}", given.sql_type, i + 1));
        let named = self.named.iter().map(|(name, sql_type)| format!(", NULL::{sql_type} AS {name}"));
        let once = (!self.once.is_empty()).then(|| format!(", NULL::text[] AS {ONCE}"));
        let given = given.chain(named).chain(once).collect::<String>();
        let places = self.handed().iter().enumerate().map(|(i, handed)| format!("{handed} AS f{}", i + 1)).collect::<Vec<_>>().join(", ");
        format!(
            "SELECT 1 FROM (SELECT NULL::jsonb AS {CLAIMS}, NULL::text[] AS {TOLD}, NULL::text AS {OPENED}{given}) AS demesne_arguments, (SELECT {places} FROM (SELECT (NULL::{}.{table}).*) AS {table}) AS {ROW} WHERE {}",
            self.sql.s.table_schema(),
            said.into_iter().collect::<Vec<_>>().join(" OR "),
            table = self.table
        )
    }

    fn answers_read_first(&self) -> String {
        let asked = self.asked.iter().map(|asked| match &asked.question {
            Question::Call(call) => format!("(({call}) IS TRUE)"),
            Question::Values(values) => format!("(({values})::text[] IS NOT NULL)"),
        });
        format!("SELECT 1 FROM (SELECT NULL::jsonb AS {CLAIMS}) AS demesne_arguments WHERE {}", asked.collect::<Vec<_>>().join(" OR "))
    }

    fn question(&self, atom: &str) -> Option<(Option<String>, Question)> {
        if !self.named.is_empty() {
            return None;
        }
        if let Some((column, set)) = atom.split_once(" IN ").filter(|_| self.stops.asks_the_request_alone(self.sql, atom)) {
            let set = set.strip_prefix("(SELECT ").and_then(|set| set.strip_suffix(')'))?;
            return Some((Some(column.to_owned()), Question::Values(format!("ARRAY(SELECT {})", self.read(set)))));
        }
        let schema = self.sql.s.definer_schema();
        let once = if atom.starts_with(schema) { format!("(SELECT {atom})") } else { atom.to_owned() };
        if self.stops.asks_the_request_alone(self.sql, &once) {
            return Some((None, Question::Call(self.read(&once))));
        }
        let (column, list) = atom.split_once(" = ANY(").and_then(|(column, list)| Some((column, list.strip_suffix(')')?)))?;
        let whole = self.read(list);
        let named = whole.strip_prefix(&format!("ARRAY(SELECT e FROM jsonb_array_elements_text(({CLAIMS} ->> '"))?;
        let (_, rest) = named.split_once('\'')?;
        (self.among.is_some() && rest == ")::jsonb) e)").then(|| (Some(column.to_owned()), Question::Values(whole)))
    }

    /// The look-up of a question in the statement's list of answers, which holds only what said yes.
    fn answer(&mut self, atom: &str) -> Option<String> {
        let (column, question) = self.question(atom)?;
        let at = if let Some(at) = self.asked.iter().position(|a| a.question == question) {
            let held = &mut self.asked[at].among;
            *held = held.take().zip(self.among.as_ref()).map(|(held, more)| held.union(more).cloned().collect());
            at
        } else {
            self.asked.push(Asked { question, among: self.among.clone() });
            self.asked.len() - 1
        };
        let look_up = match column {
            None => format!("'{at}' = ANY ({TOLD})"),
            Some(column) => {
                let column = column.strip_prefix(&format!("{}.", self.table)).unwrap_or(&column).to_owned();
                format!("('{at}:' || {}) = ANY ({TOLD})", self.field(&column))
            }
        };
        self.said.borrow_mut().push(look_up.clone());
        Some(look_up)
    }

    /// A question of the row the claims name, answered once for the statement, and of any other row where it stands.
    fn asked_of_the_named(&mut self, atom: &str, then: &str) -> Option<String> {
        let at = at_a_claim(atom).filter(|_| self.named.is_empty())?;
        let call = self.read(at.call);
        let mut beside: BTreeSet<String> = self.beside.iter().flatten().filter(|(named, _)| named == at.named).map(|(_, call)| call.clone()).collect();
        beside.remove(&call);
        let place = if let Some(place) = self.once.iter().position(|asked| asked.call == call) {
            let held = &mut self.once[place];
            held.among = held.among.take().zip(self.among.as_ref()).map(|(held, more)| held.union(more).cloned().collect());
            held.beside.retain(|call| beside.contains(call));
            place
        } else {
            self.once.push(AskedOfTheNamed { call, among: self.among.clone(), beside });
            self.once.len() - 1
        };
        let named = self.test(at.named);
        let asked = self.expression(&format!("CASE WHEN {} THEN NULL{}", at.named, at.after));
        // The answers name the row they are of. One that isn't among them, or was neither yes nor no, is asked where the row stands.
        let row = self.expression(at.column);
        let answered = format!(" AND '{place}+' || {row} = ANY ({ONCE}) THEN true WHEN '{place}-' || {row} = ANY ({ONCE}) THEN false");
        let asked = asked.replacen(" THEN NULL", &answered, 1);
        self.said.borrow_mut().push(asked.clone());
        Some(format!("IF {ONCE} IS NULL AND ({named}) THEN RETURN NULL; END IF;\nIF ({asked}) THEN {then} END IF;\n"))
    }

    fn answers_of_the_named(&self) -> String {
        let mut body = format!("DECLARE\n  {ONCE} text[] := '{{}}';\n  {OPENED} text := {CLAIMS} ->> {};\nBEGIN\n", quote_literal(&self.line.claim));
        for (at, asked) in self.once.iter().enumerate() {
            let id = asked.call.split_once('(').and_then(|(_, id)| id.strip_suffix(')')).unwrap_or("NULL");
            let vain = self.once[..at].iter().enumerate().filter(|(_, other)| asked.beside.contains(&other.call));
            let needed =
                asked.among.as_ref().map(is_one_of).into_iter().chain(vain.map(|(other, _)| format!("('{other}+' || {id} = ANY ({ONCE})) IS NOT TRUE")));
            let tell = format!("{ONCE} := {ONCE} || (CASE {} WHEN true THEN '{at}+' WHEN false THEN '{at}-' END || {id});\n", asked.call);
            match needed.collect::<Vec<_>>() {
                needed if needed.is_empty() => body.push_str(&tell),
                needed => write!(body, "IF {} THEN\n{tell}END IF;\n", needed.join(" AND ")).expect("a string takes it"),
            }
        }
        write!(body, "RETURN {ONCE};\nEND").expect("a string takes it");
        body
    }

    fn the_named_read_first(&self) -> String {
        let asked = self.once.iter().map(|asked| format!("(({}) IS TRUE)", asked.call)).collect::<Vec<_>>().join(" OR ");
        format!("SELECT 1 FROM (SELECT NULL::jsonb AS {CLAIMS}) AS demesne_arguments WHERE {asked}")
    }

    fn answers(&self) -> String {
        let mut body = format!("DECLARE\n  {TOLD} text[] := '{{}}';\n  {OPENED} text := {CLAIMS} ->> {};\nBEGIN\n", quote_literal(&self.line.claim));
        for (at, asked) in self.asked.iter().enumerate() {
            let tell = match &asked.question {
                Question::Call(call) => format!("IF {call} THEN {TOLD} := {TOLD} || '{at}'::text; END IF;\n"),
                Question::Values(values) => format!(
                    "{TOLD} := {TOLD} || ARRAY(SELECT '{at}:' || demesne_value FROM unnest({values}) AS demesne_value WHERE demesne_value IS NOT NULL);\n"
                ),
            };
            match &asked.among {
                Some(values) => write!(body, "IF {} THEN\n{tell}END IF;\n", is_one_of(values)),
                None => write!(body, "{tell}"),
            }
            .expect("a string takes it");
        }
        write!(body, "RETURN {TOLD};\nEND").expect("a string takes it");
        body
    }
}

fn at_a_claim(way: &str) -> Option<AtAClaim<'_>> {
    const ASKED_ONCE: &str = " THEN (SELECT ";
    let way = if wraps_whole(way) { &way[1..way.len() - 1] } else { way };
    let tested = way.strip_prefix("CASE WHEN ")?;
    let (named, _) = tested.split_once(ASKED_ONCE)?;
    let (column, claim) = named.split_once(" = ")?;
    let query = &tested[named.len() + " THEN ".len()..];
    let end = group_end(query.as_bytes(), 0);
    let (call, after) = (query[..end].strip_prefix("(SELECT ")?.strip_suffix(')')?, &query[end..]);
    let of_the_claim = call.strip_suffix(')').and_then(|call| call.split_once('(')).is_some_and(|(_, argument)| argument == claim);
    let a_column = column.chars().all(|c| c.is_alphanumeric() || c == '_' || c == '.');
    (of_the_claim && a_column && after.ends_with(" END")).then_some(AtAClaim { named, column, call, after })
}

fn is_one_of<'v>(values: impl IntoIterator<Item = &'v String>) -> String {
    let values: Vec<String> = values.into_iter().map(|v| quote_literal(v)).collect();
    format!("{OPENED} = ANY (ARRAY[{}])", values.join(", "))
}

/// `(SELECT schema.f(...))` as `schema.f(...)`, but for a set that an ` IN ` reads.
fn calls_where_they_stand(text: &str, schema: &str) -> String {
    let open = format!("(SELECT {schema}.");
    let (mut out, mut rest) = (String::new(), text);
    while let Some(at) = find_unquoted(rest, &open) {
        let (before, from) = rest.split_at(at);
        out.push_str(before);
        let end = group_end(from.as_bytes(), 0);
        let call = Some(&from["(SELECT ".len()..end - 1]).filter(|call| {
            let args = call.find('(').map_or("", |open| &call[open..]);
            wraps_whole(args) && !before.ends_with(" IN ")
        });
        if let Some(call) = call {
            out.push_str(&calls_where_they_stand(call, schema));
            rest = &from[end..];
        } else {
            out.push_str(&open);
            rest = &from[open.len()..];
        }
    }
    out.push_str(rest);
    out
}

fn without_its_table(text: &str, table: &str) -> String {
    let named = format!("{table}.");
    let mut out = String::new();
    let mut rest = text;
    while let Some(at) = find_unquoted(rest, &named) {
        let (before, from) = rest.split_at(at);
        out.push_str(before);
        let joined = before.chars().next_back().or_else(|| out.chars().next_back()).is_some_and(|c| c.is_alphanumeric() || matches!(c, '_' | '.'));
        if joined {
            out.push_str(&named);
        }
        rest = &from[named.len()..];
    }
    out.push_str(rest);
    out
}

/// The row's columns that `text` reads: each it names with the table, and each bare name that is no word of SQL, no table a query
/// reads and no name a query gives.
fn columns_named(text: &str, table: &str) -> BTreeSet<String> {
    let of_the_table = format!("{table}.");
    let (mut columns, mut from) = (BTreeSet::new(), 0);
    while let Some(at) = find_unquoted(&text[from..], &of_the_table) {
        let (before, after) = (&text[..from + at], &text[from + at + of_the_table.len()..]);
        if !before.ends_with(|c: char| c.is_alphanumeric() || matches!(c, '_' | '.')) {
            columns.insert(after.chars().take_while(|c| c.is_alphanumeric() || *c == '_').collect::<String>());
        }
        from = text.len() - after.len();
    }
    let (mut bare, mut given) = (Vec::new(), BTreeSet::from([table]));
    for name in bare_names(text).into_iter().filter(|name| !is_a_word_of_sql(name) && !name.starts_with("demesne_")) {
        let before = text[..name.as_ptr() as usize - text.as_ptr() as usize].trim_end();
        let word = before.rsplit(|c: char| !c.is_alphanumeric() && c != '_').next().unwrap_or_default();
        let read_from = matches!(word, "FROM" | "JOIN") && !before.ends_with("DISTINCT FROM");
        if read_from || before.ends_with(')') || (!word.is_empty() && !is_a_word_of_sql(word)) {
            given.insert(name);
        } else {
            bare.push(name);
        }
    }
    columns.extend(bare.into_iter().filter(|name| !given.contains(name)).map(str::to_owned));
    columns
}

fn is_a_word_of_sql(name: &str) -> bool {
    const WORDS: [&str; 64] = [
        "all",
        "and",
        "any",
        "array",
        "as",
        "asc",
        "at",
        "between",
        "by",
        "case",
        "collate",
        "cross",
        "current_date",
        "current_timestamp",
        "desc",
        "distinct",
        "else",
        "end",
        "exists",
        "false",
        "first",
        "for",
        "from",
        "full",
        "group",
        "having",
        "ilike",
        "in",
        "inner",
        "interval",
        "is",
        "join",
        "last",
        "lateral",
        "left",
        "like",
        "limit",
        "not",
        "null",
        "nulls",
        "offset",
        "on",
        "or",
        "order",
        "ordinality",
        "over",
        "partition",
        "right",
        "select",
        "similar",
        "some",
        "symmetric",
        "then",
        "time",
        "to",
        "true",
        "union",
        "unknown",
        "using",
        "values",
        "when",
        "where",
        "with",
        "zone",
    ];
    WORDS.contains(&name.to_ascii_lowercase().as_str())
}

/// What a policy hands the function of its rule after the claims.
struct Handed<'h> {
    given: &'h [String],
    once: bool,
    told: bool,
    row: &'h str,
}

/// The large rules that stay in their policies, by why, each with the times it reads a claim.
type Left = BTreeMap<Why, Vec<(String, usize)>>;

struct Keeper<'k> {
    sql: &'k Sql<'k>,
    stops: &'k Stops<'k>,
    claims: ClaimText,
    line: &'k Outline,
    fns: Vec<GenFn>,
    left: Left,
}

/// Why a large rule stays in its policy, as [`Sql::unnamed_outlines`] tells it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Why {
    SystemColumn,
    Quoted,
    Kept,
    Together,
    External,
    Name,
}

impl Why {
    pub(crate) fn told(self) -> String {
        match self {
            Why::SystemColumn => "it reads a system column, which a row handed to a function doesn't have".to_owned(),
            Why::Quoted => "it names something in double quotes, which the compiler can't tell from the row's columns".to_owned(),
            Why::Kept => "it asks whether a value is `@kept`, which only a VOLATILE function can answer".to_owned(),
            Why::Together => {
                "it asks a borrow `asked together in setting`, which Postgres asks once a statement in a policy and once a row in a function".to_owned()
            }
            Why::External => "it calls an external predicate that isn't declared `stable`".to_owned(),
            Why::Name => format!("its function's name would be longer than the {NAME_BYTES} bytes Postgres keeps"),
        }
    }
}

/// As [`crate::stops::shape`], and also of a rule with a bare `CASE` among its parts, which is one part from there to its `END`.
fn shape(s: &str) -> Shape<'_> {
    if split_top(s, "CASE ").len() == 1 {
        return crate::stops::shape(s);
    }
    let parts = [" OR ", " AND "].map(|word| split_around_cases(s, word));
    match parts {
        [Some(ways), _] if ways.len() > 1 => Shape::Any(ways),
        [Some(_), Some(parts)] if parts.len() > 1 => Shape::All(parts),
        _ => Shape::Atom(s),
    }
}

/// The parts of `s` between one word and the next that stands in no `CASE`, or none where a `CASE` and its `END` don't pair up.
fn split_around_cases<'t>(s: &'t str, word: &str) -> Option<Vec<&'t str>> {
    let (mut parts, mut open, mut start, mut at) = (Vec::new(), 0, 0, 0);
    for part in split_top(s, word) {
        let end = at + part.len();
        let opens = split_top(part, "CASE ").len() - 1;
        let ends = split_top(&format!("{part} "), " END ").len() - 1;
        open = (open + opens).checked_sub(ends)?;
        if open == 0 {
            parts.push(&s[start..end]);
            start = end + word.len();
        }
        at = end + word.len();
    }
    (open == 0).then_some(parts)
}

fn within_test<'t>(atom: &'t str, test: &str) -> Option<&'t str> {
    atom.strip_suffix(test).filter(|rule| wraps_whole(rule))
}

fn joined(parts: &[String], by: &str) -> Option<String> {
    (!parts.is_empty()).then(|| format!("({})", parts.join(by)))
}

/// Whether an exclusion binds somebody few calls name, beside whoever makes the call.
fn of_a_passing_person(sql: &Sql<'_>, exclusion: &Exclusion) -> bool {
    sql.s.subject_by_name(&exclusion.person).is_some_and(|person| person.transient)
}

/// `rule` with the question whether anything is kept from such a person asked only where the claims name one. It says no
/// itself where they don't, so no answer changes.
fn asked_where_somebody_is_named(sql: &Sql<'_>, rule: &str, claims: &ClaimText) -> String {
    sql.s.exclusions.iter().filter(|x| of_a_passing_person(sql, x)).fold(rule.to_owned(), |rule, x| {
        let asked = format!("(SELECT {}.{}_any())", sql.s.definer_schema(), x.name);
        let named = sql.s.subject_by_name(&x.person).map_or("", Subject::identifies);
        rule.replace(&asked, &format!("({}{IS_NOT_NULL} AND {asked})", claims.of_key(named)))
    })
}

/// The question whether anything is kept from such a person, as a policy hands its answer over.
fn asked_of_somebody_named(sql: &Sql<'_>, x: &Exclusion, claims: &ClaimText) -> String {
    let named = claims.of_key(sql.s.subject_by_name(&x.person).map_or("", Subject::identifies));
    format!("(SELECT CASE WHEN {named}{IS_NOT_NULL} THEN {}.{}_any() ELSE false END)", sql.s.definer_schema(), x.name)
}

/// What the rule asks of the statement and not of the row: its token, a declared setting, and whether anything is kept from
/// anybody.
fn given(sql: &Sql<'_>, rule: &str, claims: &ClaimText) -> Vec<Given> {
    const SETTING: (&str, &str) = ("(SELECT NULLIF(current_setting('", "', true), '')::jsonb)");
    let mut given: Vec<Given> = Vec::new();
    let mut add = |text: String, sql_type| {
        if rule.contains(&text) && !given.iter().any(|g| g.text == text) {
            given.push(Given { text, sql_type });
        }
    };
    add(STATEMENT.to_owned(), "text");
    for named in rule.split(SETTING.0).skip(1).filter_map(|after| after.split_once(SETTING.1)).map(|(name, _)| name).filter(|name| !name.contains('\'')) {
        add(format!("{}{named}{}", SETTING.0, SETTING.1), "jsonb");
    }
    for exclusion in &sql.s.exclusions {
        add(format!("(SELECT {}.{}_any())", sql.s.definer_schema(), exclusion.name), "boolean");
        add(asked_of_somebody_named(sql, exclusion, claims), "boolean");
    }
    given
}

impl Keeper<'_> {
    fn policy(&mut self, p: &mut Policy) {
        let same = p.using == p.check;
        let using = self.rule(&p.using, p, "kept");
        p.check = if same { using.clone() } else { self.rule(&p.check, p, "check_kept") };
        p.using = using;
    }

    fn rule(&mut self, rule: &str, p: &Policy, ending: &str) -> String {
        let reads = self.claims.reads(rule);
        if reads < WORTH_A_FUNCTION {
            return rule.to_owned();
        }
        let name = format!("{}_{ending}", p.name);
        let too_long = (name.len() + "_told".len() > NAME_BYTES).then_some(Why::Name);
        if let Some(why) = self.bound_to_the_policy(rule).or(too_long) {
            self.left.entry(why).or_default().push((p.name.clone(), reads));
            return rule.to_owned();
        }
        let of_a_passing_person = self.sql.s.exclusions.iter().filter(|x| of_a_passing_person(self.sql, x));
        let rule = &of_a_passing_person.fold(rule.to_owned(), |rule, x| {
            let asked = format!("(SELECT {}.{}_any())", self.sql.s.definer_schema(), x.name);
            rule.replace(&asked, &asked_of_somebody_named(self.sql, x, &self.claims))
        });
        let mut body = Body {
            sql: self.sql,
            stops: self.stops,
            claims: &self.claims,
            objects: ClaimText::of_objects(self.sql),
            costs: RefCell::default(),
            needs: RefCell::default(),
            line: self.line,
            table: &p.table,
            columns: RefCell::default(),
            said: RefCell::default(),
            given: given(self.sql, rule, &self.claims),
            named: Vec::new(),
            asked: Vec::new(),
            once: Vec::new(),
            beside: Vec::new(),
            among: None,
            blocks: 0,
        };

        let steps = body.asked(rule);
        let row = body.row();
        let (given, answers) = (body.given.iter().map(|g| (g.text.clone(), g.sql_type)).collect::<Vec<_>>(), body.answers());
        let (read_first, answers_read_first) = (body.read_first(), body.answers_read_first());
        let (told, once) = (!body.asked.is_empty(), !body.once.is_empty());
        let of_the_named = once.then(|| (body.answers_of_the_named(), body.the_named_read_first()));
        let mut params = vec![Param::typed(CLAIMS, "jsonb")];
        params.extend(given.iter().enumerate().map(|(i, (_, sql_type))| Param::typed(format!("{GIVEN}{}", i + 1), *sql_type)));
        params.extend(once.then(|| Param::typed(ONCE, "text[]")));
        params.extend(told.then(|| Param::typed(TOLD, "text[]")));
        params.push(Param::typed(ROW, "record"));
        let opened = format!("DECLARE\n  {OPENED} text := {CLAIMS} ->> {};\n", quote_literal(&self.line.claim));
        self.add(&name, params, format!("#variable_conflict error\n{opened}BEGIN\n{steps}RETURN false;\nEND"), ("boolean", read_first));
        if let Some((answers, read_first)) = of_the_named {
            let claims = vec![Param::typed(CLAIMS, "jsonb")];
            self.add(&format!("{name}_once"), claims, format!("#variable_conflict error\n{answers}"), ("text[]", read_first));
        }
        if told {
            self.add(
                &format!("{name}_told"),
                vec![Param::typed(CLAIMS, "jsonb")],
                format!("#variable_conflict error\n{answers}"),
                ("text[]", answers_read_first),
            );
        }
        let given: Vec<String> = given.into_iter().map(|(text, _)| text).collect();
        self.called(&name, &Handed { given: &given, once, told, row: &row }, rule)
    }

    fn add(&mut self, name: &str, params: Vec<Param>, body: String, (returns, read_first): (&str, String)) {
        self.fns.push(GenFn {
            name: name.to_owned(),
            params,
            body,
            raw_body: true,
            returns: returns.to_owned(),
            language: Language::Plpgsql,
            security: Security::Invoker,
            execute: Execute::Policies,
            read_first: Some(read_first),
            ..GenFn::default()
        });
    }

    /// The policy's rule: what an index of the table can serve, and the function, asked first without the answers of the
    /// statement and then with them where it says by a NULL that it needs them: those of the row the claims name, then the rest.
    fn called(&self, name: &str, handed: &Handed<'_>, rule: &str) -> String {
        let (schema, setting) = (self.sql.s.definer_schema(), quote_literal(self.sql.claims_setting().0));
        let claims = format!("current_setting({setting}, true)::jsonb");
        let first = std::iter::once(format!("(SELECT {claims})")).chain(handed.given.iter().cloned()).collect::<Vec<_>>().join(", ");
        let answers = |wanted: bool, ending: &str| if wanted { format!(", (SELECT {schema}.{name}_{ending}({claims}))") } else { ", NULL::text[]".to_owned() };
        let call = |once: bool, told: bool| {
            let (once, told) = (handed.once.then(|| answers(once, "once")), handed.told.then(|| answers(told, "told")));
            format!("{schema}.{name}({first}{}{}, {})", once.unwrap_or_default(), told.unwrap_or_default(), handed.row)
        };
        let mut stages = vec![call(false, false)];
        stages.extend(handed.once.then(|| call(true, false)));
        stages.extend(handed.told.then(|| call(handed.once, true)));
        let asked = if stages.len() == 1 { stages.remove(0) } else { format!("coalesce({})", stages.join(", ")) };
        self.held(rule).into_iter().map(|(column, claim)| format!("{column} = {claim}")).chain([asked]).collect::<Vec<_>>().join(" AND ")
    }

    /// The columns every way in holds equal to a claim.
    fn held(&self, rule: &str) -> Columns {
        match shape(rule) {
            Shape::Within(inner) => self.held(inner),
            Shape::All(parts) => parts.into_iter().flat_map(|part| self.held(part)).collect(),
            Shape::Any(ways) => ways
                .into_iter()
                .map(|way| self.held(way))
                .reduce(|mut held, more| {
                    held.retain(|column, claim| more.get(column) == Some(claim));
                    held
                })
                .unwrap_or_default(),
            Shape::Atom(atom) => {
                let mut held = Columns::new();
                self.stops.columns_of(self.sql, &[atom], &mut held);
                held
            }
        }
    }

    /// What the rule reads that a function can't be handed: a system column of the row, or the answer of a function that may
    /// be volatile, as the adopter's may and a `@kept` term's is.
    fn bound_to_the_policy(&self, rule: &str) -> Option<Why> {
        let named = |word: &str| rule.split(|c: char| !c.is_alphanumeric() && c != '_').any(|w| w == word);
        let called = |name: &str| rule.contains(&format!("{}.{name}(", self.sql.s.definer_schema()));
        let kept = self.sql.s.objects.iter().flat_map(|o| crate::rls::kept_terms(o).into_iter().map(move |t| crate::rls::kept_fn(o, t)));
        let borrows = self.sql.s.objects.iter().flat_map(|o| &o.relations).filter_map(|r| if let Repr::Object(vo) = &r.repr { Some(vo) } else { None });
        let together = borrows.filter_map(ViaObject::named_function_name);
        if SYSTEM_COLUMNS.iter().any(|c| named(c)) {
            Some(Why::SystemColumn)
        } else if rule.split('\'').step_by(2).any(|text| text.contains('"')) {
            Some(Why::Quoted)
        } else if kept.into_iter().any(|name| called(&name)) {
            Some(Why::Kept)
        } else if together.into_iter().any(|name| called(&name)) {
            Some(Why::Together)
        } else {
            self.sql.s.externals.iter().any(|e| !e.stable && called(&e.name)).then_some(Why::External)
        }
    }
}

/// A question a function asks of the row it is named, `RETURN EXISTS (SELECT 1 FROM t WHERE t.k = p AND ...) FROM (...) AS demesne_call;`,
/// or the same within `(SELECT ...)`.
struct AskedOfARow<'t> {
    table: &'t str,
    key: &'t str,
    rule: &'t str,
    claims: &'t str,
    after: &'t str,
}

const ASKED: &str = "EXISTS (SELECT 1 FROM ";
const RETURNED: [(&str, &str); 2] = [("RETURN (SELECT ", ");"), ("RETURN ", ";")];

fn asked_of_a_row<'t>(after_asked: &'t str, end: &str) -> Option<AskedOfARow<'t>> {
    let (table, rest) = after_asked.split_once(" WHERE ").filter(|(table, _)| table.chars().all(|c| c.is_alphanumeric() || c == '_'))?;
    let (key, conditions) =
        rest.split_once(" AND ").filter(|(key, _)| key.starts_with(&format!("{table}.")) && key.matches(' ').count() == 2 && key.contains(" = "))?;
    let within = format!("({conditions}");
    let rule = &conditions[..group_end(within.as_bytes(), 0).checked_sub(2)?];
    let from = conditions[rule.len()..].strip_prefix(") FROM (SELECT ")?;
    let (claims, after) = from.split_once(&format!(" AS claims OFFSET 0) AS {CALL}{end}"))?;
    (claims.starts_with("NULLIF(current_setting(") && !claims.contains(';') && !rule.contains('$')).then_some(AskedOfARow { table, key, rule, claims, after })
}

impl Sql<'_> {
    /// Whether [`Sql::rows_asked_in_parts`] takes a question of a row apart. A copy of it for each kind of element the row may
    /// hold gains nothing then, and Postgres would compile every copy at a connection's first call.
    pub(crate) fn is_asked_in_parts(&self, question: &str) -> bool {
        self.s.outline.as_ref().is_some_and(|line| line.whole) && ClaimText::in_a_column(CALL, "claims").reads(question) >= WORTH_A_FUNCTION
    }

    /// Writes a large question a function asks of one row so: the row is read once, and the question's parts are asked in turn, as a
    /// policy's function asks them. A function that sets the claims itself stays as it is, since those are other claims.
    pub(crate) fn rows_asked_in_parts(&self, fns: &mut [GenFn]) {
        let Some(line) = self.s.outline.as_ref().filter(|line| line.whole) else { return };
        let stops = Stops::new(self.s);
        let sql = Sql { definer_body: true, ..*self };
        for f in fns.iter_mut().filter(|f| f.execute != Execute::Policies && f.returns.is_empty() && !f.text().contains("set_config")) {
            let Some(body) = f.plpgsql_body().filter(|body| body.contains(ASKED)) else { continue };
            if let Some((body, read_first)) = sql.asked_in_parts(&stops, line, f, &body) {
                f.body = body;
                f.arms = Vec::new();
                f.raw_body = true;
                f.language = Language::Plpgsql;
                f.read_first = Some(read_first);
            }
        }
    }

    fn asked_in_parts(&self, stops: &Stops<'_>, line: &Outline, f: &GenFn, text: &str) -> Option<(String, String)> {
        let claims = ClaimText::in_a_column(CALL, "claims");
        // Whether anything is kept from anybody is a call, which a row's own question may never come to: it is asked where it stands.
        let given: Vec<Given> = given(self, text, &claims).into_iter().filter(|given| given.sql_type != "boolean").collect();
        let named: Vec<(String, String)> = f.sig().split(", ").filter_map(|p| p.split_once(' ')).map(|(name, ty)| (name.to_owned(), ty.to_owned())).collect();
        let (mut out, mut rest, mut setting, mut read_first) = (String::new(), text, None, Vec::new());
        while let Some((before, after)) = rest.split_once(ASKED) {
            let returned = RETURNED.iter().find_map(|(returns, end)| before.strip_suffix(returns).map(|before| (before, end)));
            let asked = returned.and_then(|(before, end)| asked_of_a_row(after, end).map(|asked| (before, asked)));
            let Some((before, asked)) = asked.filter(|(_, asked)| claims.reads(asked.rule) >= WORTH_A_FUNCTION && !named.is_empty()) else {
                out.push_str(before);
                out.push_str(ASKED);
                rest = after;
                continue;
            };
            let mut body = Body {
                sql: self,
                stops,
                claims: &claims,
                objects: ClaimText::of_objects(self),
                costs: RefCell::default(),
                needs: RefCell::default(),
                line,
                table: asked.table,
                columns: RefCell::default(),
                said: RefCell::default(),
                given: given.clone(),
                named: named.clone(),
                asked: Vec::new(),
                once: Vec::new(),
                beside: Vec::new(),
                among: None,
                blocks: 0,
            };
            let rule = asked_where_somebody_is_named(self, asked.rule, &claims);
            let code = body.asked(&rule);
            if code.contains(CALL) || *setting.get_or_insert(asked.claims) != asked.claims {
                return None;
            }
            let places = body.handed().iter().enumerate().map(|(i, handed)| format!("{handed} AS f{}", i + 1)).collect::<Vec<_>>().join(", ");
            write!(out, "{before}FOR {ROW} IN SELECT {places} FROM {} WHERE {} LOOP\n{code}END LOOP;\nRETURN false;", asked.table, asked.key)
                .expect("a string takes it");
            read_first.push(format!("({})", body.read_first()));
            rest = asked.after;
        }
        out.push_str(rest);
        let given = given.iter().enumerate().map(|(i, given)| {
            let text = given.text.strip_prefix("(SELECT ").and_then(|text| text.strip_suffix(')')).unwrap_or(&given.text);
            format!("  {GIVEN}{} {} := {text};\n", i + 1, given.sql_type)
        });
        let declared = format!(
            "DECLARE\n  {CLAIMS} jsonb := {};\n  {OPENED} text := {CLAIMS} ->> {};\n{}  {ROW} record;\n",
            setting?,
            quote_literal(&line.claim),
            given.collect::<String>()
        );
        let (directive, code) = out.split_once('\n').filter(|(first, _)| first.starts_with("#variable_conflict")).unwrap_or(("#variable_conflict error", &out));
        let code = code.strip_prefix("DECLARE\n").unwrap_or(code);
        Some((format!("{directive}\n{declared}{code}"), read_first.join(" UNION ALL ")))
    }

    /// Moves each large rule into a function of its own. Told beside them are the large rules that stay, by why, each
    /// with the times it reads a claim.
    pub(crate) fn kept_whole(&self, res: &mut RlsResult) -> (Vec<GenFn>, Left) {
        let Some(line) = self.s.outline.as_ref().filter(|line| line.whole) else { return Default::default() };
        let stops = Stops::new(self.s);
        let mut keeper = Keeper { sql: self, stops: &stops, claims: ClaimText::of(self), line, fns: Vec::new(), left: BTreeMap::new() };
        for policy in &mut res.policies {
            keeper.policy(policy);
        }
        (keeper.fns, keeper.left)
    }
}

#[cfg(test)]
mod tests {
    use super::{Shape, columns_named, shape};

    #[test]
    fn a_rule_goes_apart_around_a_case_and_never_within_one() {
        let case = "CASE WHEN a AND b THEN c OR d ELSE false END";
        let within = "CASE WHEN x THEN CASE WHEN a OR b THEN c ELSE d END ELSE e END";
        for (rule, wanted) in [
            (format!("a OR {case} OR b"), Shape::Any(vec!["a", case, "b"])),
            (format!("a AND {case} AND b"), Shape::All(vec!["a", case, "b"])),
            (format!("a OR b AND {case}"), Shape::Any(vec!["a", &format!("b AND {case}")])),
            (format!("{within} OR a"), Shape::Any(vec![within, "a"])),
            (format!("{case} OR {within}"), Shape::Any(vec![case, within])),
            (case.to_owned(), Shape::Atom(case)),
            (within.to_owned(), Shape::Atom(within)),
            (format!("({case} OR a)"), Shape::Within(&format!("{case} OR a"))),
            ("a = 'CASE ' OR b".to_owned(), Shape::Any(vec!["a = 'CASE '", "b"])),
            ("CASE WHEN a THEN b OR c".to_owned(), Shape::Atom("CASE WHEN a THEN b OR c")),
            ("a END OR CASE WHEN b THEN c".to_owned(), Shape::Atom("a END OR CASE WHEN b THEN c")),
        ] {
            assert_eq!(shape(&rule), wanted, "{rule}");
        }
    }

    #[test]
    fn the_columns_a_rule_reads_are_told_from_what_its_queries_name() {
        for (text, read) in [
            ("a = 'b' AND c IS NOT DISTINCT FROM d", vec!["a", "c", "d"]),
            ("a = ANY(ARRAY(SELECT e FROM jsonb_array_elements_text((demesne_claims ->> 'held')::jsonb) e))", vec!["a"]),
            ("EXISTS (SELECT 1 FROM unnest(shelves.tags) AS demesne_element(v) WHERE demesne_element.v = b)", vec!["b", "tags"]),
            ("EXISTS (SELECT 1 FROM other o WHERE o.id = a AND shelves.b = o.b AND other_shelves.z = 1)", vec!["a", "b"]),
            ("CASE WHEN a THEN auth.f(b, c::text) ELSE d END", vec!["a", "b", "c", "d"]),
            ("EXISTS (SELECT 1 FROM jsonb_to_recordset(a) AS demesne_slot(slot text, role text) WHERE demesne_slot.role = b)", vec!["a", "b"]),
        ] {
            assert_eq!(columns_named(text, "shelves").into_iter().collect::<Vec<_>>(), read, "{text}");
        }
    }
}
