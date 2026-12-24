use crate::write_reach::{DNF_LIMIT, Expr, Implications};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TooLarge;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Asked {
    Shown,
    NotShown,
}

type Literal = (bool, String);
type Given = BTreeSet<usize>;

enum Wanted {
    Literal(usize),
    All(Vec<Wanted>),
    Any(Vec<Wanted>),
}

impl Wanted {
    fn read(e: &Expr, neg: bool, literals: &mut BTreeMap<Literal, usize>) -> Self {
        let mut kids = |kids: &[Expr]| kids.iter().map(|k| Self::read(k, neg, literals)).collect();
        match (e, neg) {
            (Expr::Atom(a), false) if a == "true" => Self::All(Vec::new()),
            (Expr::Atom(a), _) => {
                let next = literals.len();
                Self::Literal(*literals.entry((neg, a.clone())).or_insert(next))
            }
            (Expr::Not(k), _) => Self::read(k, !neg, literals),
            (Expr::Or(k), false) | (Expr::And(k), true) => Self::Any(kids(k)),
            (Expr::And(k), false) | (Expr::Or(k), true) => Self::All(kids(k)),
        }
    }

    fn met(&self, given: &Given) -> bool {
        match self {
            Self::Literal(i) => given.contains(i),
            Self::All(kids) => kids.iter().all(|k| k.met(given)),
            Self::Any(kids) => kids.iter().any(|k| k.met(given)),
        }
    }
}

#[derive(Debug, Clone, Default)]
struct Held {
    given: Given,
    choices: Vec<Vec<Held>>,
}

impl Held {
    fn all(kids: impl Iterator<Item = Self>) -> Self {
        kids.fold(Self::default(), |mut out, kid| {
            out.given.extend(kid.given);
            out.choices.extend(kid.choices);
            out
        })
    }

    fn gives_no_more_than(&self, other: &Self) -> bool {
        self.choices.is_empty() && self.given.is_subset(&other.given)
    }

    fn can_hold(&self) -> bool {
        self.choices.iter().all(|c| !c.is_empty())
    }

    fn any(kids: impl Iterator<Item = Self>) -> Self {
        let mut weakest: Vec<Self> = Vec::new();
        for kid in kids.filter(Self::can_hold) {
            if !weakest.iter().any(|w| w.gives_no_more_than(&kid)) {
                weakest.retain(|w| !kid.gives_no_more_than(w));
                weakest.push(kid);
            }
        }
        if weakest.len() == 1 { weakest.remove(0) } else { Self { given: Given::new(), choices: vec![weakest] } }
    }
}

#[derive(Default)]
struct AsWritten(HashMap<(*const Held, *const Wanted), bool>);

impl AsWritten {
    fn meets(&mut self, held: &Held, wanted: &Wanted) -> bool {
        let pair = (std::ptr::from_ref(held), std::ptr::from_ref(wanted));
        if let Some(known) = self.0.get(&pair) {
            return *known;
        }
        let by_part = match wanted {
            Wanted::Literal(i) => held.given.contains(i),
            Wanted::All(kids) => kids.iter().all(|k| self.meets(held, k)),
            Wanted::Any(kids) => kids.iter().any(|k| self.meets(held, k)),
        };
        let meets = by_part || held.choices.iter().any(|ways| ways.iter().all(|way| self.meets(way, wanted)));
        self.0.insert(pair, meets);
        meets
    }
}

pub(crate) struct Shown<'a> {
    imp: &'a Implications<'a>,
    literals: BTreeMap<Literal, usize>,
    wanted: Wanted,
    given: RefCell<BTreeMap<Literal, Given>>,
    apart: RefCell<Vec<String>>,
}

fn tests_for_null(e: &Expr, neg: bool, held: &mut BTreeSet<Literal>) {
    match e {
        Expr::Atom(a) if a.ends_with(" IS NULL") => {
            held.insert((neg, a.clone()));
        }
        Expr::Atom(_) => {}
        Expr::Not(k) => tests_for_null(k, !neg, held),
        Expr::Or(kids) | Expr::And(kids) => kids.iter().for_each(|k| tests_for_null(k, neg, held)),
    }
}

impl<'a> Shown<'a> {
    pub(crate) fn by(imp: &'a Implications<'a>, rule: &Expr) -> Self {
        let mut literals = BTreeMap::new();
        let wanted = Wanted::read(rule, false, &mut literals);
        Self { imp, literals, wanted, given: RefCell::default(), apart: RefCell::default() }
    }

    pub(crate) fn every_way(&self, all: &[&Expr]) -> Result<Asked, TooLarge> {
        self.tell_apart(all);
        let held = Held::all(all.iter().map(|e| self.held(e, false)));
        match self.each_choice(&held.given, held.choices.iter().collect(), &mut { DNF_LIMIT }) {
            Ok(shown) => Ok(if shown { Asked::Shown } else { Asked::NotShown }),
            Err(TooLarge) if AsWritten::default().meets(&held, &self.wanted) => Ok(Asked::Shown),
            Err(TooLarge) => Err(TooLarge),
        }
    }

    /// Marks each `x IS NULL` that is held one way in one place and the other way in another. No row and no caller makes both
    /// so, and only such a test is never unknown: of any other condition `IS NOT TRUE` may hold with what negates it.
    fn tell_apart(&self, all: &[&Expr]) {
        let mut held = BTreeSet::new();
        for e in all {
            tests_for_null(e, false, &mut held);
        }
        let both = held.iter().filter(|(neg, atom)| !neg && held.contains(&(true, atom.clone()))).map(|(_, atom)| atom.clone()).collect::<Vec<_>>();
        let mut apart = self.apart.borrow_mut();
        if !both.iter().eq(apart.iter()) {
            *apart = both;
            self.given.borrow_mut().clear();
        }
    }

    fn mark(&self, neg: bool, atom: &str) -> Option<usize> {
        let at = self.apart.borrow().iter().position(|a| a == atom)?;
        Some(self.literals.len() + 2 * at + usize::from(neg))
    }

    /// Whether what is held can't be: something is NULL there and isn't.
    fn never_holds(&self, given: &Given) -> bool {
        let first = self.literals.len();
        (0..self.apart.borrow().len()).any(|at| given.contains(&(first + 2 * at)) && given.contains(&(first + 2 * at + 1)))
    }

    fn gives(&self, neg: bool, atom: &str) -> Given {
        let key = (neg, atom.to_string());
        if let Some(known) = self.given.borrow().get(&key) {
            return known.clone();
        }
        let implied = |(wanted_neg, wanted): &Literal| *wanted_neg == neg && if neg { atom == wanted } else { self.imp.atom(atom, wanted) };
        let given: Given = self.literals.iter().filter(|(l, _)| implied(l)).map(|(_, i)| *i).chain(self.mark(neg, atom)).collect();
        self.given.borrow_mut().insert(key, given.clone());
        given
    }

    fn held(&self, e: &Expr, neg: bool) -> Held {
        match (e, neg) {
            (Expr::Atom(a), _) => Held { given: self.gives(neg, a), choices: Vec::new() },
            (Expr::Not(k), _) => self.held(k, !neg),
            (Expr::Or(kids), false) | (Expr::And(kids), true) => Held::any(kids.iter().map(|k| self.held(k, neg))),
            (Expr::And(kids), false) | (Expr::Or(kids), true) => Held::all(kids.iter().map(|k| self.held(k, neg))),
        }
    }

    fn each_choice(&self, given: &Given, mut choices: Vec<&Vec<Held>>, left: &mut usize) -> Result<bool, TooLarge> {
        if self.wanted.met(given) || self.never_holds(given) {
            *left = left.checked_sub(1).ok_or(TooLarge)?;
            return Ok(true);
        }
        choices.retain(|c| !c.iter().any(|way| way.choices.is_empty() && way.given.is_subset(given)));
        let Some(fewest) = (0..choices.len()).min_by_key(|&i| choices[i].len()) else { return Ok(false) };
        for way in choices.swap_remove(fewest) {
            let rest = choices.iter().copied().chain(&way.choices).collect();
            if !self.each_choice(&given.union(&way.given).copied().collect(), rest, left)? {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::{AsWritten, Asked, Held, Shown, TooLarge};
    use crate::write_reach::{Expr, Implications, implications};
    use std::collections::BTreeSet;

    const ATOMS: [&str; 8] = ["a", "b", "c", "true", "holds('note:write')", "holds('note:read')", "d IS NULL", "e IS NULL"];

    type Conj = BTreeSet<(bool, String)>;

    struct Draw(u64);

    impl Draw {
        fn below(&mut self, n: u64) -> u64 {
            self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            (self.0 >> 33) % n
        }

        fn expr(&mut self, depth: u32) -> Expr {
            let kind = if depth == 0 { 0 } else { self.below(6) };
            if kind < 2 {
                return Expr::Atom(ATOMS[usize::try_from(self.below(8)).expect("below eight")].to_string());
            }
            if kind == 2 {
                return Expr::Not(Box::new(self.expr(depth - 1)));
            }
            let kids = (0..self.below(4)).map(|_| self.expr(depth - 1)).collect();
            if kind == 3 { Expr::Or(kids) } else { Expr::And(kids) }
        }
    }

    fn ways(e: &Expr, neg: bool) -> Vec<Conj> {
        match (e, neg) {
            (Expr::Atom(a), _) => vec![Conj::from([(neg, a.clone())])],
            (Expr::Not(k), _) => ways(k, !neg),
            (Expr::Or(kids), false) | (Expr::And(kids), true) => kids.iter().flat_map(|k| ways(k, neg)).collect(),
            (Expr::And(kids), false) | (Expr::Or(kids), true) => kids.iter().fold(vec![Conj::new()], |out, k| {
                let more = ways(k, neg);
                out.iter().flat_map(|x| more.iter().map(move |y| x.union(y).cloned().collect())).collect()
            }),
        }
    }

    fn gives(imp: &Implications<'_>, held: &Conj, wanted: &Conj) -> bool {
        let implied = |a: &str| a == "true" || held.iter().any(|(neg, h)| !neg && imp.atom(h, a));
        wanted.iter().all(|(neg, a)| if *neg { held.contains(&(true, a.clone())) } else { implied(a) })
    }

    fn can_be(held: &Conj) -> bool {
        !held.iter().any(|(neg, atom)| !neg && atom.ends_with(" IS NULL") && held.contains(&(true, atom.clone())))
    }

    #[test]
    fn only_a_test_for_null_rules_out_what_negates_it() {
        let spec = demesne_syntax::parse("topology { level space }").expect("the spec parses");
        let imp = implications(&spec);
        let atom = |a: &str| Expr::Atom(a.to_string());
        for (tested, asked) in [("a IS NULL", Asked::Shown), ("a = 'x'", Asked::NotShown)] {
            let (write, requirement) = (Expr::Not(Box::new(atom(tested))), Expr::Or(vec![atom("mine"), atom(tested)]));
            assert_eq!(Shown::by(&imp, &atom("mine")).every_way(&[&write, &requirement]), Ok(asked), "{tested}");
        }
        let alone = Shown::by(&imp, &atom("mine"));
        let (write, requirement) = (Expr::Not(Box::new(atom("a IS NULL"))), Expr::Or(vec![atom("mine"), atom("a IS NULL")]));
        assert_eq!(alone.every_way(&[&write, &requirement]), Ok(Asked::Shown));
        assert_eq!(alone.every_way(&[&requirement]), Ok(Asked::NotShown), "each question is asked by itself");
    }

    #[test]
    fn every_way_agrees_with_every_conjunction_written_out() {
        let spec = demesne_syntax::parse("topology { level space }\nvocabulary app { permission note:read  permission note:write implies note:read }")
            .expect("the spec parses");
        let imp = implications(&spec);
        assert!(imp.atom(ATOMS[4], ATOMS[5]) && !imp.atom(ATOMS[5], ATOMS[4]), "writing implies reading, and not the other way");
        let mut draw = Draw(7);
        let (mut met, mut written) = ([0usize; 2], 0usize);
        for _ in 0..20_000 {
            let (write, requirement, rule) = (draw.expr(3), draw.expr(2), draw.expr(3));
            let (held, wanted) = (ways(&Expr::And(vec![write.clone(), requirement.clone()]), false), ways(&rule, false));
            if held.len() > 200 {
                continue;
            }
            let by_hand = held.iter().filter(|h| can_be(h)).all(|h| wanted.iter().any(|w| gives(&imp, h, w)));
            let asked = Shown::by(&imp, &rule).every_way(&[&write, &requirement]);
            assert_eq!(asked, Ok(if by_hand { Asked::Shown } else { Asked::NotShown }), "{write:?} with {requirement:?} against {rule:?}");
            let shown = Shown::by(&imp, &rule);
            let as_written = AsWritten::default().meets(&Held::all([&write, &requirement].iter().map(|e| shown.held(e, false))), &shown.wanted);
            assert!(by_hand || !as_written, "as written it shows what it doesn't: {write:?} with {requirement:?} against {rule:?}");
            written += usize::from(as_written);
            met[usize::from(by_hand)] += 1;
        }
        assert!(met.iter().all(|n| *n > 1_000), "both answers must be met often: {met:?}");
        assert!(written > 1_000, "what is shown as written must be met often: {written}");
    }

    #[test]
    fn a_way_that_can_never_hold_is_not_followed() {
        let atom = |a: String| Expr::Atom(a);
        let spec = demesne_syntax::parse("topology { level space }").expect("the spec parses");
        let imp = implications(&spec);
        let write = Expr::Or((0..3).map(|i| Expr::And(vec![atom(format!("w{i}")), Expr::Or(Vec::new())])).collect());
        for pairs in [10, 30] {
            let requirement = Expr::And((0..pairs).map(|i| Expr::Or(vec![atom(format!("p{i}")), atom(format!("q{i}"))])).collect());
            let more = Expr::And(vec![requirement.clone(), atom("z".to_string())]);
            for rule in [&requirement, &more] {
                assert_eq!(Shown::by(&imp, rule).every_way(&[&write, &requirement]), Ok(Asked::Shown), "{pairs} pairs");
            }
            assert_eq!(Shown::by(&imp, &more).every_way(&[&requirement]), Ok(Asked::NotShown), "{pairs} pairs with a write that can hold");
        }
    }

    #[test]
    fn a_rule_too_large_to_write_out_is_shown_where_it_is_one_of_the_ways_as_written() {
        let atom = |a: String| Expr::Atom(a);
        let spec = demesne_syntax::parse("topology { level space }").expect("the spec parses");
        let imp = implications(&spec);
        let pairs =
            |n: usize| (0..n).map(|i| Expr::Or(vec![atom(format!("p{i}")), Expr::And(vec![atom(format!("q{i}")), atom(format!("r{i}"))])])).collect::<Vec<_>>();
        let rule = Expr::Or(vec![atom("other".into()), Expr::Or(vec![Expr::And(pairs(40)), Expr::Not(Box::new(atom("n".into())))])]);
        let asked = |held: &Expr| Shown::by(&imp, &rule).every_way(&[held]);
        assert_eq!(asked(&Expr::And(pairs(40))), Ok(Asked::Shown), "the way itself");
        assert_eq!(asked(&Expr::And(pairs(41))), Ok(Asked::Shown), "and with more asked");
        assert_eq!(asked(&Expr::Or(vec![Expr::And(pairs(40)), atom("other".into())])), Ok(Asked::Shown), "either of two ways");
        assert_ne!(asked(&Expr::And(pairs(39))), Ok(Asked::Shown), "with less asked");
        let mut wider = pairs(40);
        wider[20] = Expr::Or(vec![atom("p20".into()), atom("q20".into())]);
        assert_ne!(asked(&Expr::And(wider)), Ok(Asked::Shown), "with a part of one way left out");
        let far = Expr::Or(vec![Expr::And(pairs(40)), atom("n".into())]);
        assert_ne!(asked(&far), Ok(Asked::Shown), "with a way that only its opposite has");
        let same = Expr::And((0..12).map(|i| Expr::Or(vec![atom(format!("p{i}")), atom(format!("q{i}"))])).chain([atom("a".into())]).collect());
        let split = Expr::Or(["p0", "q0"].map(|x| Expr::And(vec![atom(x.into()), same.clone()])).to_vec());
        assert_eq!(Shown::by(&imp, &split).every_way(&[&same]), Err(TooLarge), "what only writing it out would show is still too large");
    }
}
