use std::collections::BTreeSet;
use std::sync::Mutex;

const RULE: &str = "demesne_rule";

#[derive(Debug, Default)]
pub(crate) struct RulesBeside {
    rules: Mutex<Vec<String>>,
}

impl RulesBeside {
    pub(crate) fn name(&self, rule: String) -> String {
        let mut rules = self.rules.lock().expect("the borrowed rules lock poisoned");
        let at = rules.iter().position(|r| *r == rule).unwrap_or_else(|| {
            rules.push(rule);
            rules.len() - 1
        });
        format!("{RULE}_{at}")
    }

    /// Rewrites each rule in the order they were named: `write` is given a rule and the names of those rewritten so
    /// far that it said yes of, and answers the new text and whether to say yes of this one.
    pub(crate) fn rewritten(&self, mut write: impl FnMut(&str, &BTreeSet<String>) -> (String, bool)) -> BTreeSet<String> {
        let mut rules = self.rules.lock().expect("the borrowed rules lock poisoned");
        let mut said = BTreeSet::new();
        for (at, rule) in rules.iter_mut().enumerate() {
            let (text, yes) = write(rule, &said);
            *rule = text;
            if yes {
                said.insert(format!("{RULE}_{at}"));
            }
        }
        said
    }

    pub(crate) fn before(&self, query: &str) -> String {
        let rules = self.rules.lock().expect("the borrowed rules lock poisoned");
        let mut asked: Vec<(usize, &String)> = Vec::new();
        for (at, rule) in rules.iter().enumerate().rev() {
            let name = format!("{RULE}_{at} ");
            if query.contains(&name) || asked.iter().any(|(_, by)| by.contains(&name)) {
                asked.push((at, rule));
            }
        }
        if asked.is_empty() {
            return query.to_owned();
        }
        let with: Vec<String> = asked.iter().rev().map(|(at, rule)| format!("{RULE}_{at} AS NOT MATERIALIZED ({rule})")).collect();
        format!("WITH {} {query}", with.join(", "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_query_is_given_the_rules_it_asks_each_once_and_after_the_ones_it_asks_itself() {
        let beside = RulesBeside::default();
        assert_eq!(beside.name("SELECT 1".into()), "demesne_rule_0");
        assert_eq!(beside.name("SELECT 2 FROM demesne_rule_0 asked".into()), "demesne_rule_1");
        assert_eq!(beside.name("SELECT 1".into()), "demesne_rule_0");
        assert_eq!(beside.name("SELECT 3".into()), "demesne_rule_2");
        assert_eq!(
            beside.before("SELECT 4 FROM demesne_rule_1 asked"),
            "WITH demesne_rule_0 AS NOT MATERIALIZED (SELECT 1), demesne_rule_1 AS NOT MATERIALIZED (SELECT 2 FROM demesne_rule_0 asked) SELECT 4 FROM demesne_rule_1 asked"
        );
        assert_eq!(beside.before("SELECT 5"), "SELECT 5");
    }
}
