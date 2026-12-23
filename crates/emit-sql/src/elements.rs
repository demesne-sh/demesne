use crate::Sql;
use crate::genfn::{Execute, GenFn, Param, Security, Volatility};
use demesne_gocompat::quote;
use demesne_runtime::quote_literal;
use demesne_syntax::{ElementsAnswer, ElementsExcept, ElementsFn};
use std::collections::HashSet;

impl Sql<'_> {
    pub(crate) fn def_emit_elements(&self, out: &mut Vec<GenFn>) -> Result<(), String> {
        let mut seen: HashSet<String> = out.iter().map(|f| f.name.clone()).collect();
        for e in self.s.objects.iter().flat_map(|o| &o.elements) {
            if !seen.insert(e.name.clone()) {
                return Err(format!("elements {} collides with a generated function", quote(&e.name)));
            }
            out.push(elements_fn(e)?);
        }
        Ok(())
    }
}

fn elements_fn(e: &ElementsFn) -> Result<GenFn, String> {
    let starts = |text: &str| format!("pg_catalog.starts_with(e.element, {})", quote_literal(text));
    let mut looked_at = vec![starts(&e.prefix)];
    for except in &e.except {
        looked_at.push(match except {
            ElementsExcept::Prefix(text) => format!("NOT {}", starts(text)),
            ElementsExcept::Element(text) => format!("e.element <> {}", quote_literal(text)),
            _ => return Err(format!("elements {} passes over elements in a way this version does not know", quote(&e.name))),
        });
    }
    let looked_at = looked_at.join(" AND ");
    let (returns, body) = match e.answer {
        ElementsAnswer::Joined => (
            "text",
            format!(
                "  SELECT COALESCE(pg_catalog.string_agg(e.element, ' ' ORDER BY e.element COLLATE \"C\"), '') FROM (SELECT DISTINCT pg_catalog.unnest(p_elements) AS element) e WHERE {looked_at};"
            ),
        ),
        ElementsAnswer::Any => ("boolean", format!("  SELECT EXISTS (SELECT 1 FROM pg_catalog.unnest(p_elements) AS e(element) WHERE {looked_at});")),
        _ => return Err(format!("elements {} answers in a way this version does not know", quote(&e.name))),
    };
    Ok(GenFn {
        name: e.name.clone(),
        params: vec![Param::typed("p_elements", "text[]")],
        returns: returns.into(),
        raw_body: true,
        volatility: Volatility::Immutable,
        execute: Execute::Public,
        security: Security::Invoker,
        body,
        ..Default::default()
    })
}
