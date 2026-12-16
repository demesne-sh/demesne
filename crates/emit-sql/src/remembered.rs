use crate::Sql;
use crate::genfn::KeptClaim;
use demesne_runtime::quote_literal;

pub(crate) struct Remembered {
    seen: String,
    own: String,
    claims: String,
}

pub(crate) fn plain(part: &str) -> bool {
    part.chars().next().is_some_and(|c| c.is_ascii_lowercase() || c == '_') && part.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

impl Sql<'_> {
    pub(crate) fn remembered(&self, name: &str) -> Option<Remembered> {
        let schema = self.s.definer_schema();
        if !plain(schema) || !plain(name) {
            return None;
        }
        let setting = |what: &str| quote_literal(&format!("demesne.{schema}.{name}.{what}"));
        Some(Remembered { seen: setting("seen"), own: setting("own"), claims: format!("current_setting({}, true)", quote_literal(self.claims_setting().0)) })
    }

    pub(crate) fn kept_claim(&self, name: &str, key: &str, body: impl Fn(&str) -> String) -> Option<KeptClaim> {
        let schema = self.s.definer_schema();
        if !plain(schema) || !plain(name) {
            return None;
        }
        let setting = |what: &str| quote_literal(&format!("demesne.{schema}.{name}.{what}"));
        let (value, read_from) = (setting("within"), setting("within_seen"));
        let claims = format!("coalesce(current_setting({}, true), '')", quote_literal(self.claims_setting().0));
        let first = format!(
            "IF current_setting({read_from}, true) IS DISTINCT FROM {claims} THEN\n    PERFORM set_config({value}, coalesce(({})::text, ''), true), set_config({read_from}, {claims}, true);\n  END IF;",
            self.session_claim_object_inline(key)
        );
        Some(KeptClaim { first, body: body(&format!("NULLIF(current_setting({value}, true), '')::jsonb")) })
    }
}

impl Remembered {
    pub(crate) fn holds_for(&self, argument: &str) -> String {
        format!("{} <> '' AND current_setting({}, true) = {} AND current_setting({}, true) = {argument}", self.claims, self.seen, self.claims, self.own)
    }

    pub(crate) fn keep(&self, argument: &str) -> String {
        format!("PERFORM set_config({}, {argument}, true), set_config({}, coalesce({}, ''), true);", self.own, self.seen, self.claims)
    }
}
