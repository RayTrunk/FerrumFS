use serde::{Deserialize, Serialize};

/// Runtime-switchable UI language (`English` default, `Deutsch` optional).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum Language {
    #[default]
    En,
    De,
}

impl Language {
    pub const ALL: [Language; 2] = [Language::En, Language::De];

    /// Pick the localized string for the active language (English first).
    #[inline]
    pub fn t(self, en: &'static str, de: &'static str) -> &'static str {
        match self {
            Language::En => en,
            Language::De => de,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Language::En => "English",
            Language::De => "Deutsch",
        }
    }

    pub fn toggle(self) -> Self {
        match self {
            Language::En => Language::De,
            Language::De => Language::En,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_language_is_english_and_toggle_works() {
        let lang = Language::default();
        assert_eq!(lang, Language::En);
        assert_eq!(lang.t("Connect", "Verbinden"), "Connect");
        let de = lang.toggle();
        assert_eq!(de, Language::De);
        assert_eq!(de.t("Connect", "Verbinden"), "Verbinden");
        assert_eq!(de.toggle(), Language::En);
    }
}
