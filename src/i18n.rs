//! Bilingual interface: Chinese by default, English on request.
//! Precedence: --lang zh|en  >  RECEIPTVET_LANG  >  LC_ALL/LANG locale
//! (zh* → Chinese, en* → English)  >  Chinese default.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    Zh,
    En,
}

impl Lang {
    pub fn pick(&self, zh: &'static str, en: &'static str) -> &'static str {
        match self {
            Lang::Zh => zh,
            Lang::En => en,
        }
    }
}

pub fn parse_lang(s: &str) -> Option<Lang> {
    match s.to_ascii_lowercase().as_str() {
        "zh" | "zh-cn" | "zh_cn" | "cn" | "chinese" => Some(Lang::Zh),
        "en" | "en-us" | "en_us" | "english" => Some(Lang::En),
        _ => None,
    }
}

pub fn detect(flag: Option<Lang>) -> Lang {
    if let Some(l) = flag {
        return l;
    }
    if let Ok(v) = std::env::var("RECEIPTVET_LANG") {
        if let Some(l) = parse_lang(&v) {
            return l;
        }
    }
    for var in ["LC_ALL", "LC_MESSAGES", "LANG"] {
        if let Ok(v) = std::env::var(var) {
            let lower = v.to_ascii_lowercase();
            if lower.starts_with("zh") {
                return Lang::Zh;
            }
            if lower.starts_with("en") {
                return Lang::En;
            }
        }
    }
    Lang::Zh
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parse_variants() {
        assert_eq!(parse_lang("zh"), Some(Lang::Zh));
        assert_eq!(parse_lang("EN"), Some(Lang::En));
        assert_eq!(parse_lang("fr"), None);
        assert_eq!(detect(Some(Lang::En)), Lang::En);
    }
}
