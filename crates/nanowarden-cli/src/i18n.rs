//! Language selection and tiny bilingual string helper (NR-I18N-01).

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    En,
    Zh,
}

impl Lang {
    pub fn pick<'a>(self, en: &'a str, zh: &'a str) -> &'a str {
        match self {
            Lang::En => en,
            Lang::Zh => zh,
        }
    }

    pub fn render(self) -> nanowarden_ffi::render::Language {
        match self {
            Lang::En => nanowarden_ffi::render::Language::En,
            Lang::Zh => nanowarden_ffi::render::Language::Zh,
        }
    }
}
