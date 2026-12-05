use anyhow::{bail, Result};
use url::Url;

pub fn same_origin(a: &Url, b: &Url) -> bool { a.scheme()==b.scheme() && a.host_str()==b.host_str() && a.port_or_known_default()==b.port_or_known_default() }
pub fn directory_url(template: &Url, current: &Url, word: &str) -> Result<Url> {
    let raw=if template.as_str().contains("FUZZ") { template.as_str().replace("FUZZ", word) } else { format!("{}{}", current.as_str().trim_end_matches('/'), format!("/{}/", word)) };
    let out=Url::parse(&raw)?;
    if !same_origin(current,&out) { bail!("generated URL leaves the starting origin") }
    Ok(out)
}
pub fn normalize_word(word: &str) -> String { word.trim().trim_matches('/').to_string() }
#[cfg(test)] mod tests { use super::*; #[test] fn origin_checked(){ let a=Url::parse("https://a.example/x/FUZZ").unwrap(); assert!(directory_url(&a,&a,"ok").is_ok()); assert!(directory_url(&a,&a,"//evil.example").is_err()); } #[test] fn word_normalized(){assert_eq!(normalize_word(" /admin/ "),"admin");} }
